//! The lists: where they come from ([`Sources`]), loading them ([`Loader`]),
//! and their rules, ready for the Policy ([`Lists`]).
//!
//! Each source is streamed through the [`ListParser`] into one set of
//! [`Lists`], so a list is never held whole. A source fails when:
//!
//! - it has not finished within 2 minutes (a server that stops sending must
//!   not hold up the sources after it);
//! - it is larger than 64 MiB, decompressed;
//! - a server answers with anything but 200 OK;
//! - a list configured as `https://` is redirected to plain `http://`, where
//!   anyone on the way could rewrite its rules.
//!
//! Rules read before a source failed are kept. Whether such lists may take the
//! place of the ones in force is for [`Lists::may_replace`] to say.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use reqwest::redirect;
use tokio::io::AsyncReadExt;

use crate::client::{self, ClientError};
use crate::config::{PolicySettings, Source};
use crate::domain_set::DomainSet;
use crate::rules::{ListCounts, ListParser, ListTooLarge, Rule};

/// The most one source may hold, decompressed.
pub const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
/// The most one source may take.
pub const SOURCE_TIMEOUT: Duration = Duration::from_mins(2);
/// The most a whole load may take; sources not done by then count as
/// failed, and what loaded is kept.
pub const LOAD_TIMEOUT: Duration = Duration::from_mins(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REDIRECTS: usize = 10;
/// Bytes read from a file at a time.
const FILE_CHUNK: usize = 64 * 1024;

/// Why a source did not load completely.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("not loaded within {} s", .0.as_secs())]
    Timeout(Duration),
    #[error("not loaded: the load ran out of time ({} minutes)", LOAD_TIMEOUT.as_secs() / 60)]
    LoadTimeout,
    #[error("HTTP status {0}")]
    Status(StatusCode),
    #[error(transparent)]
    TooLarge(#[from] ListTooLarge),
    /// Most likely an error page, sent as if it were the list.
    #[error("not a list: none of its {0} lines is a rule")]
    NoRules(u64),
    #[error("the server sent nothing")]
    Empty,
    #[error("{0}")]
    Http(String),
    #[error(transparent)]
    File(#[from] io::Error),
}

impl From<reqwest::Error> for LoadError {
    fn from(error: reqwest::Error) -> Self {
        LoadError::Http(client::error_text(error))
    }
}

/// Whether a list's rules block or allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    /// Its rules block, except Adblock `@@` exceptions, which allow.
    Block,
    /// Every rule allows, whatever its syntax.
    Allow,
}

impl ListKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ListKind::Block => "block",
            ListKind::Allow => "allow",
        }
    }
}

/// The list sources to load, in config order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sources {
    pub blocklists: Vec<Source>,
    pub allowlists: Vec<Source>,
}

impl Sources {
    #[must_use]
    pub fn of(settings: &PolicySettings) -> Sources {
        Sources {
            blocklists: settings.blocking.lists.clone(),
            allowlists: settings.blocking.allowlists.clone(),
        }
    }

    /// Every source in the order it loads: the blocklists, then the
    /// allowlists.
    fn into_places(self) -> impl Iterator<Item = Place> {
        let places = |sources: Vec<Source>, kind| {
            sources
                .into_iter()
                .enumerate()
                .map(move |(index, source)| Place {
                    source,
                    kind,
                    index,
                })
        };
        places(self.blocklists, ListKind::Block).chain(places(self.allowlists, ListKind::Allow))
    }
}

/// A source and where the settings have it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub source: Source,
    pub kind: ListKind,
    /// Its place among the sources of its kind.
    pub index: usize,
}

/// What a load made of one source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSource {
    pub place: Place,
    /// False if it did not load completely.
    pub loaded: bool,
}

/// The rules of every list, merged into one block set and one allow set, and
/// which sources they came from.
#[derive(Debug, Default)]
pub struct Lists {
    block: DomainSet,
    allow: DomainSet,
    sources: Vec<LoadedSource>,
}

impl Lists {
    /// No rules from no sources: what is in force until the first load.
    #[must_use]
    pub fn empty() -> Lists {
        Lists::default()
    }

    /// The names the lists block; an allow rule may still win.
    #[must_use]
    pub fn block(&self) -> &DomainSet {
        &self.block
    }

    /// The names the lists allow.
    #[must_use]
    pub fn allow(&self) -> &DomainSet {
        &self.allow
    }

    /// Each source and whether it loaded, in the order they loaded.
    #[must_use]
    pub fn sources(&self) -> &[LoadedSource] {
        &self.sources
    }

    /// True if every source loaded.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.sources.iter().all(|source| source.loaded)
    }

    /// Whether these lists, just loaded, may take the place of `current`: not
    /// if a source that loaded for `current` failed this time, because a
    /// failed Refresh must not weaken blocking. After a change of sources
    /// they always may: a list that was removed must stop blocking, even if a
    /// newly added one is broken.
    #[must_use]
    pub fn may_replace(&self, current: &Lists) -> bool {
        let same_sources = self
            .sources
            .iter()
            .map(|source| &source.place)
            .eq(current.sources.iter().map(|source| &source.place));
        let lost_one = self
            .sources
            .iter()
            .zip(&current.sources)
            .any(|(new, old)| old.loaded && !new.loaded);
        !(same_sources && lost_one)
    }

    fn add(&mut self, kind: ListKind, rule: Rule) {
        let set = if kind == ListKind::Allow || rule.exception {
            &mut self.allow
        } else {
            &mut self.block
        };
        set.insert(rule.name, rule.matching);
    }

    /// Lists as if loaded from `sources`: each one's text, or None for one
    /// that failed.
    #[cfg(test)]
    pub(crate) fn from_texts(sources: &Sources, texts: &[Option<&str>]) -> Lists {
        let places: Vec<Place> = sources.clone().into_places().collect();
        assert_eq!(places.len(), texts.len(), "a text per source");
        let mut lists = Lists::empty();
        for (place, text) in places.into_iter().zip(texts) {
            for rule in text
                .unwrap_or_default()
                .lines()
                .flat_map(|line| crate::rules::parse_line(line).rules)
            {
                lists.add(place.kind, rule);
            }
            lists.sources.push(LoadedSource {
                place,
                loaded: text.is_some(),
            });
        }
        lists
    }
}

/// Loads lists; one client, so connections to a list server are reused.
#[derive(Debug, Clone)]
pub struct Loader {
    client: reqwest::Client,
    source_timeout: Duration,
    load_timeout: Duration,
    max_bytes: u64,
}

impl Loader {
    /// A loader that trusts the public roots, with the standard limits.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be set up.
    pub fn new() -> Result<Loader, ClientError> {
        Loader::with(crate::tls::public_roots(), SOURCE_TIMEOUT, MAX_LIST_BYTES)
    }

    /// A loader that trusts `roots`, with these limits per source.
    ///
    /// # Errors
    ///
    /// The HTTP client cannot be set up.
    pub fn with(
        roots: rustls::RootCertStore,
        source_timeout: Duration,
        max_bytes: u64,
    ) -> Result<Loader, ClientError> {
        let mut tls = crate::tls::client_config(roots)?;
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = client::builder(tls)
            .connect_timeout(CONNECT_TIMEOUT)
            .redirect(redirect::Policy::custom(no_downgrade))
            // A redirect to another host must not learn the list's URL.
            .referer(false)
            .build()?;
        Ok(Loader {
            client,
            source_timeout,
            load_timeout: LOAD_TIMEOUT,
            max_bytes,
        })
    }

    /// The same, with `load_timeout` for a whole load instead of
    /// [`LOAD_TIMEOUT`] (tests).
    #[must_use]
    pub fn load_timeout(self, load_timeout: Duration) -> Loader {
        Loader {
            load_timeout,
            ..self
        }
    }

    /// Every source, one after the other. Failures are logged; the lists say
    /// which sources loaded.
    /// A load ends after its load timeout: sources not done by then count
    /// as failed, and the rules read so far stay.
    pub async fn load(&self, sources: Sources) -> Lists {
        let started = Instant::now();
        let deadline = started + self.load_timeout;
        let mut lists = Lists::empty();
        for place in sources.into_places() {
            let source = &place.source;
            let mut sink = |rule: Rule| lists.add(place.kind, rule);
            let left = deadline.saturating_duration_since(Instant::now());
            let loaded = if left.is_zero() {
                Err(LoadError::LoadTimeout)
            } else if left < self.source_timeout {
                tokio::time::timeout(left, self.load_source(source, &mut sink))
                    .await
                    .unwrap_or(Err(LoadError::LoadTimeout))
            } else {
                tokio::time::timeout(self.source_timeout, self.load_source(source, &mut sink))
                    .await
                    .unwrap_or(Err(LoadError::Timeout(self.source_timeout)))
            };
            match &loaded {
                Ok(counts) => tracing::info!(
                    source = %shown(source),
                    rules = counts.rules,
                    skipped_lines = counts.skipped,
                    "list loaded"
                ),
                Err(error) => {
                    tracing::warn!(source = %shown(source), %error, "list not loaded");
                }
            }
            lists.sources.push(LoadedSource {
                place,
                loaded: loaded.is_ok(),
            });
        }
        lists.block.shrink_to_fit();
        lists.allow.shrink_to_fit();
        if !lists.sources.is_empty() {
            tracing::info!(
                blocked_domains = lists.block.len(),
                allowed_domains = lists.allow.len(),
                sources = lists.sources.len(),
                failed = lists.sources.iter().filter(|source| !source.loaded).count(),
                millis = started.elapsed().as_millis(),
                "lists loaded"
            );
        }
        lists
    }

    async fn load_source(
        &self,
        source: &Source,
        sink: &mut impl FnMut(Rule),
    ) -> Result<ListCounts, LoadError> {
        let mut parser = ListParser::new(self.max_bytes);
        match source {
            Source::Url(url) => {
                if url.scheme() == "http" {
                    // Shown as in every other line about a source: without
                    // its query, which may hold a token.
                    tracing::warn!(
                        source = %shown(source),
                        "loading a list over plain HTTP: anyone on the way can change its rules"
                    );
                }
                let mut response = self.client.get(url.clone()).send().await?;
                if response.status() != StatusCode::OK {
                    return Err(LoadError::Status(response.status()));
                }
                while let Some(chunk) = response.chunk().await? {
                    parser.feed(&chunk, sink)?;
                }
            }
            Source::File(path) => read_file(path, &mut parser, sink).await?,
        }
        // Taken for a list, what is none would replace the real one, and
        // nothing would be blocked any more. A list of comments only is fine,
        // and so is an empty file of one's own.
        let counts = parser.finish(sink);
        if counts.rules == 0 && counts.skipped > 0 {
            return Err(LoadError::NoRules(counts.lines));
        }
        if counts.lines == 0 && matches!(source, Source::Url(_)) {
            return Err(LoadError::Empty);
        }
        Ok(counts)
    }
}

async fn read_file(
    path: &Path,
    parser: &mut ListParser,
    sink: &mut impl FnMut(Rule),
) -> Result<(), LoadError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut buffer = vec![0u8; FILE_CHUNK];
    loop {
        let len = file.read(&mut buffer).await?;
        let Some(chunk) = buffer.get(..len).filter(|chunk| !chunk.is_empty()) else {
            return Ok(());
        };
        parser.feed(chunk, sink)?;
    }
}

/// Follows redirects, except from a list configured as `https://` to plain
/// `http://`.
fn no_downgrade(attempt: redirect::Attempt<'_>) -> redirect::Action {
    let from_https = attempt
        .previous()
        .first()
        .is_some_and(|first| first.scheme() == "https");
    if from_https && attempt.url().scheme() != "https" {
        let error = format!(
            "refused a redirect from https to {}",
            client::shown_url(attempt.url())
        );
        return attempt.error(error);
    }
    if attempt.previous().len() > MAX_REDIRECTS {
        return attempt.error("too many redirects");
    }
    attempt.follow()
}

/// A source for the log: a URL without credentials, query or fragment,
/// which may hold tokens.
pub(crate) fn shown(source: &Source) -> String {
    match source {
        Source::Url(url) => client::shown_url(url),
        Source::File(path) => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests;
