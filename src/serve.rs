//! `zinkhole serve`: the parts wired together, running until SIGTERM or
//! SIGINT.
//!
//! - SIGHUP reloads the config file: local records, inline rules and the
//!   other Policy settings apply at once; the lists load again only when
//!   their sources changed; the log level and the query log change too.
//!   Server, upstream, cache, HTTP and sync settings apply after a restart.
//!   A file with another sync role, or with settings that do not fit the
//!   server as it runs, is refused.
//! - SIGUSR1 logs the queries per Outcome since start and the cache entries,
//!   whatever the log level.
//! - The list Refresh, the Sync loop and the HTTP port run beside the DNS
//!   listeners. Should one of them end on its own, the server stops with an
//!   error, so that whatever runs zinkhole starts all of it again; only an
//!   HTTP port that cannot be served at all is done without.

use std::future::pending;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::watch;
use tokio::task::{JoinError, JoinHandle};
use tokio_util::sync::CancellationToken;

use crate::client::ClientError;
use crate::clients::AllowedClients;
use crate::config::{self, Config};
use crate::http::{self, HttpListeners};
use crate::listen::BindError;
use crate::lists::Loader;
use crate::logging::{self, Logging};
use crate::lookups::{Forwarder, Lookups};
use crate::metrics::{Queries, RefreshStatus};
use crate::policy::Policy;
use crate::refresh;
use crate::resolver::Resolver;
use crate::scrape::MetricsSource;
use crate::server::{self, Listeners};
use crate::settings::{self, InForce, NeedsRestart};
use crate::tls::TlsError;
use crate::upstream::Upstream;

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Settings(#[from] settings::StartError),
    #[error(transparent)]
    Bind(#[from] BindError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A background task ended while the server ran.
    #[error("{what} failed ({why}); stopped, to be started again")]
    Task { what: &'static str, why: String },
}

/// Runs the server for `config`, read from `path`, until `shutdown`.
/// Queries are answered at once, with local records and inline rules; the
/// lists load in the background (which also lets this host resolve the list
/// servers through itself).
///
/// # Errors
///
/// The signal handlers cannot be set up, a listen address cannot be bound,
/// a socket not served, TLS or the HTTP client for lists not set up, or the list
/// Refresh, the Sync loop or the HTTP port ended on its own.
pub async fn run(
    path: PathBuf,
    config: Config,
    logging: Option<Logging>,
    controls: Controls,
    shutdown: CancellationToken,
) -> Result<(), ServeError> {
    let loader = Loader::new()?;
    let listeners = Listeners::bind(&config.server.listen_addresses())?;
    for address in listeners.addresses() {
        tracing::info!(%address, "answering DNS over UDP and TCP");
    }
    let http_listeners = bind_http(&config)?;
    let in_force = Arc::new(InForce::start(&config)?);
    let resolver = Arc::new(resolver(
        &config,
        Arc::clone(in_force.policy()),
        Upstream::new(&config.upstream)?,
    ));

    let (refresh_status, refresh_shown) = watch::channel(RefreshStatus::default());
    let refresh = tokio::spawn(refresh::run(
        Arc::clone(in_force.policy()),
        loader,
        in_force.refresh_settings(),
        refresh_status,
        shutdown.clone(),
    ));
    let http = http_listeners.map(|listeners| {
        let metrics =
            MetricsSource::new(Arc::clone(&resolver), Arc::clone(&in_force), refresh_shown);
        let router = http_router(metrics, in_force.router(), &listeners);
        tokio::spawn(http::serve(
            listeners,
            router,
            AllowedClients::of(&config.server),
            shutdown.clone(),
        ))
    });
    let syncing = in_force.syncing(shutdown.clone()).map(tokio::spawn);
    let mut serving = tokio::spawn(server::serve(
        listeners,
        Arc::clone(&resolver),
        shutdown.clone(),
    ));
    let reloader = Reloader::new(path, config, in_force, logging);

    let mut beside = Beside {
        refresh: Background::new("the list refresh", Some(refresh)),
        syncing: Background::new("syncing", syncing),
        http: Background::new("the HTTP port", http),
    };
    let (served, failure) = beside
        .watch(controls, &reloader, &resolver, &mut serving, &shutdown)
        .await;
    shutdown.cancel();
    beside.stopped().await;
    served.map_err(io::Error::other)??;
    tracing::info!("stopped");
    failure.map_or(Ok(()), Err)
}

/// What runs beside the DNS listeners.
#[derive(Debug)]
struct Beside {
    refresh: Background<()>,
    syncing: Background<()>,
    http: Background<io::Result<()>>,
}

impl Beside {
    /// Reloads and logs the summary when asked, until the DNS listeners
    /// (`serving`) end. Returns how they ended, and why the server stops if
    /// that is because one of these tasks ended on its own.
    async fn watch(
        &mut self,
        controls: Controls,
        reloader: &Reloader,
        resolver: &Resolver<Upstream>,
        serving: &mut JoinHandle<io::Result<()>>,
        shutdown: &CancellationToken,
    ) -> (Result<io::Result<()>, JoinError>, Option<ServeError>) {
        let Controls {
            mut hangup,
            mut user1,
        } = controls;
        let Beside {
            refresh,
            syncing,
            http,
        } = self;
        let mut failure = None;
        let served = loop {
            tokio::select! {
                _ = hangup.recv() => {
                    if let Err(error) = reloader.reload() {
                        tracing::error!("reload failed, keeping the current configuration: {error}");
                    }
                }
                _ = user1.recv() => log_summary(resolver),
                served = &mut *serving => break served,
                ended = refresh.ended() => failure = failure.or(refresh.failed(ended, shutdown)),
                ended = syncing.ended() => failure = failure.or(syncing.failed(ended, shutdown)),
                ended = http.ended() => match ended {
                    // Its listeners could not be served: DNS without the
                    // HTTP port is worth more than no DNS.
                    Ok(Err(error)) => {
                        tracing::error!(%error, "the HTTP port failed; answering DNS without it");
                    }
                    Ok(Ok(())) => failure = failure.or(http.failed(Ok(()), shutdown)),
                    Err(error) => failure = failure.or(http.failed(Err(error), shutdown)),
                },
            }
        };
        (served, failure)
    }

    /// Waits for the tasks, which were told to stop.
    async fn stopped(self) {
        self.refresh.stopped().await;
        self.syncing.stopped().await;
        if let Some(Err(error)) = self.http.stopped().await {
            tracing::error!(%error, "the HTTP port failed");
        }
    }
}

/// A task that runs beside the DNS listeners for as long as they do: the
/// list Refresh, the Sync loop or the HTTP port.
#[derive(Debug)]
struct Background<T> {
    what: &'static str,
    /// None without one (no HTTP port, not a replica), and once it ended.
    task: Option<JoinHandle<T>>,
}

impl<T> Background<T> {
    fn new(what: &'static str, task: Option<JoinHandle<T>>) -> Background<T> {
        Background { what, task }
    }

    /// How the task ended, once it does; never, without a task.
    async fn ended(&mut self) -> Result<T, JoinError> {
        let Some(task) = self.task.as_mut() else {
            return pending().await;
        };
        let ended = task.await;
        self.task = None;
        ended
    }

    /// What follows from the task having ended.
    ///
    /// - Told to stop (`shutdown`): nothing, but a panic is logged.
    /// - On its own: its work would be missing from now on (no lists
    ///   refreshed, no syncing) with nothing to show for it. The server is
    ///   told to stop, and the error returned is why.
    fn failed(
        &self,
        ended: Result<(), JoinError>,
        shutdown: &CancellationToken,
    ) -> Option<ServeError> {
        let what = self.what;
        if shutdown.is_cancelled() {
            if let Err(error) = ended {
                tracing::error!(%error, "{what} failed");
            }
            return None;
        }
        let why = ended
            .err()
            .map_or_else(|| "it ended".to_owned(), |error| error.to_string());
        tracing::error!("{what} failed ({why}): stopping, to be started again with all of it");
        shutdown.cancel();
        Some(ServeError::Task { what, why })
    }

    /// Waits for the task, which was told to stop; what it returned, unless
    /// it panicked, which is logged.
    async fn stopped(mut self) -> Option<T> {
        match self.task.take()?.await {
            Ok(returned) => Some(returned),
            Err(error) => {
                tracing::error!(%error, "{} failed", self.what);
                None
            }
        }
    }
}

/// `GET /metrics`, and `GET /sync` on an origin.
fn http_router(
    metrics: MetricsSource,
    sync: Option<axum::Router>,
    listeners: &HttpListeners,
) -> axum::Router {
    let router = metrics.router();
    let Some(sync) = sync else {
        return router;
    };
    for address in listeners.addresses() {
        tracing::info!("serving the Policy settings to replicas on http://{address}/sync");
    }
    router.merge(sync)
}

/// The HTTP port's listeners, if there is one.
fn bind_http(config: &Config) -> Result<Option<HttpListeners>, BindError> {
    let Some(settings) = &config.http else {
        return Ok(None);
    };
    let bound = HttpListeners::bind(&settings.listen_addresses())?;
    for address in bound.addresses() {
        tracing::info!("serving the Metrics on http://{address}/metrics");
    }
    Ok(Some(bound))
}

/// The Resolver for `config`, answering by `policy` and asking `forwarder`
/// what it cannot answer.
pub fn resolver<F: Forwarder>(config: &Config, policy: Arc<Policy>, forwarder: F) -> Resolver<F> {
    Resolver::new(
        policy,
        Lookups::new(config, forwarder),
        AllowedClients::of(&config.server),
    )
}

/// Why a Reload changed nothing.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error(transparent)]
    Config(#[from] config::Error),
    #[error(transparent)]
    NeedsRestart(#[from] NeedsRestart),
}

/// Applies the config file again, as far as it can while running.
#[derive(Debug)]
pub struct Reloader {
    path: PathBuf,
    /// The config the server started with: what needs a restart stays as
    /// it says.
    started: Config,
    in_force: Arc<InForce>,
    logging: Option<Logging>,
}

impl Reloader {
    #[must_use]
    pub fn new(
        path: PathBuf,
        started: Config,
        in_force: Arc<InForce>,
        logging: Option<Logging>,
    ) -> Reloader {
        Reloader {
            path,
            started,
            in_force,
            logging,
        }
    }

    /// Reads the config file and applies what can change while running.
    ///
    /// # Errors
    ///
    /// The file is invalid, or cannot be applied while running; nothing
    /// changed then.
    pub fn reload(&self) -> Result<(), ReloadError> {
        let new = Config::load(&self.path)?;
        self.in_force.reload(&new)?;
        if let Some(logging) = &self.logging {
            logging.apply(&new.log);
        }
        tracing::info!("configuration reloaded");

        let restart = self.needs_restart(&new);
        if !restart.is_empty() {
            tracing::warn!("changes to {} apply after a restart", restart.join(", "));
        }
        Ok(())
    }

    /// The settings in `new` that differ from those running and only apply
    /// after a restart.
    fn needs_restart(&self, new: &Config) -> Vec<&'static str> {
        // Every section by name: a new one cannot be forgotten here.
        let Config {
            server,
            upstream,
            cache,
            blocking: _,
            local: _,
            log:
                config::Log {
                    level: _,
                    queries: _,
                    format,
                },
            http,
            sync,
        } = new;
        let old = &self.started;
        [
            ("server", old.server != *server),
            ("upstream", old.upstream != *upstream),
            ("cache", old.cache != *cache),
            ("http", old.http != *http),
            ("log.format", old.log.format != *format),
            ("sync", old.sync != *sync),
        ]
        .into_iter()
        .filter_map(|(section, changed)| changed.then_some(section))
        .collect()
    }
}

/// The SIGUSR1 summary: the queries per Outcome, every one of them, and
/// the cache entries.
fn log_summary<F: Forwarder>(resolver: &Resolver<F>) {
    tracing::info!(
        target: logging::SUMMARY,
        cache_entries = resolver.lookups().cache_entries(),
        "queries since start: {}",
        summary(resolver.queries())
    );
}

/// `local=3 blocked=1 ...`: every Outcome with its count.
fn summary(queries: &Queries) -> String {
    queries
        .counts()
        .map(|(outcome, count)| format!("{outcome}={count}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The signals zinkhole handles, set up first thing: until a handler is in
/// place a signal's default action applies, which for SIGHUP and SIGUSR1 is
/// to end the process (and systemd counts SIGHUP as a clean exit, so it
/// would not restart it).
#[derive(Debug)]
pub struct Signals {
    terminate: Signal,
    interrupt: Signal,
    controls: Controls,
}

/// SIGHUP (reload) and SIGUSR1 (summary), for [`run`].
#[derive(Debug)]
pub struct Controls {
    hangup: Signal,
    user1: Signal,
}

impl Signals {
    /// # Errors
    ///
    /// A handler cannot be set up; a server that cannot be stopped or
    /// reloaded gracefully should not start.
    pub fn new() -> io::Result<Signals> {
        Ok(Signals {
            terminate: signal(SignalKind::terminate())?,
            interrupt: signal(SignalKind::interrupt())?,
            controls: Controls {
                hangup: signal(SignalKind::hangup())?,
                user1: signal(SignalKind::user_defined1())?,
            },
        })
    }

    /// A future that cancels `shutdown` at the first SIGTERM or SIGINT, and
    /// the controls for [`run`].
    pub fn split(self, shutdown: CancellationToken) -> (impl Future<Output = ()>, Controls) {
        let Signals {
            mut terminate,
            mut interrupt,
            controls,
        } = self;
        let stop = async move {
            tokio::select! {
                _ = terminate.recv() => tracing::info!("SIGTERM, shutting down"),
                _ = interrupt.recv() => tracing::info!("SIGINT, shutting down"),
                () = shutdown.cancelled() => {}
            }
            shutdown.cancel();
        };
        (stop, controls)
    }
}

#[cfg(test)]
mod tests;
