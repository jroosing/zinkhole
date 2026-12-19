//! Answers from the upstream servers, for what the Policy does not decide
//! (steps 6 and 7 of the query pipeline): from the cache, else from the
//! servers behind the [`Forwarder`], else a stale answer.
//!
//! The servers are spared what a busy network would send them: queries for a
//! question already being asked wait for that answer instead of asking again,
//! and a question no server answered (or whose answer was bogus) is not asked
//! again for [`FAILURE_TTL`]. Nor does a query wait for a server to be free:
//! with `upstream.max_in_flight` questions under way, the next one fails at
//! once, and so does a query that would be one too many waiting for the
//! answer to another ([`MAX_WAITING`]).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use tokio::sync::{Semaphore, watch};

use crate::answer;
use crate::cache::{Cache, Key};
use crate::config::Config;

/// Where a query that zinkhole cannot answer itself goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The upstream servers, with failover.
    Upstream,
    /// A forwarded zone's server (plain DNS), alone.
    Zone(SocketAddr),
}

impl Target {
    /// The forwarded zone's server, if it is one.
    fn zone(self) -> Option<SocketAddr> {
        match self {
            Target::Upstream => None,
            Target::Zone(server) => Some(server),
        }
    }
}

/// Why there is no answer to forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForwardError {
    #[error("no server answered")]
    NoAnswer,
    /// An answer came, but its DNSSEC signatures do not hold.
    #[error("the answer is bogus: its DNSSEC signatures do not hold")]
    Bogus,
}

/// Asks servers for the answers zinkhole does not have.
pub trait Forwarder: Send + Sync {
    /// The answer of `target` to `query`, which holds the client's question,
    /// its RD and CD flags, and EDNS without options. Implementations make
    /// sure the answer is to exactly this question.
    fn forward(
        &self,
        query: Message,
        target: Target,
    ) -> impl Future<Output = Result<Message, ForwardError>> + Send;
}

/// What a question came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// A server's answer, as it came.
    Fresh(Message),
    /// An answer from the cache: with its TTLs lowered by its age, or a stale
    /// one because no server answered.
    Cached(Message),
    /// No server answered, and there is no stale answer.
    Nothing,
    /// The answer's DNSSEC signatures do not hold.
    Bogus,
}

/// How long a question that no upstream server answered, or whose answer was
/// bogus, is answered without asking again: a stale answer or SERVFAIL. A
/// failing name then costs the upstream servers one query per question this
/// often, not one per client query.
pub const FAILURE_TTL: Duration = Duration::from_secs(5);
/// The most failed questions remembered at once.
const MAX_FAILURES: u64 = 10_000;

/// The most queries that wait for the answers to other queries. Without a
/// limit, a flood of queries for one slow name would fill the memory.
pub const MAX_WAITING: usize = 512;

/// What an upstream lookup came to, for every query that waited on it.
type Fetched = Result<Message, ForwardError>;

/// The upstream lookups under way, by question: queries for one of these
/// wait for its answer.
type Pending = Mutex<HashMap<Key, watch::Receiver<Option<Fetched>>>>;

/// The cache and the upstream servers behind it.
#[derive(Debug)]
pub struct Lookups<F> {
    cache: Cache,
    forwarder: F,
    /// Upstream exchanges at once.
    in_flight: Semaphore,
    /// The upstream lookups under way.
    pending: Pending,
    /// Queries that wait for one of those, of [`MAX_WAITING`].
    waiting: Semaphore,
    /// Questions whose last lookup failed, for [`FAILURE_TTL`].
    failures: moka::sync::Cache<Key, ForwardError>,
}

impl<F: Forwarder> Lookups<F> {
    /// Lookups with the `[cache]` and `upstream.max_in_flight` of `config`,
    /// asking `forwarder` what is not in the cache.
    #[must_use]
    pub fn new(config: &Config, forwarder: F) -> Lookups<F> {
        Lookups {
            cache: Cache::new(&config.cache),
            forwarder,
            in_flight: Semaphore::new(
                usize::try_from(config.upstream.max_in_flight).unwrap_or(Semaphore::MAX_PERMITS),
            ),
            pending: Mutex::new(HashMap::new()),
            waiting: Semaphore::new(MAX_WAITING),
            failures: moka::sync::Cache::builder()
                .max_capacity(MAX_FAILURES)
                .time_to_live(FAILURE_TTL)
                .build(),
        }
    }

    #[must_use]
    pub fn forwarder(&self) -> &F {
        &self.forwarder
    }

    /// The answers in the cache.
    #[must_use]
    pub fn cache_entries(&self) -> u64 {
        self.cache.entry_count()
    }

    /// What `target` answers to the question in `query`, or answered before.
    /// Aliases are the caller's to check, on every answer: the cache has them
    /// as they came.
    pub async fn find(&self, query: &Message, target: Target) -> Found {
        let Some(key) = Key::of(query, target.zone()) else {
            return Found::Nothing;
        };
        if let Some(cached) = self.cache.lookup(&key, Instant::now()) {
            return Found::Cached(cached);
        }
        // Boxed: what asking upstream needs to keep across its awaits would
        // otherwise make every query's task larger, cache hits included.
        Box::pin(self.ask(query, target, key)).await
    }

    /// A miss: the answer of `target`, shared with the other queries for
    /// `key` meanwhile, else a stale answer.
    async fn ask(&self, query: &Message, target: Target, key: Key) -> Found {
        // Failed a moment ago: asking again so soon would most likely fail
        // too, and adds to the load that made it fail.
        let fetched = match self.failures.get(&key) {
            Some(failure) => Err(failure),
            None => match self.lookup(&key) {
                // Asked already: its answer is this query's too.
                Lookup::Join(mut answer, _place) => match answer.wait_for(Option::is_some).await {
                    Ok(fetched) => fetched.clone().unwrap_or(Err(ForwardError::NoAnswer)),
                    // The lookup was abandoned (the server is stopping).
                    Err(_) => Err(ForwardError::NoAnswer),
                },
                Lookup::Lead(lead) => {
                    let fetched = self.fetch(query, target, &key).await;
                    lead.done(&fetched);
                    fetched
                }
                // A full pool fails at once (ADR-0001): local and cached
                // answers never wait behind upstream ones, and an outage
                // cannot grow memory. A pool full of exchanges that time
                // out is an outage: a stale answer helps.
                Lookup::Busy => Err(ForwardError::NoAnswer),
            },
        };
        match fetched {
            Ok(fresh) => Found::Fresh(fresh),
            // One that expired less than `serve_stale_hours` ago (RFC 8767).
            Err(ForwardError::NoAnswer) => self
                .cache
                .lookup_stale(&key, Instant::now())
                .map_or(Found::Nothing, Found::Cached),
            // Forged or broken: never cached, and no stale answer stands in
            // for it either (the name may be under attack right now).
            Err(ForwardError::Bogus) => Found::Bogus,
        }
    }

    /// Who asks upstream for `key`: this query, or the one already asking.
    fn lookup(&self, key: &Key) -> Lookup<'_> {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(answer) = pending.get(key) {
            return match self.waiting.try_acquire() {
                Ok(place) => Lookup::Join(answer.clone(), place),
                Err(_) => Lookup::Busy,
            };
        }
        let Ok(permit) = self.in_flight.try_acquire() else {
            return Lookup::Busy;
        };
        let (answer, waiting) = watch::channel(None);
        pending.insert(key.clone(), waiting);
        Lookup::Lead(Lead {
            pending: &self.pending,
            key: key.clone(),
            answer,
            _permit: permit,
        })
    }

    /// Asks `target`, and keeps what it answers: an answer in the cache, a
    /// failure for [`FAILURE_TTL`].
    async fn fetch(&self, query: &Message, target: Target, key: &Key) -> Fetched {
        let fetched = match self.forwarder.forward(upstream_query(query), target).await {
            // The upstream server could not get an answer either (its
            // authoritative servers are down, say): as good as none, so a
            // stale answer helps (RFC 8767), and it counts as failed.
            Ok(fresh) if fresh.metadata.response_code == ResponseCode::ServFail => {
                Err(ForwardError::NoAnswer)
            }
            fetched => fetched,
        };
        match &fetched {
            Ok(fresh) => self.cache.store(key.clone(), fresh, Instant::now()),
            Err(failure) => self.failures.insert(key.clone(), *failure),
        }
        fetched
    }
}

/// Who asks upstream for a question.
enum Lookup<'a> {
    /// Another query is asking: wait for its answer, in this place.
    Join(
        watch::Receiver<Option<Fetched>>,
        tokio::sync::SemaphorePermit<'a>,
    ),
    /// This query asks, and tells the others.
    Lead(Lead<'a>),
    /// Nobody is asking and every upstream slot is taken, or too many wait
    /// for an answer already.
    Busy,
}

/// The query that asks upstream for a question, on behalf of every query
/// for it meanwhile. Holds an upstream slot. When dropped, the question is
/// no longer under way: queries after that ask anew, and those still
/// waiting without an answer (the asking query was canceled) are told it
/// failed.
struct Lead<'a> {
    pending: &'a Pending,
    key: Key,
    answer: watch::Sender<Option<Fetched>>,
    _permit: tokio::sync::SemaphorePermit<'a>,
}

impl Lead<'_> {
    /// Tells the waiting queries what the lookup came to.
    fn done(self, fetched: &Fetched) {
        self.answer.send_replace(Some(fetched.clone()));
    }
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
    }
}

/// What is sent upstream: the client's question and CD, and a fresh OPT
/// record (if the client sent one) without options, so client cookies and
/// client subnet never leave the network, and answers are safe to share
/// between clients through the cache. Always RD (zinkhole is a forwarder:
/// a client's RD=0 would fetch a referral for everyone) and AD (so the
/// answer says whether the upstream validated it; `answer::for_client`
/// decides per client whether to show that).
fn upstream_query(query: &Message) -> Message {
    let mut upstream = Message::query();
    upstream.metadata.recursion_desired = true;
    upstream.metadata.checking_disabled = query.metadata.checking_disabled;
    upstream.metadata.authentic_data = true;
    upstream.queries.clone_from(&query.queries);
    upstream.edns = query
        .edns
        .as_ref()
        .map(|edns| answer::fresh_edns(edns.flags().dnssec_ok));
    upstream
}

#[cfg(test)]
mod tests;
