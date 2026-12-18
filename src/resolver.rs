//! Decides how each query is answered. The query pipeline, in order:
//!
//! ```text
//! 1. client not allowed               → dropped (UDP) or REFUSED (TCP)
//! 2. local record, or PTR for one     → local answer
//! 3. blocked (allow rules win)        → zero addresses or NXDOMAIN
//! 4. forwarded zone                   → as 6–7, with the zone's server
//! 5. private name                     → NXDOMAIN
//! 6. cached answer                    → cached answer
//! 7. upstream servers                 → forwarded answer (then cached), or a
//!                                       stale cached one if none answers
//! ```
//!
//! Steps 2–5 are the Policy's decision and steps 6–7 are [`Lookups`]; this
//! module turns what they say into a response.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

use crate::answer;
use crate::clients::AllowedClients;
use crate::lookups::{Forwarder, Found, Lookups, Target};
use crate::metrics::Queries;
use crate::name::DomainName;
use crate::policy::{Decision, Policy};

/// Defines [`Outcome`] from one list of its variants and their names, so
/// that none can be missing from [`Outcome::ALL`], which the counters and
/// the Metrics go by.
macro_rules! outcomes {
    ($($(#[$doc:meta])* $variant:ident => $name:literal,)+) => {
        /// How a single query was answered.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Outcome {
            $($(#[$doc])* $variant,)+
        }

        impl Outcome {
            /// Every Outcome, in the order the Metrics show them.
            pub const ALL: [Outcome; [$(Outcome::$variant),+].len()] = [$(Outcome::$variant),+];

            /// Its name in the Metrics and the log.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Outcome::$variant => $name,)+
                }
            }
        }
    };
}

outcomes! {
    Local => "local",
    Blocked => "blocked",
    Private => "private",
    Cached => "cached",
    Forwarded => "forwarded",
    Failed => "failed",
    /// The upstream answer's DNSSEC signatures do not hold (`upstream.dnssec
    /// = "validate"`): SERVFAIL.
    Bogus => "bogus",
    Refused => "refused",
    Invalid => "invalid",
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the query arrived. Over UDP a client's address is unproven and the
/// answer must fit the client's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// The response to send, if any, and how the query was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// None: send nothing.
    pub response: Option<Vec<u8>>,
    pub outcome: Outcome,
}

#[derive(Debug)]
pub struct Resolver<F> {
    policy: Arc<Policy>,
    lookups: Lookups<F>,
    allowed: AllowedClients,
    queries: Queries,
    /// One log line per query (`log.queries`).
    log_queries: AtomicBool,
}

impl<F: Forwarder> Resolver<F> {
    #[must_use]
    pub fn new(policy: Arc<Policy>, lookups: Lookups<F>, allowed: AllowedClients) -> Self {
        Resolver {
            policy,
            lookups,
            allowed,
            queries: Queries::default(),
            log_queries: AtomicBool::new(false),
        }
    }

    /// The queries answered since start, per Outcome.
    #[must_use]
    pub fn queries(&self) -> &Queries {
        &self.queries
    }

    /// Turns the per-query log on or off.
    pub fn log_queries(&self, on: bool) {
        self.log_queries.store(on, Ordering::Relaxed);
    }

    #[must_use]
    pub fn policy(&self) -> &Arc<Policy> {
        &self.policy
    }

    #[must_use]
    pub fn lookups(&self) -> &Lookups<F> {
        &self.lookups
    }

    /// The clients that may query.
    #[must_use]
    pub fn allowed_clients(&self) -> &AllowedClients {
        &self.allowed
    }

    /// Answers one query from `client`, and counts and logs it.
    pub async fn handle(&self, query: &[u8], client: IpAddr, transport: Transport) -> Reply {
        let started = Instant::now();
        let (reply, message) = self.answer(query, client, transport).await;
        let question = message.as_ref().and_then(|message| message.queries.first());
        self.record(client, question, reply.outcome, started);
        reply
    }

    /// True if a UDP query from `client` is to be dropped without reading it,
    /// because the client may not query: it is counted and logged as refused,
    /// as it would be had it come as far as [`Resolver::handle`].
    pub fn drops_unread(&self, client: IpAddr) -> bool {
        let drop = !self.allowed.allow(client);
        if drop {
            self.record(client, None, Outcome::Refused, Instant::now());
        }
        drop
    }

    /// Counts a query answered with `outcome`, and logs it if the query log
    /// is on.
    fn record(&self, client: IpAddr, question: Option<&Query>, outcome: Outcome, started: Instant) {
        self.queries.record(outcome);
        if self.log_queries.load(Ordering::Relaxed) {
            tracing::info!(
                target: "zinkhole::query",
                %client,
                name = %question.map_or_else(|| "-".to_owned(), |q| shown_name(q.name())),
                r#type = %question.map_or_else(|| "-".to_owned(), |q| q.query_type().to_string()),
                %outcome,
                micros = started.elapsed().as_micros(),
            );
        }
    }

    /// The reply, and the query if it could be read.
    async fn answer(
        &self,
        query: &[u8],
        client: IpAddr,
        transport: Transport,
    ) -> (Reply, Option<Message>) {
        if !self.allowed.allow(client) {
            // Over UDP the source is unproven: answering would let anyone aim
            // packets at a third party.
            let response = match transport {
                Transport::Udp => None,
                Transport::Tcp => answer::header_only(query, ResponseCode::Refused),
            };
            let reply = Reply {
                response,
                outcome: Outcome::Refused,
            };
            return (reply, None);
        }
        let Ok(message) = Message::from_vec(query) else {
            let reply = Reply {
                response: answer::header_only(query, ResponseCode::FormErr),
                outcome: Outcome::Invalid,
            };
            return (reply, None);
        };
        let reply = match self.resolve(&message).await {
            Ok((response, outcome)) => Reply {
                response: encode(&message, &response, transport),
                outcome,
            },
            Err(Dropped) => Reply {
                response: None,
                outcome: Outcome::Invalid,
            },
        };
        (reply, Some(message))
    }

    async fn resolve(&self, query: &Message) -> Result<(Message, Outcome), Dropped> {
        if query.metadata.message_type != MessageType::Query {
            return Err(Dropped);
        }
        if query.metadata.op_code != OpCode::Query {
            return Ok((
                answer::response(query, ResponseCode::NotImp),
                Outcome::Invalid,
            ));
        }
        let [question] = query.queries.as_slice() else {
            return Ok((
                answer::response(query, ResponseCode::FormErr),
                Outcome::Invalid,
            ));
        };
        let qtype = question.query_type();
        if question.query_class() != DNSClass::IN
            || matches!(qtype, RecordType::AXFR | RecordType::IXFR)
        {
            return Ok((
                answer::response(query, ResponseCode::Refused),
                Outcome::Refused,
            ));
        }
        let Some(name) = DomainName::from_wire(question.name()) else {
            return Ok((
                answer::response(query, ResponseCode::Refused),
                Outcome::Invalid,
            ));
        };
        Ok(match self.policy.decide(&name, qtype) {
            Decision::Local { addresses, ttl } => (
                answer::addresses(query, &addresses, ttl, true),
                Outcome::Local,
            ),
            Decision::Reverse { host, ttl } => (answer::reverse(query, &host, ttl), Outcome::Local),
            Decision::Blocked(blocked) => (answer::blocked(query, blocked), Outcome::Blocked),
            Decision::Private { ttl } => (
                answer::negative(query, ResponseCode::NXDomain, ttl),
                Outcome::Private,
            ),
            Decision::Forward { server } => self.look_up(query, &name, Target::Zone(server)).await,
            Decision::Upstream => self.look_up(query, &name, Target::Upstream).await,
        })
    }

    /// Steps 6 and 7.
    async fn look_up(
        &self,
        query: &Message,
        name: &DomainName,
        target: Target,
    ) -> (Message, Outcome) {
        let failed = |outcome| (answer::response(query, ResponseCode::ServFail), outcome);
        // The aliases are checked on every answer, cached ones too, so a
        // Reload that changes the rules applies at once.
        match self.lookups.find(query, target).await {
            Found::Fresh(fresh) => self.alias_checked(query, name, fresh, Outcome::Forwarded),
            Found::Cached(cached) => self.alias_checked(query, name, cached, Outcome::Cached),
            Found::Nothing => failed(Outcome::Failed),
            Found::Bogus => failed(Outcome::Bogus),
        }
    }

    /// `answer` for the client, unless a CNAME in it makes `name` an alias of
    /// a blocked name: then the block response (ADR-0001).
    fn alias_checked(
        &self,
        query: &Message,
        name: &DomainName,
        upstream: Message,
        outcome: Outcome,
    ) -> (Message, Outcome) {
        let blocked = upstream
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::CNAME(target) => DomainName::from_wire(&target.0)
                    .and_then(|target| self.policy.block_alias(name, &target)),
                _ => None,
            });
        match blocked {
            Some(blocked) => (answer::blocked(query, blocked), Outcome::Blocked),
            None => (answer::for_client(query, upstream), outcome),
        }
    }
}

/// The query was not a query: send nothing.
struct Dropped;

/// `name` for the query log: as the client wrote it, without the root dot.
fn shown_name(name: &Name) -> String {
    let mut text = name.to_string();
    if text.len() > 1 && text.ends_with('.') {
        text.pop();
    }
    text
}

/// The response's bytes, truncated (TC, no records) when too large for a UDP
/// client. If it cannot be encoded at all, SERVFAIL.
fn encode(query: &Message, response: &Message, transport: Transport) -> Option<Vec<u8>> {
    let Ok(bytes) = response.to_vec() else {
        return answer::response(query, ResponseCode::ServFail)
            .to_vec()
            .ok();
    };
    if transport == Transport::Udp && bytes.len() > answer::max_udp_size(query) {
        return answer::truncated(response).to_vec().ok();
    }
    Some(bytes)
}

#[cfg(test)]
mod tests;
