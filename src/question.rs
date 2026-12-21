//! What is asked of an upstream server: one [`Question`]. Everything an
//! answer depends on is in it, and the query a server gets is made from it
//! and nothing else. So queries that share an answer, from the cache or from
//! a lookup under way, are exactly those that would have been sent as the
//! same query.

use std::net::SocketAddr;

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{LowerName, Name, RecordType};

use crate::answer;

/// Where a query that zinkhole cannot answer itself goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Target {
    /// The upstream servers, with failover.
    Upstream,
    /// A forwarded zone's server (plain DNS), alone.
    Zone(SocketAddr),
}

/// A question for an upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Question {
    pub name: LowerName,
    pub qtype: RecordType,
    /// Whether the client used EDNS.
    pub edns: bool,
    /// DO: the client wants the DNSSEC records.
    pub dnssec_ok: bool,
    /// CD: the client wants the answer whether or not it validates.
    pub checking_disabled: bool,
    /// Who is asked. A Reload or a Sync that changes the forwarded zones
    /// then misses the old answers instead of serving them.
    pub target: Target,
}

impl Question {
    /// What `target` is asked for the client's `query`. None if the query
    /// has no question.
    #[must_use]
    pub fn of(query: &Message, target: Target) -> Option<Question> {
        let question = query.queries.first()?;
        Some(Question {
            name: LowerName::new(question.name()),
            qtype: question.query_type(),
            edns: query.edns.is_some(),
            dnssec_ok: query
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking_disabled: query.metadata.checking_disabled,
            target,
        })
    }

    /// The query to send: with a fresh OPT record without options (if the
    /// client sent one), so client cookies and client subnet never leave the
    /// network. Always RD (zinkhole is a forwarder: a client's RD=0 would
    /// fetch a referral for everyone) and AD (so the answer says whether the
    /// server validated it; `answer::for_client` decides per client whether
    /// to show that).
    #[must_use]
    pub fn to_query(&self) -> Message {
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.metadata.authentic_data = true;
        query.metadata.checking_disabled = self.checking_disabled;
        query.add_query(Query::query(Name::from(&self.name), self.qtype));
        query.edns = self.edns.then(|| answer::fresh_edns(self.dnssec_ok));
        query
    }
}

/// The question a plain client asks for the A records of `name`, for tests.
#[cfg(test)]
pub(crate) fn question(name: &str, target: Target) -> Question {
    let mut query = Message::query();
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    Question::of(&query, target).unwrap()
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::Edns;

    use super::*;

    fn query(name: &str) -> Message {
        let mut query = Message::query();
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
        query
    }

    #[test]
    fn what_an_answer_depends_on_makes_another_question_and_nothing_else_does() {
        let plain = query("example.com.");
        let of = |query: &Message| Question::of(query, Target::Upstream).unwrap();

        let mut same = query("EXAMPLE.com.");
        same.metadata.recursion_desired = !plain.metadata.recursion_desired;
        same.metadata.authentic_data = !plain.metadata.authentic_data;
        assert_eq!(of(&same), of(&plain));

        let mut edns = plain.clone();
        edns.edns = Some(Edns::new());
        let mut dnssec_ok = plain.clone();
        dnssec_ok.edns = Some(answer::fresh_edns(true));
        let mut checking_disabled = plain.clone();
        checking_disabled.metadata.checking_disabled = true;
        let zone = Question::of(&plain, Target::Zone("10.0.0.1:53".parse().unwrap())).unwrap();
        let all = [
            of(&plain),
            of(&edns),
            of(&dnssec_ok),
            of(&checking_disabled),
            zone,
        ];
        for (i, one) in all.iter().enumerate() {
            for other in &all[i + 1..] {
                assert_ne!(one, other);
            }
        }
        assert_eq!(Question::of(&Message::query(), Target::Upstream), None);
    }

    #[test]
    fn the_query_sent_asks_the_question_and_says_nothing_of_the_client() {
        let mut client = query("Example.COM.");
        client.metadata.checking_disabled = true;
        let mut edns = Edns::new();
        edns.set_max_payload(4096);
        edns.set_dnssec_ok(true);
        edns.options_mut()
            .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                10,
                vec![1; 8],
            ));
        client.edns = Some(edns);

        let question = Question::of(&client, Target::Upstream).unwrap();
        let sent = question.to_query();
        assert_eq!(sent.queries[0].name().to_string(), "example.com.");
        assert!(sent.metadata.recursion_desired && sent.metadata.authentic_data);
        assert!(sent.metadata.checking_disabled);
        let edns = sent.edns.as_ref().unwrap();
        assert!(edns.flags().dnssec_ok && edns.options().as_ref().is_empty());
        assert_eq!(edns.max_payload(), answer::EDNS_PAYLOAD);
        // Asked again, it is the same question.
        assert_eq!(Question::of(&sent, Target::Upstream), Some(question));
    }
}
