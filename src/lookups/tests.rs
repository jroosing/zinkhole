//! Answers through [`Lookups::find`], with a [`Forwarder`] in memory: no
//! sockets.

use std::net::Ipv4Addr;
use std::sync::Arc;

use hickory_proto::op::Query;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};

use super::*;
use crate::stub::{Scripted, TestForwarder};

const FRESH: Ipv4Addr = Ipv4Addr::new(1, 2, 3, 4);
const OLD: Ipv4Addr = Ipv4Addr::new(5, 6, 7, 8);

/// Lookups with two slots.
fn lookups(scripted: Scripted) -> Arc<Lookups<TestForwarder>> {
    let config = Config::parse("[upstream]\nservers = [\"9.9.9.9\"]\nmax_in_flight = 2\n").unwrap();
    Arc::new(Lookups::new(&config, TestForwarder::new(scripted)))
}

fn query(name: &str, qtype: RecordType) -> Message {
    let mut query = Message::query();
    query.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    query
}

async fn find(lookups: &Lookups<TestForwarder>, name: &str) -> Found {
    lookups
        .find(&query(name, RecordType::A), Target::Upstream)
        .await
}

/// The same from a task of its own.
fn finding(
    lookups: &Arc<Lookups<TestForwarder>>,
    name: &'static str,
) -> tokio::task::JoinHandle<Found> {
    let lookups = Arc::clone(lookups);
    tokio::spawn(async move { find(&lookups, name).await })
}

/// Caches [`OLD`] for `name`, expired ten minutes ago: within the 24 hours it
/// can be served stale.
fn store_expired(lookups: &Lookups<TestForwarder>, name: &str) {
    let query = query(name, RecordType::A);
    let mut old = answer::response(&query, ResponseCode::NoError);
    let owner = query.queries[0].name().clone();
    old.answers
        .push(Record::from_rdata(owner, 60, RData::A(A(OLD))));
    let then = Instant::now().checked_sub(Duration::from_mins(11)).unwrap();
    lookups
        .cache
        .store(Key::of(&query, None).unwrap(), &old, then);
}

fn first_a(answer: &Message) -> Option<Ipv4Addr> {
    answer.answers.iter().find_map(|record| match record.data {
        RData::A(A(ip)) => Some(ip),
        _ => None,
    })
}

fn is_fresh(found: &Found) -> bool {
    matches!(found, Found::Fresh(answer) if first_a(answer) == Some(FRESH))
}

fn is_cached(found: &Found) -> bool {
    matches!(found, Found::Cached(answer) if first_a(answer) == Some(FRESH))
}

fn is_stale(found: &Found) -> bool {
    matches!(found, Found::Cached(answer)
        if first_a(answer) == Some(OLD) && answer.answers[0].ttl == crate::cache::STALE_TTL)
}

#[tokio::test]
async fn a_miss_asks_upstream_and_the_next_one_gets_the_cached_answer() {
    let l = lookups(Scripted::Answer);
    assert!(is_fresh(&find(&l, "example.com.").await));
    assert!(is_cached(&find(&l, "EXAMPLE.com.").await));
    assert_eq!(l.forwarder().calls(), 1);
}

#[tokio::test]
async fn a_forwarded_zones_answers_are_kept_apart_from_the_upstream_servers() {
    let l = lookups(Scripted::Answer);
    let q = query("nas.home.example.", RecordType::A);
    let zone = Target::Zone("192.168.1.1:53".parse().unwrap());
    let other = Target::Zone("192.168.1.2:53".parse().unwrap());
    for target in [Target::Upstream, zone, other] {
        assert!(is_fresh(&l.find(&q, target).await), "{target:?}");
        assert!(is_cached(&l.find(&q, target).await), "{target:?}");
    }
    let asked: Vec<Target> = l
        .forwarder()
        .sent
        .lock()
        .unwrap()
        .iter()
        .map(|(_, target)| *target)
        .collect();
    assert_eq!(asked, [Target::Upstream, zone, other]);
}

#[tokio::test]
async fn when_no_server_answers_an_expired_answer_is_served_stale_else_nothing() {
    for scripted in [Scripted::Fail, Scripted::ServFail] {
        let l = lookups(scripted);
        assert_eq!(find(&l, "example.com.").await, Found::Nothing);
        store_expired(&l, "other.example.");
        assert!(is_stale(&find(&l, "other.example.").await), "{scripted:?}");
        // Also for a question that failed a moment ago.
        store_expired(&l, "example.com.");
        assert!(is_stale(&find(&l, "example.com.").await), "{scripted:?}");
        assert_eq!(l.forwarder().calls(), 2, "{scripted:?}");
    }
}

#[tokio::test]
async fn a_bogus_answer_is_never_cached_and_never_replaced_by_a_stale_one() {
    let l = lookups(Scripted::Bogus);
    // Would be served stale if no server answered.
    store_expired(&l, "example.com.");
    assert_eq!(find(&l, "example.com.").await, Found::Bogus);
    assert_eq!(find(&l, "example.com.").await, Found::Bogus);
}

#[tokio::test]
async fn a_question_that_failed_is_not_asked_again_at_once() {
    for (scripted, expected) in [
        (Scripted::Fail, Found::Nothing),
        (Scripted::ServFail, Found::Nothing),
        (Scripted::Bogus, Found::Bogus),
    ] {
        let l = lookups(scripted);
        for _ in 0..3 {
            assert_eq!(find(&l, "example.com.").await, expected, "{scripted:?}");
        }
        assert_eq!(l.forwarder().calls(), 1, "{scripted:?}: asked once");
        // Other questions are asked as usual.
        l.forwarder().set(Scripted::Answer);
        assert!(is_fresh(&find(&l, "other.example.").await));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_every_slot_busy_a_miss_fails_at_once_or_gets_a_stale_answer() {
    let l = lookups(Scripted::Slow(Duration::from_millis(500)));
    let slow = [finding(&l, "slow0.example."), finding(&l, "slow1.example.")];
    tokio::time::sleep(Duration::from_millis(100)).await;

    let started = Instant::now();
    assert_eq!(find(&l, "third.example.").await, Found::Nothing);
    store_expired(&l, "stale.example.");
    assert!(is_stale(&find(&l, "stale.example.").await));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "neither waited for a slot"
    );

    for task in slow {
        assert!(is_fresh(&task.await.unwrap()));
    }
    // The slots are free again, and a busy moment is no failure to remember.
    l.forwarder().set(Scripted::Answer);
    assert!(is_fresh(&find(&l, "third.example.").await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_for_a_question_already_asked_wait_for_its_answer() {
    // Two slots, and twenty queries: none fails for want of a slot.
    let l = lookups(Scripted::Slow(Duration::from_millis(200)));
    let asking: Vec<_> = (0..20).map(|_| finding(&l, "example.com.")).collect();
    for task in asking {
        assert!(is_fresh(&task.await.unwrap()));
    }
    assert_eq!(l.forwarder().calls(), 1, "asked upstream once");

    // Another question is another lookup, and so is the same one once the
    // answer is in: then it comes from the cache.
    let other = query("example.com.", RecordType::AAAA);
    assert!(matches!(
        l.find(&other, Target::Upstream).await,
        Found::Fresh(_)
    ));
    assert!(is_cached(&find(&l, "example.com.").await));
    assert_eq!(l.forwarder().calls(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_waiting_on_a_lookup_that_is_canceled_fail_at_once_and_the_next_one_asks() {
    let l = lookups(Scripted::Slow(Duration::from_secs(30)));
    let first = finding(&l, "example.com.");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let waiting = finding(&l, "example.com.");
    tokio::time::sleep(Duration::from_millis(100)).await;
    first.abort();
    let found = tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("not left waiting")
        .unwrap();
    assert_eq!(found, Found::Nothing);

    // Nothing is left behind: the slot is free, and the question is asked
    // anew (a canceled lookup is no failure to remember).
    l.forwarder().set(Scripted::Answer);
    assert!(is_fresh(&find(&l, "example.com.").await));
    assert_eq!(l.forwarder().calls(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_so_many_queries_wait_for_one_answer_and_the_rest_fail_at_once() {
    let l = lookups(Scripted::Slow(Duration::from_secs(1)));
    let asking: Vec<_> = (0..=MAX_WAITING)
        .map(|_| finding(&l, "example.com."))
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    assert_eq!(find(&l, "example.com.").await, Found::Nothing);
    store_expired(&l, "example.com.");
    assert!(is_stale(&find(&l, "example.com.").await));
    assert!(started.elapsed() < Duration::from_millis(300));

    // Those that wait get the answer, and leave their places to others.
    for task in asking {
        assert!(is_fresh(&task.await.unwrap()));
    }
    assert_eq!(l.forwarder().calls(), 1);
    assert_eq!(l.waiting.available_permits(), MAX_WAITING);
}
