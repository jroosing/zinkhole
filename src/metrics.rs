//! The Metrics (ADR-0001): the counters and status types the parts of an
//! instance keep, each its own, and the Prometheus text exposition of them.
//! Kept in memory only; a restart starts them from zero.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::lists::{self, Lists, LoadedSource};
use crate::policy::Counts;
use crate::resolver::Outcome;

/// Queries answered since start, per Outcome.
#[derive(Debug, Default)]
pub struct Queries {
    counts: [AtomicU64; Outcome::ALL.len()],
}

impl Queries {
    pub fn record(&self, outcome: Outcome) {
        if let Some(count) = self.counts.get(outcome as usize) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[must_use]
    pub fn count(&self, outcome: Outcome) -> u64 {
        self.counts
            .get(outcome as usize)
            .map_or(0, |count| count.load(Ordering::Relaxed))
    }

    /// Every Outcome with its count, in [`Outcome::ALL`] order.
    pub fn counts(&self) -> impl Iterator<Item = (Outcome, u64)> + '_ {
        Outcome::ALL
            .into_iter()
            .map(|outcome| (outcome, self.count(outcome)))
    }

    #[must_use]
    pub fn total(&self) -> u64 {
        self.counts().map(|(_, count)| count).sum()
    }
}

/// The upper bounds of the answer-time buckets; slower answers go in the
/// last, unbounded one.
pub const ANSWER_TIME_BUCKETS: [Duration; 10] = [
    Duration::from_millis(5),
    Duration::from_millis(10),
    Duration::from_millis(25),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_millis(2500),
    Duration::from_secs(5),
];

/// Durations counted in [`ANSWER_TIME_BUCKETS`].
#[derive(Debug, Default)]
pub struct Histogram {
    /// Per bucket, not cumulative; the last is beyond every bound.
    counts: [AtomicU64; ANSWER_TIME_BUCKETS.len() + 1],
    sum_micros: AtomicU64,
}

impl Histogram {
    pub fn record(&self, duration: Duration) {
        let bucket = ANSWER_TIME_BUCKETS
            .iter()
            .position(|&bound| duration <= bound)
            .unwrap_or(ANSWER_TIME_BUCKETS.len());
        if let Some(count) = self.counts.get(bucket) {
            count.fetch_add(1, Ordering::Relaxed);
        }
        let micros = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    #[must_use]
    pub fn snapshot(&self) -> HistogramSnapshot {
        HistogramSnapshot {
            counts: self
                .counts
                .iter()
                .map(|count| count.load(Ordering::Relaxed))
                .collect(),
            sum: Duration::from_micros(self.sum_micros.load(Ordering::Relaxed)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistogramSnapshot {
    /// Per bucket of [`ANSWER_TIME_BUCKETS`], then beyond them.
    pub counts: Vec<u64>,
    pub sum: Duration,
}

impl HistogramSnapshot {
    #[must_use]
    pub fn count(&self) -> u64 {
        self.counts.iter().sum()
    }
}

/// When the lists load.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RefreshStatus {
    /// When complete lists were last put in force.
    pub last_complete_load: Option<SystemTime>,
    /// None while a load runs, and with none scheduled.
    pub next_load: Option<SystemTime>,
}

/// How syncing goes: what there is to say depends on the sync role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncStatus {
    Alone,
    /// When each replica last fetched the settings.
    Origin(BTreeMap<IpAddr, SystemTime>),
    Replica(ReplicaStatus),
}

/// How a replica's syncing goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicaStatus {
    /// When it last had the settings its origin serves in force.
    pub last_sync: Option<SystemTime>,
    pub failures_in_a_row: u64,
    /// It reaches its origin, but refuses the settings served there.
    pub rejected: bool,
    /// What it has in force is saved, or can be.
    pub saved: bool,
}

fn unix_seconds(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// One upstream server, as the Metrics show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMetrics {
    /// As configured, such as `https://dns.quad9.net/dns-query (9.9.9.9)`.
    pub name: String,
    pub preferred: bool,
    pub failures: u64,
    /// Its count is the number of answers.
    pub answer_times: HistogramSnapshot,
}

/// Everything shown at one scrape.
#[derive(Debug)]
pub struct Snapshot<'a> {
    pub started: SystemTime,
    pub queries: &'a Queries,
    pub upstream: Vec<ServerMetrics>,
    pub counts: Counts,
    pub cache_entries: u64,
    pub lists: Arc<Lists>,
    pub refresh: RefreshStatus,
    pub sync: SyncStatus,
}

/// `snapshot` in the Prometheus text format (version 0.0.4).
#[must_use]
pub fn render(snapshot: &Snapshot<'_>) -> String {
    let mut out = Exposition::default();
    out.family("zinkhole_build_info", "gauge", "The running version.");
    out.sample(
        "zinkhole_build_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );
    out.family(
        "zinkhole_start_time_seconds",
        "gauge",
        "When the instance started, in seconds since the Unix epoch.",
    );
    out.sample(
        "zinkhole_start_time_seconds",
        &[],
        unix_seconds(snapshot.started),
    );

    out.family(
        "zinkhole_queries_total",
        "counter",
        "Queries answered since start, per Outcome.",
    );
    for (outcome, count) in snapshot.queries.counts() {
        out.sample(
            "zinkhole_queries_total",
            &[("outcome", outcome.as_str())],
            count,
        );
    }

    render_upstream(&mut out, &snapshot.upstream);

    let gauges = [
        (
            "zinkhole_blocked_domains",
            "Domains blocked by the lists in force (not the inline rules).",
            snapshot.counts.blocked_domains as u64,
        ),
        (
            "zinkhole_allowed_domains",
            "Domains allowed by the lists in force (not the inline rules).",
            snapshot.counts.allowed_domains as u64,
        ),
        (
            "zinkhole_local_records",
            "Configured local records, wildcards included.",
            snapshot.counts.local_records as u64,
        ),
        (
            "zinkhole_cache_entries",
            "Answers in the cache.",
            snapshot.cache_entries,
        ),
    ];
    for (name, help, value) in gauges {
        out.family(name, "gauge", help);
        out.sample(name, &[], value);
    }

    render_lists(&mut out, &snapshot.lists, snapshot.refresh);
    render_sync(&mut out, &snapshot.sync);
    out.text
}

fn render_upstream(out: &mut Exposition, servers: &[ServerMetrics]) {
    const ANSWER: &str = "zinkhole_upstream_answer_duration_seconds";
    out.family(
        ANSWER,
        "histogram",
        "How long upstream servers took to answer; the count is the answers.",
    );
    for server in servers {
        let labels = [("server", server.name.as_str())];
        let mut cumulative = 0;
        let bounds = ANSWER_TIME_BUCKETS
            .iter()
            .map(|bound| Seconds(*bound).to_string());
        let bounds = bounds.chain(std::iter::once("+Inf".to_owned()));
        for (bound, count) in bounds.zip(&server.answer_times.counts) {
            cumulative += count;
            out.sample(
                &format!("{ANSWER}_bucket"),
                &[("server", server.name.as_str()), ("le", &bound)],
                cumulative,
            );
        }
        out.sample(
            &format!("{ANSWER}_sum"),
            &labels,
            Seconds(server.answer_times.sum),
        );
        out.sample(
            &format!("{ANSWER}_count"),
            &labels,
            server.answer_times.count(),
        );
    }
    out.family(
        "zinkhole_upstream_failures_total",
        "counter",
        "Upstream exchanges that failed: a timeout, a connection error, a malformed answer, or a code such as REFUSED or FORMERR.",
    );
    for server in servers {
        out.sample(
            "zinkhole_upstream_failures_total",
            &[("server", server.name.as_str())],
            server.failures,
        );
    }
    out.family(
        "zinkhole_upstream_preferred",
        "gauge",
        "1 for the server asked first: the one that answered last.",
    );
    for server in servers {
        out.sample(
            "zinkhole_upstream_preferred",
            &[("server", server.name.as_str())],
            u8::from(server.preferred),
        );
    }
}

fn render_lists(out: &mut Exposition, in_force: &Lists, refresh: RefreshStatus) {
    out.family(
        "zinkhole_list_loaded",
        "gauge",
        "1 if the source loaded completely for the lists in force; index is its place among the blocklists or allowlists.",
    );
    for LoadedSource { place, loaded } in in_force.sources() {
        // Sources can look alike once their query is hidden: the place
        // keeps the series apart.
        out.sample(
            "zinkhole_list_loaded",
            &[
                ("kind", place.kind.as_str()),
                ("index", &place.index.to_string()),
                ("source", &lists::shown(&place.source)),
            ],
            u8::from(*loaded),
        );
    }
    let times = [
        (
            "zinkhole_lists_last_complete_load_timestamp_seconds",
            "When complete lists were last put in force, in seconds since the Unix epoch.",
            refresh.last_complete_load,
        ),
        (
            "zinkhole_lists_next_load_timestamp_seconds",
            "When the lists load next, in seconds since the Unix epoch.",
            refresh.next_load,
        ),
    ];
    for (name, help, at) in times {
        out.family(name, "gauge", help);
        // Not yet, or not scheduled: no sample rather than a fake time.
        if let Some(at) = at {
            out.sample(name, &[], unix_seconds(at));
        }
    }
}

fn render_sync(out: &mut Exposition, status: &SyncStatus) {
    match status {
        SyncStatus::Alone => {}
        SyncStatus::Replica(replica) => {
            const LAST: &str = "zinkhole_sync_last_success_timestamp_seconds";
            out.family(
                LAST,
                "gauge",
                "When this replica last synced with its origin, in seconds since the Unix epoch.",
            );
            if let Some(at) = replica.last_sync {
                out.sample(LAST, &[], unix_seconds(at));
            }
            out.family(
                "zinkhole_sync_failures_in_a_row",
                "gauge",
                "Syncs that failed since the last one that worked.",
            );
            out.sample(
                "zinkhole_sync_failures_in_a_row",
                &[],
                replica.failures_in_a_row,
            );
            out.family(
                "zinkhole_sync_rejected",
                "gauge",
                "1 while this replica refuses the settings its origin serves (see the log), keeping its last ones.",
            );
            out.sample("zinkhole_sync_rejected", &[], u8::from(replica.rejected));
            out.family(
                "zinkhole_sync_state_file_ok",
                "gauge",
                "1 if the synced settings can be saved, to start from when the origin is down.",
            );
            out.sample("zinkhole_sync_state_file_ok", &[], u8::from(replica.saved));
        }
        SyncStatus::Origin(replicas) => {
            const FETCH: &str = "zinkhole_sync_replica_last_fetch_timestamp_seconds";
            out.family(
                FETCH,
                "gauge",
                "When each replica last fetched the settings, in seconds since the Unix epoch.",
            );
            for (replica, at) in replicas {
                out.sample(
                    FETCH,
                    &[("replica", &replica.to_string())],
                    unix_seconds(*at),
                );
            }
        }
    }
}

/// A duration in seconds, as Prometheus writes them.
struct Seconds(Duration);

impl fmt::Display for Seconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.as_secs_f64())
    }
}

#[derive(Default)]
struct Exposition {
    text: String,
}

impl Exposition {
    fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.text, "# HELP {name} {help}");
        let _ = writeln!(self.text, "# TYPE {name} {kind}");
    }

    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl fmt::Display) {
        self.text.push_str(name);
        if !labels.is_empty() {
            self.text.push('{');
            for (i, (label, text)) in labels.iter().enumerate() {
                if i > 0 {
                    self.text.push(',');
                }
                let _ = write!(self.text, "{label}=\"");
                escape_into(&mut self.text, text);
                self.text.push('"');
            }
            self.text.push('}');
        }
        let _ = writeln!(self.text, " {value}");
    }
}

/// A label value: backslash, double quote and line feed escaped.
fn escape_into(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
}

#[cfg(test)]
mod tests;
