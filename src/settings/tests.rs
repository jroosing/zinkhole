//! Every sync role through [`InForce`]: an origin and a replica talk over
//! loopback.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

use hickory_proto::rr::RecordType;
use tokio::task::JoinHandle;

use super::*;
use crate::clients::AllowedClients;
use crate::http::{self, HttpListeners};
use crate::name::name;
use crate::policy::Decision;

const SECRET: &str = "0101010101010101010101010101010101010101010101010101010101010101";
const ADS: &str = "[blocking]\nblock = [\"ads.example\"]\n";
const TRACKERS: &str = "[blocking]\nblock = [\"tracker.example\"]\n";

fn config_on(port: u16, toml: &str) -> Config {
    Config::parse(&format!(
        "[upstream]\nservers = [\"9.9.9.9\"]\n[server]\nlisten = [\"127.0.0.1:{port}\"]\n{toml}"
    ))
    .unwrap_or_else(|e| panic!("{e}"))
}

/// An instance answering DNS on port 5399.
fn config(toml: &str) -> Config {
    config_on(5399, toml)
}

/// An origin, answering DNS on port 5398.
fn origin_config(settings: &str) -> Config {
    config_on(
        5398,
        &format!(
            "[http]\nlisten = [\"127.0.0.1:5380\"]\n[sync]\nrole = \"origin\"\nsecret = \"{SECRET}\"\n{settings}"
        ),
    )
}

/// A replica that syncs at start and on a Reload: its interval never comes
/// round.
fn replica_config(origin: SocketAddr, state_dir: &Path) -> Config {
    config(&format!(
        "[sync]\nrole = \"replica\"\norigin = \"http://{origin}\"\nsecret = \"{SECRET}\"\ninterval_secs = 3600\nstate_dir = {:?}\n",
        state_dir.display().to_string()
    ))
}

/// An instance with `config`, as `serve` runs it: with its Sync loop and, on
/// an origin, its HTTP port.
struct Instance {
    in_force: Arc<InForce>,
    http: Option<SocketAddr>,
    shutdown: CancellationToken,
    syncing: Option<JoinHandle<()>>,
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn start(config: &Config) -> Instance {
    let in_force = Arc::new(InForce::start(config).unwrap());
    let shutdown = CancellationToken::new();
    let http = in_force.router().map(|router| {
        let listeners =
            HttpListeners::bind(&std::iter::once((Ipv4Addr::LOCALHOST, 0).into()).collect())
                .unwrap();
        let address = listeners.addresses()[0];
        tokio::spawn(http::serve(
            listeners,
            router,
            AllowedClients::of(&config.server),
            shutdown.clone(),
        ));
        address
    });
    let syncing = in_force.syncing(shutdown.clone()).map(tokio::spawn);
    Instance {
        in_force,
        http,
        shutdown,
        syncing,
    }
}

impl Instance {
    fn blocks(&self, text: &str) -> bool {
        let decision = self.in_force.policy().decide(&name(text), RecordType::A);
        matches!(decision, Decision::Blocked(_))
    }

    /// Waits until this replica's status is as `expected` says.
    async fn shows(&self, what: &str, expected: impl Fn(ReplicaStatus) -> bool) {
        self.until(
            what,
            || matches!(self.in_force.sync_status(), SyncStatus::Replica(status) if expected(status)),
        )
        .await;
    }

    async fn until(&self, what: &str, done: impl Fn() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}: {:?}", self.in_force.sync_status());
    }
}

#[test]
fn alone_the_files_settings_are_in_force_and_a_reload_replaces_them() {
    let in_force = InForce::start(&config(ADS)).unwrap();
    let blocks = |text: &str| {
        let decision = in_force.policy().decide(&name(text), RecordType::A);
        matches!(decision, Decision::Blocked(_))
    };
    assert!(blocks("ads.example"));
    assert!(in_force.router().is_none(), "nothing to serve");

    let mut refresh = in_force.refresh_settings();
    let new = config(&format!("{TRACKERS}lists = [\"/a.txt\"]\n"));
    in_force.reload(&new).unwrap();
    assert!(blocks("tracker.example") && !blocks("ads.example"));
    assert!(refresh.has_changed().unwrap());
    assert_eq!(refresh.borrow_and_update().sources.blocklists.len(), 1);
}

#[test]
fn a_reload_that_changes_the_role_changes_nothing() {
    let in_force = InForce::start(&config(ADS)).unwrap();
    assert!(matches!(
        in_force.reload(&origin_config(TRACKERS)),
        Err(NeedsRestart::Role {
            from: Role::Alone,
            to: Role::Origin
        })
    ));
    let decision = in_force
        .policy()
        .decide(&name("ads.example"), RecordType::A);
    assert!(matches!(decision, Decision::Blocked(_)));
}

#[tokio::test]
async fn a_replica_follows_its_origin_and_keeps_its_settings_when_it_cannot() {
    let dir = tempfile::tempdir().unwrap();
    let origin = start(&origin_config(ADS));
    assert!(origin.blocks("ads.example"), "its own settings too");
    let file = replica_config(origin.http.unwrap(), dir.path());
    let replica = start(&file);
    assert!(!replica.blocks("ads.example"), "nothing synced yet");
    replica
        .until("synced at start", || replica.blocks("ads.example"))
        .await;
    replica.shows("synced", |s| s.last_sync.is_some()).await;
    let SyncStatus::Origin(replicas) = origin.in_force.sync_status() else {
        panic!("an origin");
    };
    assert!(replicas.contains_key(&Ipv4Addr::LOCALHOST.into()));

    // A forwarded zone pointing at the replica itself: invalid there. The
    // origin listens elsewhere, so it may have it.
    let elsewhere = origin_config("[local.forward]\n\"lan\" = \"127.0.0.1:5399\"\n");
    origin.in_force.reload(&elsewhere).unwrap();
    // A Reload of the replica's file syncs at once, and changes nothing
    // itself.
    replica.in_force.reload(&file).unwrap();
    replica.shows("rejected", |s| s.rejected).await;
    assert!(replica.blocks("ads.example"), "the last good settings stay");
    // Polled again, the refused settings are "unchanged": still refused.
    replica.in_force.reload(&file).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    replica.shows("rejected", |s| s.rejected).await;

    origin.in_force.reload(&origin_config(TRACKERS)).unwrap();
    replica.in_force.reload(&file).unwrap();
    replica
        .until("the new settings", || replica.blocks("tracker.example"))
        .await;
    assert!(!replica.blocks("ads.example"));
    replica
        .shows("synced", |s| !s.rejected && s.failures_in_a_row == 0)
        .await;

    // The origin goes away: failures are counted, the settings stay.
    origin.shutdown.cancel();
    tokio::time::sleep(Duration::from_millis(100)).await;
    replica.in_force.reload(&file).unwrap();
    replica.shows("failed", |s| s.failures_in_a_row == 1).await;
    assert!(replica.blocks("tracker.example"));
}

#[tokio::test]
async fn a_replica_starts_from_its_saved_settings_if_they_are_valid_here() {
    let dir = tempfile::tempdir().unwrap();
    let origin = start(&origin_config(&format!(
        "{ADS}[local.forward]\n\"lan\" = \"127.0.0.1:5397\"\n"
    )));
    let file = replica_config(origin.http.unwrap(), dir.path());
    let first = start(&file);
    first.until("synced", || first.blocks("ads.example")).await;
    first.shows("saved", |s| s.saved).await;
    first
        .until("saved", || dir.path().join("synced-settings").exists())
        .await;
    drop((origin, first));

    let started = InForce::start(&file).unwrap();
    let decision = started.policy().decide(&name("ads.example"), RecordType::A);
    assert!(
        matches!(decision, Decision::Blocked(_)),
        "before any sync: {decision:?}"
    );

    // This instance now listens where the saved settings forward a zone.
    let mut moved = file;
    moved.server.listen = vec!["127.0.0.1:5397".parse().unwrap()];
    let started = InForce::start(&moved).unwrap();
    assert_eq!(
        started.policy().decide(&name("ads.example"), RecordType::A),
        Decision::Upstream
    );
}

/// The listeners do not move until a restart, so queries for the zone would
/// come back here.
#[test]
fn a_reload_whose_settings_do_not_fit_the_running_server_changes_nothing() {
    let moved = |settings: &str| config_on(5398, settings);
    let in_force = InForce::start(&config(ADS)).unwrap();
    let error = in_force
        .reload(&moved(&format!(
            "{TRACKERS}[local.forward]\n\"lan\" = \"127.0.0.1:5399\"\n"
        )))
        .unwrap_err();
    assert!(
        matches!(&error, NeedsRestart::Server(_)) && error.to_string().contains("restart"),
        "{error}"
    );
    let decide = |text: &str| in_force.policy().decide(&name(text), RecordType::A);
    assert!(matches!(decide("ads.example"), Decision::Blocked(_)));
    assert_eq!(decide("tracker.example"), Decision::Upstream);

    in_force.reload(&moved(TRACKERS)).unwrap();
    assert!(matches!(decide("tracker.example"), Decision::Blocked(_)));
}

#[tokio::test]
async fn settings_that_cannot_be_saved_are_in_force_all_the_same() {
    let dir = tempfile::tempdir().unwrap();
    // A file where the directory should be.
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, "").unwrap();
    let origin = start(&origin_config(ADS));
    let file = replica_config(origin.http.unwrap(), &blocked.join("state"));
    let replica = start(&file);
    replica.shows("cannot save", |s| !s.saved).await;
    replica
        .until("synced", || replica.blocks("ads.example"))
        .await;
    replica
        .shows("in force, not saved", |s| {
            s.last_sync.is_some() && !s.rejected && !s.saved
        })
        .await;

    // The disk works again: saved at the next sync, though the origin has
    // nothing new.
    std::fs::remove_file(&blocked).unwrap();
    std::fs::create_dir_all(blocked.join("state")).unwrap();
    replica.in_force.reload(&file).unwrap();
    replica.shows("saved after all", |s| s.saved).await;
    let restarted = InForce::start(&file).unwrap();
    let decision = restarted
        .policy()
        .decide(&name("ads.example"), RecordType::A);
    assert!(matches!(decision, Decision::Blocked(_)), "{decision:?}");
}

#[tokio::test]
async fn a_shutdown_does_not_wait_for_a_fetch_the_origin_never_answers() {
    // Accepts connections and says nothing, like an origin behind a
    // firewall that drops packets.
    let silent = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = silent.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut connections = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            connections.push(stream);
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut replica = start(&replica_config(address, dir.path()));
    // Long enough for the fetch to be under way.
    tokio::time::sleep(Duration::from_millis(300)).await;
    replica.shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(2), replica.syncing.take().unwrap())
        .await
        .expect("well within the fetch timeout")
        .unwrap();
    held.abort();
}
