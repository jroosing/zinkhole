//! Reloads from a config file on disk.

use std::path::Path;

use hickory_proto::rr::RecordType;

use std::time::Duration;

use super::*;
use crate::config::{Role, Source};
use crate::policy::Decision;

const BASE: &str = "[upstream]\nservers = [\"127.0.0.1:9\"]\n";

struct Setup {
    _dir: tempfile::TempDir,
    path: PathBuf,
    resolver: Resolver<Upstream>,
    reloader: Reloader,
    in_force: Arc<InForce>,
}

fn write(path: &Path, toml: &str) {
    std::fs::write(path, format!("{BASE}{toml}")).unwrap();
}

/// An instance started with `toml`, its listeners and background tasks left
/// out.
fn setup(toml: &str) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    write(&path, toml);
    let config = Config::load(&path).unwrap();
    let in_force = Arc::new(InForce::start(&config, &Arc::default()).unwrap());
    let resolver = resolver(
        &config,
        Arc::clone(in_force.policy()),
        Upstream::new(&config.upstream).unwrap(),
    );
    let reloader = Reloader::new(path.clone(), config, Arc::clone(&in_force), None);
    Setup {
        _dir: dir,
        path,
        resolver,
        reloader,
        in_force,
    }
}

fn decide(setup: &Setup, name: &str) -> Decision {
    setup
        .resolver
        .policy()
        .decide(&crate::name::name(name), RecordType::A)
}

#[test]
fn a_reload_applies_local_records_inline_rules_and_list_sources_at_once() {
    let s = setup("[blocking]\nlists = [\"/lists/a.txt\"]\n");
    assert!(matches!(decide(&s, "nas.lan"), Decision::Private { .. }));
    assert!(matches!(decide(&s, "ads.example"), Decision::Upstream));

    write(
        &s.path,
        "[blocking]\nlists = [\"/lists/b.txt\"]\nblock = [\"ads.example\"]\nrefresh_hours = 0\n[local.records]\n\"nas.lan\" = \"192.168.1.10\"\n",
    );
    s.reloader.reload(&s.resolver).unwrap();
    assert!(matches!(decide(&s, "nas.lan"), Decision::Local { .. }));
    assert!(matches!(decide(&s, "ads.example"), Decision::Blocked(_)));
    let refresh = s.in_force.refresh_settings();
    let refresh = refresh.borrow();
    assert_eq!(
        refresh.sources.blocklists,
        [Source::File("/lists/b.txt".into())]
    );
    assert_eq!(refresh.interval, None);
}

#[test]
fn an_invalid_file_changes_nothing() {
    let s = setup("[blocking]\nblock = [\"ads.example\"]\n");
    write(
        &s.path,
        "[blocking]\nblock = [\"other.example\"]\nnonsense = 1\n",
    );
    let error = s.reloader.reload(&s.resolver).unwrap_err();
    assert!(error.to_string().contains("config.toml"), "{error}");
    assert!(matches!(decide(&s, "ads.example"), Decision::Blocked(_)));
    assert!(matches!(decide(&s, "other.example"), Decision::Upstream));
}

#[test]
fn changing_the_sync_role_is_refused() {
    let s = setup("");
    let secret = "ab".repeat(32);
    write(
        &s.path,
        &format!(
            "[http]\nlisten = [\"127.0.0.1:5380\"]\n[sync]\nrole = \"origin\"\nsecret = \"{secret}\"\n"
        ),
    );
    let error = s.reloader.reload(&s.resolver).unwrap_err();
    assert!(
        matches!(
            error,
            ReloadError::RoleChanged(RoleChanged {
                from: Role::Alone,
                to: Role::Origin
            })
        ),
        "{error}"
    );
}

#[test]
fn settings_that_need_a_restart_are_named() {
    let s = setup("");
    let new = Config::parse(&format!(
        "{BASE}timeout_ms = 500\n[server]\nlisten = [\"127.0.0.1:5353\"]\n[log]\nformat = \"json\"\nlevel = \"debug\"\n"
    ))
    .unwrap();
    assert_eq!(
        s.reloader.needs_restart(&new),
        ["server", "upstream", "log.format"]
    );
    let same = Config::parse(&format!("{BASE}[log]\nlevel = \"debug\"\nqueries = true\n")).unwrap();
    assert_eq!(s.reloader.needs_restart(&same), Vec::<&str>::new());
}

#[test]
fn a_changed_sync_section_needs_a_restart() {
    let replica = |origin: &str, secret: &str| {
        format!(
            "[sync]\nrole = \"replica\"\norigin = \"{origin}\"\nsecret = \"{}\"\n",
            secret.repeat(32)
        )
    };
    let s = setup(&replica("http://192.168.1.5:5380", "ab"));
    let parse = |toml: &str| Config::parse(&format!("{BASE}{toml}")).unwrap();
    let moved = parse(&replica("http://192.168.1.6:5380", "ab"));
    assert_eq!(s.reloader.needs_restart(&moved), ["sync"]);
    let new_secret = parse(&replica("http://192.168.1.5:5380", "cd"));
    assert_eq!(s.reloader.needs_restart(&new_secret), ["sync"]);
    let same = parse(&replica("http://192.168.1.5:5380", "ab"));
    assert_eq!(s.reloader.needs_restart(&same), Vec::<&str>::new());
}

#[test]
fn the_summary_names_every_outcome_with_its_count() {
    use crate::resolver::Outcome;

    let queries = metrics::Queries::default();
    queries.record(Outcome::Blocked);
    queries.record(Outcome::Blocked);
    queries.record(Outcome::Local);
    let summary = summary(&queries);
    assert!(summary.starts_with("local=1 blocked=2 "), "{summary}");
    for outcome in Outcome::ALL {
        assert!(
            summary.contains(&format!("{outcome}=")),
            "{outcome}: {summary}"
        );
    }
}

#[tokio::test]
async fn a_background_task_that_ends_on_its_own_stops_the_server() {
    let shutdown = CancellationToken::new();
    let mut refresh = Background::new(
        "the list refresh",
        Some(tokio::spawn(async { panic!("a bug in the refresh") })),
    );
    let ended = refresh.ended().await;
    assert!(ended.as_ref().is_err_and(JoinError::is_panic));
    let failure = refresh.failed(ended, &shutdown);
    assert!(
        matches!(
            &failure,
            Some(ServeError::Task { what: "the list refresh", why }) if why.contains("panicked")
        ),
        "{failure:?}"
    );
    assert!(shutdown.is_cancelled(), "the server is told to stop");
    // It ended once: there is nothing more to wait for.
    let again = tokio::time::timeout(Duration::from_millis(20), refresh.ended()).await;
    assert!(again.is_err());
    assert!(refresh.stopped().await.is_none());

    // Returning is as wrong as panicking, while the server runs.
    let shutdown = CancellationToken::new();
    let mut syncing = Background::new("syncing", Some(tokio::spawn(async {})));
    let ended = syncing.ended().await;
    assert!(matches!(
        syncing.failed(ended, &shutdown),
        Some(ServeError::Task {
            what: "syncing",
            ..
        })
    ));
}

#[tokio::test]
async fn a_background_task_that_was_told_to_stop_is_no_failure() {
    let shutdown = CancellationToken::new();
    let told = shutdown.clone();
    let mut syncing = Background::new(
        "syncing",
        Some(tokio::spawn(async move { told.cancelled().await })),
    );
    shutdown.cancel();
    let ended = syncing.ended().await;
    assert!(syncing.failed(ended, &shutdown).is_none());

    // Without a task (no HTTP port, say) nothing ever ends.
    let mut none: Background<()> = Background::new("the HTTP port", None);
    let ended = tokio::time::timeout(Duration::from_millis(20), none.ended()).await;
    assert!(ended.is_err());
    assert!(none.stopped().await.is_none());
}
