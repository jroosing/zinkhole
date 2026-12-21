//! Sealing, and an origin and a replica over loopback.

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;

use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use super::*;
use crate::clients::AllowedClients;
use crate::http::{self, HttpListeners};

fn secret(byte: u8) -> Secret {
    #[derive(Deserialize)]
    struct Holder {
        secret: Secret,
    }
    let text = format!("secret = \"{}\"", hex::encode(&[byte; 32]));
    toml::from_str::<Holder>(&text).unwrap().secret
}

fn settings(toml: &str) -> PolicySettings {
    toml::from_str(toml).unwrap()
}

#[test]
fn sealed_data_opens_only_with_its_key_and_associated_data_unaltered() {
    let keys = Keys::new(&secret(1));
    let key = keys.state();
    let sealed = seal(&key, b"ad", b"settings").unwrap();
    assert_eq!(open(&key, b"ad", &sealed).unwrap(), b"settings");
    assert_eq!(open(&key, b"other", &sealed), Err(Tampered));
    assert_eq!(
        open(&Keys::new(&secret(2)).state(), b"ad", &sealed),
        Err(Tampered)
    );
    let mut altered = sealed.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(open(&key, b"ad", &altered), Err(Tampered));
    assert_eq!(open(&key, b"ad", &sealed[..10]), Err(Tampered));
    assert_ne!(
        seal(&key, b"ad", b"settings").unwrap(),
        sealed,
        "a fresh nonce each time"
    );
}

#[test]
fn keys_differ_per_purpose_and_per_request() {
    let keys = Keys::new(&secret(1));
    let (a, b) = (keys.answer(&[1; 32]), keys.answer(&[2; 32]));
    assert_ne!(a, b);
    assert_ne!(a, keys.state());
    assert_eq!(keys.etag("x"), keys.etag("x"));
    assert_ne!(keys.etag("x"), keys.etag("y"));
    assert_ne!(
        keys.etag("x"),
        Keys::new(&secret(2)).etag("x"),
        "keyed with the secret"
    );
}

#[test]
fn an_answer_cannot_be_replayed_to_another_request_or_its_etag_altered() {
    let origin = Origin::new(
        &secret(1),
        &settings("[blocking]\nblock = [\"ads.example\"]\n"),
    )
    .unwrap();
    let nonce = [7u8; NONCE_LEN];
    let keys = Keys::new(&secret(1));
    let (etag, sealed) = origin
        .answer(&hex::encode(&nonce), None, Some(&keys.proof(&nonce, None)))
        .unwrap();
    assert!(open(&keys.answer(&nonce), &answer_ad(&etag), &sealed).is_ok());
    assert_eq!(
        open(&keys.answer(&[8; NONCE_LEN]), &answer_ad(&etag), &sealed),
        Err(Tampered)
    );
    assert_eq!(
        open(&keys.answer(&nonce), &answer_ad("\"other\""), &sealed),
        Err(Tampered)
    );
    assert_eq!(
        origin.answer("not hex", None, None),
        Err(AnswerError::BadNonce)
    );
}

#[test]
fn the_origin_answers_only_requests_that_prove_the_secret() {
    let origin = Origin::new(
        &secret(1),
        &settings("[blocking]\nblock = [\"ads.example\"]\n"),
    )
    .unwrap();
    let keys = Keys::new(&secret(1));
    let nonce = [7u8; NONCE_LEN];
    let hex_nonce = hex::encode(&nonce);
    let have = Some("\"an-etag\"");
    let proof = keys.proof(&nonce, have);
    assert!(origin.answer(&hex_nonce, have, Some(&proof)).is_ok());

    let refused = [
        ("no proof", have, None),
        ("not hex", have, Some("proof".to_owned())),
        (
            "of another secret",
            have,
            Some(Keys::new(&secret(2)).proof(&nonce, have)),
        ),
        (
            "for another nonce",
            have,
            Some(keys.proof(&[8; NONCE_LEN], have)),
        ),
        // The proof covers what the replica says it has: neither can be
        // changed on the way.
        (
            "If-None-Match altered",
            Some("\"another\""),
            Some(proof.clone()),
        ),
        ("If-None-Match removed", None, Some(proof)),
    ];
    for (what, if_none_match, proof) in refused {
        assert_eq!(
            origin.answer(&hex_nonce, if_none_match, proof.as_deref()),
            Err(AnswerError::NoProof),
            "{what}"
        );
    }
}

#[test]
fn unchanged_counts_only_for_the_settings_a_replica_has() {
    let origin = Origin::new(
        &secret(1),
        &settings("[blocking]\nblock = [\"ads.example\"]\n"),
    )
    .unwrap();
    let keys = Keys::new(&secret(1));
    let nonce = [7u8; NONCE_LEN];
    let current = origin.published.load().etag.clone();
    // What the origin answers when `If-None-Match` names its current
    // settings, whoever put that there.
    let (etag, sealed) = origin
        .answer(
            &hex::encode(&nonce),
            Some(&current),
            Some(&keys.proof(&nonce, Some(&current))),
        )
        .unwrap();
    assert_eq!(etag, current);

    assert_eq!(
        opened(&keys, &nonce, Some(&current), etag.clone(), &sealed).unwrap(),
        None
    );
    for have in [None, Some("\"older\"")] {
        let error = opened(&keys, &nonce, have, etag.clone(), &sealed).unwrap_err();
        assert!(matches!(error, SyncError::NotOurs), "{have:?}: {error}");
    }
}

struct Running {
    url: Url,
    origin: Arc<Origin>,
    shutdown: CancellationToken,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn start_origin(secret_byte: u8, toml: &str) -> Running {
    let origin = Arc::new(Origin::new(&secret(secret_byte), &settings(toml)).unwrap());
    let listeners =
        HttpListeners::bind(&std::iter::once((Ipv4Addr::LOCALHOST, 0).into()).collect()).unwrap();
    let url = Url::parse(&format!("http://{}", listeners.addresses()[0])).unwrap();
    let shutdown = CancellationToken::new();
    tokio::spawn(http::serve(
        listeners,
        Arc::clone(&origin).router(),
        AllowedClients::of(&config::Server::default()),
        shutdown.clone(),
    ));
    Running {
        url,
        origin,
        shutdown,
    }
}

fn replica(url: &Url, secret_byte: u8, dir: &Path) -> Replica {
    Replica::new(url, &secret(secret_byte), dir).unwrap()
}

#[tokio::test]
async fn a_replica_fetches_the_settings_then_unchanged_until_they_change() {
    let running = start_origin(1, "[blocking]\nblock = [\"ads.example\"]\n");
    let dir = tempfile::tempdir().unwrap();
    let mut replica = replica(&running.url, 1, dir.path());

    let first = replica.fetch().await.unwrap().expect("settings");
    assert_eq!(
        settings(&first.text),
        settings("[blocking]\nblock = [\"ads.example\"]\n")
    );
    assert_eq!(replica.fetch().await.unwrap(), None);

    running
        .origin
        .publish(&settings("[blocking]\nblock = [\"tracker.example\"]\n"))
        .unwrap();
    let second = replica.fetch().await.unwrap().expect("new settings");
    assert_ne!(second.etag, first.etag);
    assert!(second.text.contains("tracker.example"));

    let replicas = running.origin.replicas();
    assert_eq!(
        replicas.keys().collect::<Vec<_>>(),
        [&IpAddr::from(Ipv4Addr::LOCALHOST)]
    );

    // A replica that starts from settings it saved fetches only others.
    let mut started = self::replica(&running.url, 1, dir.path());
    started.start_from(&second);
    assert_eq!(started.fetch().await.unwrap(), None);
}

#[tokio::test]
async fn a_replica_with_another_secret_is_refused_and_does_not_count_as_one() {
    let running = start_origin(1, "");
    let dir = tempfile::tempdir().unwrap();
    let error = replica(&running.url, 2, dir.path())
        .fetch()
        .await
        .unwrap_err();
    assert!(matches!(error, SyncError::Refused), "{error}");

    // Nor does a request with a nonce and nothing else.
    let replica = replica(&running.url, 1, dir.path());
    let response = replica
        .client
        .get(replica.url.clone())
        .header(NONCE_HEADER, hex::encode(&[7u8; NONCE_LEN]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::ETAG).is_none());
    assert_eq!(response.bytes().await.unwrap().len(), 0);

    assert!(running.origin.replicas().is_empty());
}

#[tokio::test]
async fn the_origin_wants_a_nonce() {
    let running = start_origin(1, "");
    let dir = tempfile::tempdir().unwrap();
    let replica = replica(&running.url, 1, dir.path());
    let response = replica
        .client
        .get(replica.url.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn the_state_file_is_sealed_owner_only_and_checked() {
    let dir = tempfile::tempdir().unwrap();
    let url = Url::parse("http://127.0.0.1:1").unwrap();
    let mut replica = replica(&url, 1, dir.path());
    assert!(replica.load_state().unwrap().is_none());

    let synced = Synced {
        etag: "\"abc\"".to_owned(),
        text: "[blocking]\nblock = [\"ads.example\"]\n".to_owned(),
    };
    replica.accept(synced.clone());
    replica.save().unwrap();
    assert_eq!(replica.load_state().unwrap(), Some(synced));
    let file = replica.state_file();
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !fs::read_to_string(file)
            .unwrap_or_default()
            .contains("ads.example"),
        "not readable on disk"
    );

    let other = self::replica(&url, 2, dir.path());
    assert!(matches!(other.load_state(), Err(StateError::Tampered(_))));
    let mut bytes = fs::read(file).unwrap();
    bytes[30] ^= 1;
    fs::write(file, bytes).unwrap();
    assert!(matches!(replica.load_state(), Err(StateError::Tampered(_))));
}

#[test]
fn settings_that_cannot_be_saved_are_saved_as_soon_as_they_can() {
    let dir = tempfile::tempdir().unwrap();
    let url = Url::parse("http://127.0.0.1:1").unwrap();
    assert!(
        replica(&url, 1, &dir.path().join("new/state"))
            .save()
            .is_ok(),
        "created"
    );

    // A file where the directory should be.
    let blocked = dir.path().join("blocked");
    fs::write(&blocked, "").unwrap();
    let mut stuck = replica(&url, 1, &blocked.join("state"));
    assert!(stuck.save().is_err(), "found out with nothing to save yet");
    let synced = Synced {
        etag: "\"e\"".to_owned(),
        text: String::new(),
    };
    stuck.accept(synced.clone());
    assert!(stuck.save().is_err());
    assert!(stuck.save().is_err(), "tried again");
    fs::remove_file(&blocked).unwrap();
    fs::create_dir_all(blocked.join("state")).unwrap();
    stuck.save().unwrap();
    assert_eq!(stuck.load_state().unwrap(), Some(synced));

    // Saved: nothing is written again.
    fs::remove_file(stuck.state_file()).unwrap();
    stuck.save().unwrap();
    assert!(!stuck.state_file().exists());
}

#[test]
fn an_origin_remembers_only_so_many_replicas() {
    let origin = Origin::new(&secret(1), &PolicySettings::default()).unwrap();
    let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
    let replica = |n: u8| IpAddr::from([10, 0, 0, n]);
    for n in 0..64 {
        origin.fetched_by(replica(n), at(n.into()));
    }
    origin.fetched_by(replica(0), at(100));
    origin.fetched_by(replica(200), at(101));
    let replicas = origin.replicas();
    assert_eq!(replicas.len(), MAX_REPLICAS);
    assert!(!replicas.contains_key(&replica(1)), "the one longest ago");
    assert_eq!(replicas.get(&replica(0)), Some(&at(100)));
}

#[test]
fn an_origin_never_serves_more_than_replicas_accept() {
    let origin = Origin::new(
        &secret(1),
        &settings("[blocking]\nblock = [\"ads.example\"]\n"),
    )
    .unwrap();
    // Long enough to pass as rules, too long once written out.
    let rules: Vec<String> = (0..60_000)
        .map(|i| format!("\"host{i:06}.example\""))
        .collect();
    let huge = settings(&format!("[blocking]\nblock = [{}]\n", rules.join(",")));
    assert!(matches!(
        origin.publish(&huge),
        Err(PublishError::TooLarge(_))
    ));
    assert!(
        origin.published_text().contains("ads.example"),
        "the last settings stay served"
    );
}
