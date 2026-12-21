//! The HTTP port over loopback, with a raw HTTP/1.1 client.

use std::net::Ipv4Addr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use super::*;
use crate::config::Server;

struct Running {
    address: SocketAddr,
    shutdown: CancellationToken,
    task: JoinHandle<io::Result<()>>,
}

fn start(allow_clients: &str) -> Running {
    let server: Server = toml::from_str(&format!("allow_clients = [{allow_clients}]")).unwrap();
    let listeners =
        HttpListeners::bind(&std::iter::once((Ipv4Addr::LOCALHOST, 0).into()).collect()).unwrap();
    let address = listeners.addresses()[0];
    let router = Router::new().route(
        "/metrics",
        axum::routing::get(|Extension(Client(client)): Extension<Client>| async move {
            format!("for {client}")
        }),
    );
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(serve(
        listeners,
        router,
        AllowedClients::of(&server),
        shutdown.clone(),
    ));
    Running {
        address,
        shutdown,
        task,
    }
}

/// The whole response to `request`, or what arrived before the server
/// closed the connection.
async fn exchange(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

fn request(method: &str, path: &str) -> String {
    format!("{method} {path} HTTP/1.1\r\nHost: zinkhole\r\n\r\n")
}

#[tokio::test]
async fn unknown_paths_are_404_and_other_methods_405() {
    let running = start("\"127.0.0.0/8\"");
    let response = exchange(running.address, &request("GET", "/nothing")).await;
    assert!(response.starts_with("HTTP/1.1 404 "), "{response}");
    let response = exchange(running.address, &request("POST", "/metrics")).await;
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");
    let response = exchange(running.address, &request("GET", "/metrics")).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    assert!(response.ends_with("\r\n\r\nfor 127.0.0.1"), "{response}");
    let response = exchange(running.address, &request("HEAD", "/metrics")).await;
    assert!(response.starts_with("HTTP/1.1 200 "), "{response}");
    running.shutdown.cancel();
}

#[tokio::test]
async fn clients_that_may_not_query_get_a_closed_connection() {
    let running = start("\"10.0.0.0/8\"");
    let response = exchange(running.address, &request("GET", "/metrics")).await;
    assert_eq!(response, "");
    running.shutdown.cancel();
}

/// How long until the server closes `stream`, and what it sent.
async fn closed_after(mut stream: TcpStream) -> (Duration, String) {
    let started = std::time::Instant::now();
    let mut response = Vec::new();
    let read =
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
    assert!(read.is_ok(), "the server closed the connection");
    (
        started.elapsed(),
        String::from_utf8_lossy(&response).into_owned(),
    )
}

#[tokio::test]
async fn a_request_head_must_arrive_within_two_seconds_of_connecting() {
    let running = start("\"127.0.0.0/8\"");
    let mut slow = TcpStream::connect(running.address).await.unwrap();
    slow.write_all(b"GET /metrics HTTP/1.1\r\nHost: zinkh")
        .await
        .unwrap();
    let silent = TcpStream::connect(running.address).await.unwrap();
    let (slow, silent) = tokio::join!(closed_after(slow), closed_after(silent));
    for (waited, response) in [slow, silent] {
        assert!(
            waited >= Duration::from_millis(1900) && waited < Duration::from_secs(4),
            "{waited:?}"
        );
        assert!(!response.contains(" 200 "), "{response}");
    }
    running.shutdown.cancel();
}

#[tokio::test]
async fn one_client_holds_at_most_four_connections() {
    let running = start("\"127.0.0.0/8\"");
    // Four that say nothing: held until their two seconds are up.
    let mut held = Vec::new();
    for _ in 0..PER_CLIENT {
        held.push(TcpStream::connect(running.address).await.unwrap());
    }
    let fifth = TcpStream::connect(running.address).await.unwrap();
    let (waited, response) = closed_after(fifth).await;
    assert!(
        waited < Duration::from_secs(1),
        "closed at once: {waited:?}"
    );
    assert_eq!(response, "");

    // Once one is gone, there is room again.
    drop(held.pop());
    let mut served = false;
    for _ in 0..50 {
        let response = exchange(running.address, &request("GET", "/metrics")).await;
        if response.starts_with("HTTP/1.1 200 ") {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(served);
    running.shutdown.cancel();
}

#[tokio::test]
async fn shutdown_returns_with_a_connection_open() {
    let running = start("\"127.0.0.0/8\"");
    let _idle = TcpStream::connect(running.address).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    running.shutdown.cancel();
    let stopped = tokio::time::timeout(Duration::from_secs(1), running.task).await;
    assert!(matches!(stopped, Ok(Ok(Ok(())))), "{stopped:?}");
}
