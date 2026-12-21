//! `zinkhole healthcheck`: asks a running server for `localhost`, which it
//! answers from the built-in local record, so the check does not depend on
//! upstream servers. Lets images without a shell (`FROM scratch`) define a
//! container health check.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};

/// How long a healthy server may take to answer.
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, thiserror::Error)]
pub enum Unhealthy {
    #[error("no address to ask")]
    NoTarget,
    #[error("cannot ask {server}: {source}")]
    Socket {
        server: SocketAddr,
        source: std::io::Error,
    },
    #[error("no answer from {server} within {} s", TIMEOUT.as_secs())]
    NoAnswer { server: SocketAddr },
    #[error("{server} answered {code}")]
    Wrong {
        server: SocketAddr,
        code: ResponseCode,
    },
}

/// Ok when a server at one of `targets` answers within two seconds. All are
/// asked at once: an address the machine does not have (IPv6 may be switched
/// off) says nothing about the server.
///
/// REFUSED is an answer too: the server is there, and does not answer this
/// machine's queries (`server.allow_clients`).
///
/// # Errors
/// When none answers, or the answer is another one: what is wrong with the
/// first target.
pub fn check(targets: &[SocketAddr]) -> Result<(), Unhealthy> {
    let (tell, told) = mpsc::channel();
    let mut unhealthy = Vec::new();
    for (index, &server) in targets.iter().enumerate() {
        let tell = tell.clone();
        let asking = std::thread::Builder::new().spawn(move || {
            // Nobody listens any more once another target answered.
            let _ = tell.send((index, ask(server)));
        });
        if let Err(source) = asking {
            unhealthy.push((index, Unhealthy::Socket { server, source }));
        }
    }
    drop(tell);
    for (index, answer) in told {
        match answer {
            Ok(()) => return Ok(()),
            Err(error) => unhealthy.push((index, error)),
        }
    }
    let first = unhealthy.into_iter().min_by_key(|(index, _)| *index);
    Err(first.map_or(Unhealthy::NoTarget, |(_, error)| error))
}

/// Asks one server.
fn ask(server: SocketAddr) -> Result<(), Unhealthy> {
    let socket_error = |source| Unhealthy::Socket { server, source };
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).map_err(socket_error)?;
    let query = localhost_query();
    let id = query.metadata.id;
    let bytes = query
        .to_vec()
        .map_err(|e| socket_error(std::io::Error::other(e)))?;
    socket.send_to(&bytes, server).map_err(socket_error)?;

    let deadline = Instant::now() + TIMEOUT;
    let mut buffer = [0u8; 512];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Unhealthy::NoAnswer { server });
        }
        socket.set_read_timeout(Some(left)).map_err(socket_error)?;
        let Ok((len, from)) = socket.recv_from(&mut buffer) else {
            return Err(Unhealthy::NoAnswer { server });
        };
        // Anything that is not this query's answer, from this server, is ignored.
        let Some(data) = buffer.get(..len) else {
            continue;
        };
        let Ok(answer) = Message::from_vec(data) else {
            continue;
        };
        if from != server
            || answer.metadata.id != id
            || answer.metadata.message_type != MessageType::Response
        {
            continue;
        }
        return match answer.metadata.response_code {
            ResponseCode::NoError | ResponseCode::Refused => Ok(()),
            code => Err(Unhealthy::Wrong { server, code }),
        };
    }
}

fn localhost_query() -> Message {
    let mut query = Message::query();
    query.metadata.op_code = OpCode::Query;
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii("localhost.").unwrap_or_default(),
        RecordType::A,
    ));
    query
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that answers one query with `code`.
    fn answering(code: ResponseCode) -> SocketAddr {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (len, from) = server.recv_from(&mut buffer).unwrap();
            let query = Message::from_vec(&buffer[..len]).unwrap();
            let mut answer = Message::response(query.metadata.id, OpCode::Query);
            answer.metadata.response_code = code;
            server.send_to(&answer.to_vec().unwrap(), from).unwrap();
        });
        address
    }

    #[test]
    fn a_server_that_answers_or_refuses_is_healthy() {
        for (code, healthy) in [
            (ResponseCode::NoError, true),
            (ResponseCode::Refused, true),
            (ResponseCode::ServFail, false),
        ] {
            assert_eq!(check(&[answering(code)]).is_ok(), healthy, "{code}");
        }
    }

    #[test]
    fn silence_is_unhealthy() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let started = Instant::now();
        assert!(matches!(
            check(&[silent.local_addr().unwrap()]),
            Err(Unhealthy::NoAnswer { .. })
        ));
        assert!(started.elapsed() < TIMEOUT + Duration::from_secs(1));
        assert!(matches!(check(&[]), Err(Unhealthy::NoTarget)));
    }

    #[test]
    fn one_answer_is_enough_and_the_first_target_is_the_one_reported() {
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent = silent.local_addr().unwrap();
        let started = Instant::now();
        check(&[silent, answering(ResponseCode::NoError)]).unwrap();
        assert!(started.elapsed() < TIMEOUT, "without waiting for the other");

        let error = check(&[silent, answering(ResponseCode::ServFail)]).unwrap_err();
        assert!(
            matches!(error, Unhealthy::NoAnswer { server } if server == silent),
            "{error}"
        );
    }
}
