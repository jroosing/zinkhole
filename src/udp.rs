//! UDP sockets that know which of the machine's addresses a query was sent
//! to, and answer from that same address. On a machine with several
//! addresses, the system would otherwise pick one by the route back, and
//! clients drop an answer that comes from another address than they asked.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};

use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Room for whatever one receive gives: Linux may hand over several
/// datagrams from one client in one piece.
pub(crate) const BUFFER_LEN: usize = 65_536;

/// A bound UDP socket queries arrive on.
#[derive(Debug)]
pub(crate) struct UdpListener {
    socket: UdpSocket,
    state: UdpSocketState,
    /// It takes queries to more than one address.
    wildcard: bool,
}

/// Who sent a datagram, and to which address of this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    pub(crate) from: SocketAddr,
    /// None if the system does not say.
    pub(crate) to: Option<IpAddr>,
}

impl Peer {
    /// True if the datagram was sent on this machine: from loopback, or from
    /// the very address it was sent to. Nobody else can make the server
    /// answer someone else that way: the answer stays here.
    pub(crate) fn is_this_machine(self) -> bool {
        let from = self.from.ip().to_canonical();
        from.is_loopback() || self.to.is_some_and(|to| to.to_canonical() == from)
    }
}

impl UdpListener {
    /// `socket`, handed over to the runtime.
    pub(crate) fn new(socket: std::net::UdpSocket) -> io::Result<UdpListener> {
        let socket = UdpSocket::from_std(socket)?;
        Ok(UdpListener {
            state: UdpSocketState::new((&socket).into())?,
            wildcard: socket.local_addr()?.ip().is_unspecified(),
            socket,
        })
    }

    /// Waits for datagrams, all from one peer.
    pub(crate) async fn receive<'b>(
        &self,
        buffer: &'b mut [u8],
    ) -> io::Result<(Peer, impl Iterator<Item = &'b [u8]> + use<'b>)> {
        let mut meta = RecvMeta::default();
        self.socket
            .async_io(Interest::READABLE, || {
                self.state.recv(
                    (&self.socket).into(),
                    &mut [IoSliceMut::new(buffer)],
                    std::slice::from_mut(&mut meta),
                )
            })
            .await?;
        let peer = Peer {
            from: meta.addr,
            to: meta.dst_ip,
        };
        let received = buffer.get(..meta.len).unwrap_or_default();
        // `stride` is the length of each datagram but the last.
        Ok((peer, received.chunks(meta.stride.max(1))))
    }

    /// Sends `response` to `peer`, from the address it asked.
    pub(crate) async fn reply(&self, response: &[u8], peer: Peer) -> io::Result<()> {
        let from = peer.to.filter(|_| self.wildcard);
        match self.send(response, peer.from, from).await {
            // Asked at an address nothing can be sent from (a broadcast).
            Err(_) if from.is_some() => self.send(response, peer.from, None).await,
            sent => sent,
        }
    }

    async fn send(
        &self,
        contents: &[u8],
        destination: SocketAddr,
        src_ip: Option<IpAddr>,
    ) -> io::Result<()> {
        let transmit = Transmit {
            destination,
            ecn: None,
            contents,
            segment_size: None,
            src_ip,
        };
        self.socket
            .async_io(Interest::WRITABLE, || {
                self.state.try_send((&self.socket).into(), &transmit)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn only_a_packet_from_this_machine_is_from_this_machine() {
        for (from, to, here) in [
            ("127.0.0.1:5000", None, true),
            ("[::1]:5000", None, true),
            ("[::ffff:127.0.0.1]:5000", None, true),
            ("192.168.1.5:5000", Some("192.168.1.5"), true),
            ("192.168.1.5:5000", Some("::ffff:192.168.1.5"), true),
            ("192.168.1.7:5000", Some("192.168.1.5"), false),
            ("192.168.1.7:5000", None, false),
        ] {
            let peer = Peer {
                from: from.parse().unwrap(),
                to: to.map(|to| to.parse().unwrap()),
            };
            assert_eq!(peer.is_this_machine(), here, "{peer:?}");
        }
    }

    /// Over IPv4, IPv6, and IPv4 on an IPv6 socket.
    #[tokio::test]
    async fn a_query_is_answered_from_the_address_it_was_sent_to() {
        let v4 = IpAddr::from(Ipv4Addr::LOCALHOST);
        let v6 = IpAddr::from(Ipv6Addr::LOCALHOST);
        for (listen, ask) in [
            (IpAddr::from(Ipv4Addr::UNSPECIFIED), v4),
            (Ipv6Addr::UNSPECIFIED.into(), v6),
            (Ipv6Addr::UNSPECIFIED.into(), v4),
        ] {
            let address = crate::addresses::ListenAddress {
                address: (listen, 0).into(),
                ipv6_only: false,
            };
            let Ok(socket) = crate::listen::bind_udp(address) else {
                panic!("cannot bind {listen}")
            };
            let server = UdpListener::new(socket).unwrap();
            let port = server.socket.local_addr().unwrap().port();
            let client = UdpSocket::bind((ask, 0)).await.unwrap();
            client.send_to(b"question", (ask, port)).await.unwrap();

            let mut buffer = vec![0; BUFFER_LEN];
            let (peer, mut datagrams) = server.receive(&mut buffer).await.unwrap();
            assert_eq!(datagrams.next(), Some(&b"question"[..]));
            assert_eq!(datagrams.next(), None);
            assert_eq!(peer.to.map(|to| to.to_canonical()), Some(ask), "{listen}");

            server.reply(b"answer", peer).await.unwrap();
            let mut answer = [0; 16];
            let (len, from) = client.recv_from(&mut answer).await.unwrap();
            assert_eq!(&answer[..len], b"answer");
            assert_eq!(from, SocketAddr::new(ask, port));
        }
    }
}
