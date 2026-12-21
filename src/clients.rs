//! The Allowed clients: who zinkhole answers, over DNS and over HTTP alike.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::config::{self, Network};

/// The clients in `server.allow_clients`. Cheap to clone.
#[derive(Debug, Clone)]
pub struct AllowedClients(Arc<[Network]>);

impl AllowedClients {
    #[must_use]
    pub fn of(server: &config::Server) -> AllowedClients {
        AllowedClients(server.allow_clients.as_slice().into())
    }

    /// True if `client`, as [`client`] gives it, is answered.
    #[must_use]
    pub fn allow(&self, client: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(client))
    }
}

/// The client of an HTTP request, as [`client`] gives it: an extension on
/// every request the HTTP port serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Client(pub IpAddr);

/// The client behind the address `from`: an IPv4 client of a dual-stack
/// socket by its IPv4 address.
#[must_use]
pub fn client(from: SocketAddr) -> IpAddr {
    from.ip().to_canonical()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_are_allowed_by_network_however_they_connect() {
        let server: config::Server =
            toml::from_str("allow_clients = [\"192.168.1.0/24\", \"fd00::/8\"]").unwrap();
        let allowed = AllowedClients::of(&server);
        for (from, allow) in [
            ("192.168.1.7:5353", true),
            ("[::ffff:192.168.1.7]:5353", true),
            ("[fd00::7]:5353", true),
            ("192.168.2.7:5353", false),
            ("[::ffff:8.8.8.8]:5353", false),
            ("[2001:db8::1]:5353", false),
        ] {
            assert_eq!(
                allowed.allow(client(from.parse().unwrap())),
                allow,
                "{from}"
            );
        }
    }
}
