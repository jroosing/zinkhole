//! What a list of listen addresses (`server.listen` or `http.listen`) takes:
//! which packets arrive at it, and what cannot be bound beside it. Only
//! arithmetic on addresses, no sockets: binding them ([`crate::listen`]),
//! checking the configuration and the health check all go by it, so they
//! cannot disagree.
//!
//! - `0.0.0.0` takes every IPv4 address of the machine, `[::]` every IPv6
//!   one.
//! - Alone on its port, `[::]` takes the IPv4 addresses too. Beside an IPv4
//!   address on the same port it is IPv6-only, so both can be bound.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The addresses of one listener, in the order they were configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenAddresses(Vec<SocketAddr>);

/// One of the [`ListenAddresses`], as it is to be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenAddress {
    pub address: SocketAddr,
    /// It must leave the IPv4 addresses on its port to others. Always false
    /// for an IPv4 address.
    pub ipv6_only: bool,
}

impl FromIterator<SocketAddr> for ListenAddresses {
    /// An IPv4-mapped IPv6 address (`::ffff:10.0.0.1`) is the IPv4 address.
    fn from_iter<I: IntoIterator<Item = SocketAddr>>(addresses: I) -> Self {
        ListenAddresses(addresses.into_iter().map(canonical).collect())
    }
}

impl ListenAddresses {
    /// The addresses, as each is to be bound.
    pub fn iter(&self) -> impl Iterator<Item = ListenAddress> + '_ {
        self.0.iter().map(|&address| ListenAddress {
            address,
            ipv6_only: address.is_ipv6()
                && self
                    .0
                    .iter()
                    .any(|other| other.is_ipv4() && other.port() == address.port()),
        })
    }

    /// The first address that cannot be bound beside an earlier one: its
    /// index, and the earlier one.
    #[must_use]
    pub fn clash(&self) -> Option<(usize, SocketAddr)> {
        self.iter().enumerate().find_map(|(index, later)| {
            self.iter()
                .take(index)
                .find(|earlier| earlier.clashes_with(later))
                .map(|earlier| (index, earlier.address))
        })
    }

    /// An address of this list and one of `other` that cannot both be bound.
    #[must_use]
    pub fn clash_with(&self, other: &ListenAddresses) -> Option<(SocketAddr, SocketAddr)> {
        self.iter().find_map(|ours| {
            other
                .iter()
                .find(|theirs| ours.clashes_with(*theirs))
                .map(|theirs| (ours.address, theirs.address))
        })
    }

    /// True if what this machine sends to `target` arrives here, as far as
    /// the addresses tell: the machine's own addresses behind a wildcard are
    /// not known.
    #[must_use]
    pub fn reached_by(&self, target: SocketAddr) -> bool {
        // Sent to the unspecified address, it goes to loopback.
        let target = canonical(target);
        let target = SocketAddr::new(loopback_for(target.ip()), target.port());
        self.iter().any(|listen| {
            listen.address.port() == target.port()
                && (listen.address.ip() == target.ip()
                    || (listen.is_wildcard()
                        && target.ip().is_loopback()
                        && listen.takes(target.ip())))
        })
    }

    /// Where to reach this server from its own machine: each address, and
    /// loopback for one that takes every address.
    #[must_use]
    pub fn local_targets(&self) -> Vec<SocketAddr> {
        let mut targets = Vec::new();
        for listen in self.iter() {
            let port = listen.address.port();
            let mut add = |target: SocketAddr| {
                if !targets.contains(&target) {
                    targets.push(target);
                }
            };
            if !listen.is_wildcard() {
                add(listen.address);
                continue;
            }
            add(SocketAddr::new(loopback_for(listen.address.ip()), port));
            // A `[::]` that takes IPv4 answers there even where the system
            // has IPv6 switched off.
            if listen.address.is_ipv6() && !listen.ipv6_only {
                add(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
            }
        }
        targets
    }
}

impl ListenAddress {
    /// True if it takes every address of its family (or of both).
    #[must_use]
    pub fn is_wildcard(self) -> bool {
        self.address.ip().is_unspecified()
    }

    /// True if a packet to `ip` (and this port) would arrive here.
    fn takes(self, ip: IpAddr) -> bool {
        match self.address.ip() {
            IpAddr::V4(own) if own.is_unspecified() => ip.is_ipv4(),
            IpAddr::V6(own) if own.is_unspecified() => ip.is_ipv6() || !self.ipv6_only,
            own => own == ip,
        }
    }

    /// True if the system refuses to bind both: on the same port, one takes
    /// what the other is there for. Port 0 is another port every time.
    fn clashes_with(self, other: ListenAddress) -> bool {
        if self.address.port() != other.address.port() || self.address.port() == 0 {
            return false;
        }
        if self.is_wildcard() || other.is_wildcard() {
            return self.takes(other.address.ip()) || other.takes(self.address.ip());
        }
        // With their scopes: a link-local address exists once per interface.
        self.address == other.address
    }
}

/// `address`, an IPv4-mapped one as the IPv4 address it stands for.
fn canonical(address: SocketAddr) -> SocketAddr {
    match address.ip().to_canonical() {
        IpAddr::V4(ip) => SocketAddr::from((ip, address.port())),
        // As it is: with its scope.
        IpAddr::V6(_) => address,
    }
}

/// `ip`, or loopback of the same family if it is unspecified.
fn loopback_for(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(list: &[&str]) -> ListenAddresses {
        list.iter().map(|text| text.parse().unwrap()).collect()
    }

    #[test]
    fn ipv6_only_exactly_where_an_ipv4_address_shares_the_port() {
        let list = addresses(&["127.0.0.1:53", "[::1]:53", "[::1]:54", "[::]:55"]);
        let only: Vec<bool> = list.iter().map(|listen| listen.ipv6_only).collect();
        assert_eq!(only, [false, true, false, false]);
    }

    #[test]
    fn addresses_that_cannot_be_bound_together_clash() {
        for (list, clash) in [
            (&["0.0.0.0:53", "[::]:53"][..], None),
            (&["10.0.0.1:53", "10.0.0.2:53", "[::]:53"], None),
            (&["0.0.0.0:53", "127.0.0.1:5353"], None),
            (&["127.0.0.1:0", "127.0.0.1:0"], None),
            (&["[fe80::1%1]:53", "[fe80::1%2]:53"], None),
            (&["0.0.0.0:53", "127.0.0.1:53"], Some((1, "0.0.0.0:53"))),
            (&["127.0.0.1:53", "0.0.0.0:53"], Some((1, "127.0.0.1:53"))),
            (&["[::]:53", "[::1]:53"], Some((1, "[::]:53"))),
            (
                &["10.0.0.1:53", "10.0.0.2:53", "10.0.0.1:53"],
                Some((2, "10.0.0.1:53")),
            ),
            (
                &["10.0.0.1:53", "[::ffff:10.0.0.1]:53"],
                Some((1, "10.0.0.1:53")),
            ),
        ] {
            let clash = clash.map(|(index, earlier)| (index, earlier.parse().unwrap()));
            assert_eq!(addresses(list).clash(), clash, "{list:?}");
        }
    }

    #[test]
    fn two_lists_clash_by_what_each_takes() {
        for (ours, theirs, clash) in [
            (&["10.0.0.2:53"][..], &["10.0.0.1:53"][..], false),
            (&["10.0.0.1:53"], &["10.0.0.1:53"], true),
            (&["10.0.0.1:53"], &["0.0.0.0:53"], true),
            (&["[::1]:53"], &["0.0.0.0:53"], false),
            // Alone, `[::]` takes IPv4 too.
            (&["[::]:53"], &["0.0.0.0:53"], true),
            (&["0.0.0.0:80", "[::]:80"], &["[::1]:53"], false),
            // IPv6-only beside 10.0.0.1, so 10.0.0.2 is free.
            (&["10.0.0.1:53", "[::]:53"], &["10.0.0.2:53"], false),
        ] {
            let (ours, theirs) = (addresses(ours), addresses(theirs));
            assert_eq!(ours.clash_with(&theirs).is_some(), clash, "{ours:?}");
            assert_eq!(theirs.clash_with(&ours).is_some(), clash, "{theirs:?}");
        }
    }

    #[test]
    fn a_server_is_reached_by_its_addresses_and_by_loopback_for_a_wildcard() {
        for (list, target, reached) in [
            (&["0.0.0.0:53"][..], "127.0.0.1:53", true),
            (&["0.0.0.0:53"], "127.0.0.53:53", true),
            (&["0.0.0.0:53"], "0.0.0.0:53", true),
            (&["0.0.0.0:53"], "[::ffff:127.0.0.1]:53", true),
            (&["0.0.0.0:53"], "127.0.0.1:5353", false),
            // Another server may well be there.
            (&["0.0.0.0:53"], "[::1]:53", false),
            (&["0.0.0.0:53"], "10.0.0.1:53", false),
            (&["[::]:53"], "[::1]:53", true),
            (&["[::]:53"], "127.0.0.1:53", true),
            (&["10.0.0.1:53", "[::]:53"], "127.0.0.1:53", false),
            (&["10.0.0.1:53"], "10.0.0.1:53", true),
            (&["10.0.0.1:53"], "127.0.0.1:53", false),
            (&["127.0.0.1:53"], "0.0.0.0:53", true),
        ] {
            assert_eq!(
                addresses(list).reached_by(target.parse().unwrap()),
                reached,
                "{list:?} by {target}"
            );
        }
    }

    #[test]
    fn local_targets_are_loopback_for_a_wildcard() {
        for (list, targets) in [
            (
                &["0.0.0.0:5353", "[::]:5353"][..],
                &["127.0.0.1:5353", "[::1]:5353"][..],
            ),
            (&["[::]:53"], &["[::1]:53", "127.0.0.1:53"]),
            (&["192.168.1.5:53"], &["192.168.1.5:53"]),
        ] {
            let targets: Vec<SocketAddr> = targets.iter().map(|t| t.parse().unwrap()).collect();
            assert_eq!(addresses(list).local_targets(), targets, "{list:?}");
        }
    }
}
