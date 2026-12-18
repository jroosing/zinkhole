//! A set of domain names, each matching itself, the names below it, or both.

use crate::name::{DomainName, NameMap};
use crate::rules::Matching;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Flags {
    /// Matches the name itself.
    exact: bool,
    /// Matches every name below it.
    subdomains: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    names: NameMap<Flags>,
}

impl DomainSet {
    #[must_use]
    pub fn new() -> DomainSet {
        DomainSet::default()
    }

    /// Adds `name`. Adding a name again widens what it matches.
    pub fn insert(&mut self, name: DomainName, matching: Matching) {
        let flags = self.names.or_default(name);
        match matching {
            Matching::DomainAndSubdomains => {
                flags.exact = true;
                flags.subdomains = true;
            }
            Matching::SubdomainsOnly => flags.subdomains = true,
        }
    }

    /// True if `name` is in the set, or below a name that matches its
    /// subdomains.
    #[must_use]
    pub fn matches(&self, name: &DomainName) -> bool {
        self.names.get(name).is_some_and(|flags| flags.exact)
            || self.names.above(name).any(|flags| flags.subdomains)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Returns memory the set no longer needs, once it is complete.
    pub fn shrink_to_fit(&mut self) {
        self.names.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::name;

    #[test]
    fn exact_and_subdomain_matching() {
        let mut set = DomainSet::new();
        set.insert(name("ads.example.com"), Matching::DomainAndSubdomains);
        set.insert(name("tracker.net"), Matching::SubdomainsOnly);

        assert!(set.matches(&name("ads.example.com")));
        assert!(set.matches(&name("x.y.ads.example.com")));
        assert!(!set.matches(&name("example.com")));
        assert!(!set.matches(&name("bads.example.com")));
        assert!(!set.matches(&name("tracker.net")));
        assert!(set.matches(&name("a.tracker.net")));
        assert!(!set.matches(&name("")));

        // Adding the same name again widens what it matches.
        set.insert(name("tracker.net"), Matching::DomainAndSubdomains);
        assert!(set.matches(&name("tracker.net")));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn many_names() {
        let mut set = DomainSet::new();
        for i in 0..20_000 {
            set.insert(
                name(&format!("host{i}.example.org")),
                Matching::DomainAndSubdomains,
            );
        }
        set.shrink_to_fit();
        assert_eq!(set.len(), 20_000);
        assert!((0..20_000).all(|i| set.matches(&name(&format!("www.host{i}.example.org")))));
        assert!(!set.matches(&name("host20000.example.org")));
    }
}
