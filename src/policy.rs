//! The Policy: decides how a name is answered before any upstream server is
//! asked (steps 2-5 of the query pipeline: local records, blocked names,
//! forwarded zones, private names). It is built from two parts, each
//! immutable once built and swapped whole:
//!
//! - the part built from the Policy settings: local records, inline rules
//!   and response settings, replaced at once by a Reload or a Sync;
//! - the [`Lists`], loaded in the background and replaced by
//!   [`Policy::replace_lists`], unless that would weaken blocking.
//!
//! Queries read both without taking a lock.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use arc_swap::ArcSwap;
use hickory_proto::rr::RecordType;

use crate::config::{BlockResponse, PolicySettings, PrivateNames};
use crate::domain_set::DomainSet;
use crate::lists::Lists;
use crate::local::LocalZone;
use crate::name::{DomainName, NameMap};
use crate::rules::InlineRule;

/// Firefox turns on DNS over HTTPS by itself, bypassing this resolver, unless
/// this name fails to resolve.
const FIREFOX_DOH_CANARY: &str = "use-application-dns.net";

/// How the Policy says a name is answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// A local record: its addresses (both families; the answer takes the
    /// ones the question asks for). None for the reverse name of a local
    /// record's address, when asked for something else than its PTR record:
    /// the name exists, with nothing of that type.
    Local {
        addresses: Arc<[IpAddr]>,
        ttl: u32,
    },
    /// A reverse lookup (PTR) for a local record's address.
    Reverse {
        host: Arc<str>,
        ttl: u32,
    },
    Blocked(Blocked),
    /// A name in a forwarded zone: the cache, then the zone's server.
    Forward {
        server: SocketAddr,
    },
    /// A Private name no local record answers: never sent upstream.
    Private {
        ttl: u32,
    },
    /// Not decided here: the cache, then the upstream servers.
    Upstream,
}

/// How to answer a blocked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocked {
    pub response: BlockResponse,
    pub ttl: u32,
}

/// What the Policy in force is made of, for the Metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// As configured: names with their addresses, wildcards included.
    pub local_records: usize,
    /// Domains in the lists (not the inline rules).
    pub blocked_domains: usize,
    pub allowed_domains: usize,
}

/// Whether [`Policy::replace_lists`] put the new lists in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    Replaced,
    /// The new lists lack a source the current ones have
    /// ([`Lists::may_replace`]).
    Kept,
}

#[derive(Debug)]
pub struct Policy {
    settings: ArcSwap<BuiltSettings>,
    lists: ArcSwap<Lists>,
    /// Makes asking whether lists may replace the current ones, and
    /// replacing them, one step.
    replacing: Mutex<()>,
}

impl Policy {
    /// Starts with no lists; they are loaded separately and handed in with
    /// [`Policy::replace_lists`].
    #[must_use]
    pub fn new(settings: &PolicySettings) -> Policy {
        Policy {
            settings: ArcSwap::from_pointee(BuiltSettings::new(settings)),
            lists: ArcSwap::from_pointee(Lists::empty()),
            replacing: Mutex::new(()),
        }
    }

    /// Puts new Policy settings in force at once (a Reload or a Sync).
    pub fn apply(&self, settings: &PolicySettings) {
        self.settings.store(Arc::new(BuiltSettings::new(settings)));
    }

    /// Puts `lists` in force, if they may replace the current ones
    /// ([`Lists::may_replace`]).
    pub fn replace_lists(&self, lists: Lists) -> Replacement {
        let _writer = self
            .replacing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !lists.may_replace(&self.lists.load()) {
            return Replacement::Kept;
        }
        self.lists.store(Arc::new(lists));
        Replacement::Replaced
    }

    /// How `name` is answered.
    #[must_use]
    pub fn decide(&self, name: &DomainName, qtype: RecordType) -> Decision {
        let settings = self.settings.load();
        if let Some(addresses) = settings.local.lookup(name) {
            return Decision::Local {
                addresses,
                ttl: settings.local_ttl,
            };
        }
        if let Some(host) = settings.local.reverse_lookup(name) {
            let ttl = settings.local_ttl;
            return match qtype {
                RecordType::PTR | RecordType::ANY => Decision::Reverse { host, ttl },
                _ => Decision::Local {
                    addresses: Arc::default(),
                    ttl,
                },
            };
        }
        // Firefox asks for this name to learn whether it may use its own DNS
        // over HTTPS, and NXDOMAIN says no. An allow rule for the name says
        // yes: it is then a name like any other.
        let lists = self.lists.load();
        if name.as_str() == FIREFOX_DOH_CANARY && !is_allowed(&settings, &lists, name) {
            return Decision::Blocked(Blocked {
                response: BlockResponse::Nxdomain,
                ttl: settings.blocked.ttl,
            });
        }
        if is_blocked(&settings, &lists, name) {
            return Decision::Blocked(settings.blocked);
        }
        if let Some(server) = settings.forward.nearest(name).copied() {
            return Decision::Forward { server };
        }
        // A single label is a top-level domain as often as a host: its zone
        // records, which validating clients ask for (DS com), go upstream.
        // They say nothing about hosts on the LAN.
        let zone_records = name.is_single_label()
            && matches!(
                qtype,
                RecordType::NS | RecordType::SOA | RecordType::DS | RecordType::DNSKEY
            );
        if !settings.forward_private && !zone_records && settings.local.is_private(name) {
            return Decision::Private {
                ttl: settings.local_ttl,
            };
        }
        Decision::Upstream
    }

    /// How to block an upstream answer for `name` that makes it an alias
    /// (CNAME) of `target`: only if `target` is a blocked name and no allow
    /// rule matches `name`. Trackers hide behind such aliases (CNAME
    /// cloaking).
    #[must_use]
    pub fn block_alias(&self, name: &DomainName, target: &DomainName) -> Option<Blocked> {
        let settings = self.settings.load();
        let lists = self.lists.load();
        (is_blocked(&settings, &lists, target) && !is_allowed(&settings, &lists, name))
            .then_some(settings.blocked)
    }

    #[must_use]
    pub fn counts(&self) -> Counts {
        let lists = self.lists.load();
        Counts {
            local_records: self.settings.load().local_records,
            blocked_domains: lists.block().len(),
            allowed_domains: lists.allow().len(),
        }
    }

    /// The lists in force.
    #[must_use]
    pub fn lists(&self) -> Arc<Lists> {
        self.lists.load_full()
    }
}

/// Blocked unless an allow rule (inline or from a list) matches too. One
/// snapshot of each part, so a swap never mixes old and new rules.
fn is_blocked(settings: &BuiltSettings, lists: &Lists, name: &DomainName) -> bool {
    let blocked = settings.block.matches(name) || lists.block().matches(name);
    blocked && !is_allowed(settings, lists, name)
}

fn is_allowed(settings: &BuiltSettings, lists: &Lists, name: &DomainName) -> bool {
    settings.allow.matches(name) || lists.allow().matches(name)
}

/// The part of the Policy built from the Policy settings. Cheap to build, so a
/// Reload or a Sync applies at once.
#[derive(Debug)]
struct BuiltSettings {
    local: LocalZone,
    local_records: usize,
    local_ttl: u32,
    forward_private: bool,
    /// Forwarded zones and their servers: the longest zone a name is in wins.
    forward: NameMap<SocketAddr>,
    /// Inline rules.
    block: DomainSet,
    allow: DomainSet,
    blocked: Blocked,
}

impl BuiltSettings {
    fn new(settings: &PolicySettings) -> BuiltSettings {
        let mut block = DomainSet::new();
        let mut allow = DomainSet::new();
        for rule in settings.blocking.block.iter().flat_map(InlineRule::rules) {
            let set = if rule.exception {
                &mut allow
            } else {
                &mut block
            };
            set.insert(rule.name.clone(), rule.matching);
        }
        for rule in settings.blocking.allow.iter().flat_map(InlineRule::rules) {
            allow.insert(rule.name.clone(), rule.matching);
        }
        BuiltSettings {
            local: LocalZone::new(&settings.local.records),
            local_records: settings.local.records.len(),
            local_ttl: settings.local.ttl,
            forward_private: settings.local.private_names == PrivateNames::Forward,
            forward: settings
                .local
                .forward
                .iter()
                .map(|(zone, server)| (zone.0.clone(), server.0))
                .collect(),
            block,
            allow,
            blocked: Blocked {
                response: settings.blocking.response,
                ttl: settings.blocking.ttl,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Source};
    use crate::lists::Sources;
    use crate::name::name;

    const UPSTREAM: &str = "[upstream]\nservers = [\"9.9.9.9\"]\n";

    fn settings(toml: &str) -> PolicySettings {
        Config::parse(&format!("{UPSTREAM}{toml}"))
            .unwrap_or_else(|e| panic!("{e}"))
            .policy_settings()
    }

    fn policy(toml: &str) -> Policy {
        Policy::new(&settings(toml))
    }

    /// Lists from one blocklist and one allowlist with these texts.
    fn lists(blocklist: &str, allowlist: &str) -> Lists {
        let source = |path: &str| vec![Source::File(path.into())];
        let sources = Sources {
            blocklists: source("/block.txt"),
            allowlists: source("/allow.txt"),
        };
        Lists::from_texts(&sources, &[Some(blocklist), Some(allowlist)])
    }

    #[test]
    fn a_local_record_decides_local_with_its_addresses_and_ttl() {
        let policy = policy(
            "[local]\nttl = 120\n[local.records]\n\"nas.lan\" = [\"192.168.1.10\", \"fd00::10\"]\n",
        );
        let Decision::Local { addresses, ttl } = policy.decide(&name("nas.lan"), RecordType::A)
        else {
            panic!()
        };
        assert_eq!(ttl, 120);
        assert_eq!(addresses.len(), 2);
    }

    #[test]
    fn a_ptr_query_for_a_local_address_decides_reverse() {
        let policy = policy("[local.records]\n\"nas.lan\" = \"192.168.1.10\"\n");
        for qtype in [RecordType::PTR, RecordType::ANY] {
            let reverse = policy.decide(&name("10.1.168.192.in-addr.arpa"), qtype);
            assert!(
                matches!(&reverse, Decision::Reverse { host, ttl: 300 } if &**host == "nas.lan"),
                "{reverse:?}"
            );
        }
        // The name exists: other types get an empty answer, not NXDOMAIN,
        // which would deny the PTR record too.
        for qtype in [RecordType::A, RecordType::SOA] {
            let empty = policy.decide(&name("10.1.168.192.in-addr.arpa"), qtype);
            assert!(
                matches!(&empty, Decision::Local { addresses, ttl: 300 } if addresses.is_empty()),
                "{empty:?}"
            );
        }
        assert_eq!(
            policy.decide(&name("11.1.168.192.in-addr.arpa"), RecordType::A),
            Decision::Private { ttl: 300 }
        );
    }

    #[test]
    fn block_rules_and_allow_rules() {
        let policy = policy(
            "[blocking]\nttl = 30\nblock = [\"ads.example.com\", \"*.tracker.net\"]\nallow = [\"ok.ads.example.com\"]\n",
        );
        let blocked = Decision::Blocked(Blocked {
            response: BlockResponse::Zero,
            ttl: 30,
        });
        assert_eq!(
            policy.decide(&name("ads.example.com"), RecordType::A),
            blocked
        );
        assert_eq!(
            policy.decide(&name("x.ads.example.com"), RecordType::HTTPS),
            blocked
        );
        assert_eq!(
            policy.decide(&name("a.tracker.net"), RecordType::A),
            blocked
        );
        assert_eq!(
            policy.decide(&name("tracker.net"), RecordType::A),
            Decision::Upstream
        );
        assert_eq!(
            policy.decide(&name("ok.ads.example.com"), RecordType::A),
            Decision::Upstream
        );
        assert_eq!(
            policy.decide(&name("example.com"), RecordType::A),
            Decision::Upstream
        );
    }

    #[test]
    fn rules_from_lists_block_and_allow_like_inline_rules() {
        let policy = policy(
            "[blocking]\nblock = [\"inline-blocked.example\"]\nallow = [\"list-blocked.example\"]\n",
        );
        policy.replace_lists(lists(
            "0.0.0.0 ads.example\n||list-blocked.example^\n@@||good.ads.example^\n",
            "inline-blocked.example\n",
        ));
        assert!(matches!(
            policy.decide(&name("ads.example"), RecordType::A),
            Decision::Blocked(_)
        ));
        // Allow rules win, wherever each rule comes from.
        assert_eq!(
            policy.decide(&name("good.ads.example"), RecordType::A),
            Decision::Upstream
        );
        assert_eq!(
            policy.decide(&name("list-blocked.example"), RecordType::A),
            Decision::Upstream
        );
        assert_eq!(
            policy.decide(&name("inline-blocked.example"), RecordType::A),
            Decision::Upstream
        );
    }

    #[test]
    fn the_firefox_canary_is_nxdomain_whatever_the_block_response() {
        let policy = policy("");
        let decision = policy.decide(&name("use-application-dns.net"), RecordType::A);
        assert_eq!(
            decision,
            Decision::Blocked(Blocked {
                response: BlockResponse::Nxdomain,
                ttl: 300
            })
        );
    }

    #[test]
    fn an_allow_rule_for_the_firefox_canary_wins() {
        let policy = policy("[blocking]\nallow = [\"use-application-dns.net\"]\n");
        assert_eq!(
            policy.decide(&name("use-application-dns.net"), RecordType::A),
            Decision::Upstream
        );
    }

    #[test]
    fn the_zone_records_of_a_single_label_go_upstream_its_hosts_stay_private() {
        let p = policy("");
        let private = |decision| matches!(decision, Decision::Private { .. });
        for qtype in [
            RecordType::NS,
            RecordType::SOA,
            RecordType::DS,
            RecordType::DNSKEY,
        ] {
            assert_eq!(p.decide(&name("com"), qtype), Decision::Upstream, "{qtype}");
            // A validating client learns from the root that .lan is unsigned.
            assert_eq!(p.decide(&name("lan"), qtype), Decision::Upstream, "{qtype}");
            // Zones below are private for every type.
            assert!(private(p.decide(&name("home.arpa"), qtype)), "{qtype}");
            assert!(private(p.decide(&name("nas.lan"), qtype)), "{qtype}");
        }
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::TXT,
        ] {
            assert!(private(p.decide(&name("printer"), qtype)), "{qtype}");
            assert!(private(p.decide(&name("com"), qtype)), "{qtype}");
        }
    }

    #[test]
    fn private_names_decide_private_unless_forwarded() {
        let nxdomain = policy("");
        assert_eq!(
            nxdomain.decide(&name("printer"), RecordType::A),
            Decision::Private { ttl: 300 }
        );
        assert_eq!(
            nxdomain.decide(&name("nas.lan"), RecordType::A),
            Decision::Private { ttl: 300 }
        );
        let forward = policy("[local]\nprivate_names = \"forward\"\n");
        assert_eq!(
            forward.decide(&name("nas.lan"), RecordType::A),
            Decision::Upstream
        );
    }

    #[test]
    fn the_pipeline_order_local_then_blocked_then_forwarded_then_private() {
        let policy = policy(
            "[blocking]\nblock = [\"lan\", \"ads.home.arpa\"]\n[local.records]\n\"nas.lan\" = \"10.0.0.10\"\n\
             [local.forward]\n\"home.arpa\" = \"192.168.1.1\"\n",
        );
        // A local record wins over a block rule.
        assert!(matches!(
            policy.decide(&name("nas.lan"), RecordType::A),
            Decision::Local { .. }
        ));
        assert!(matches!(
            policy.decide(&name("tv.lan"), RecordType::A),
            Decision::Blocked(_)
        ));
        // A blocked name in a forwarded zone stays blocked; a private one is forwarded.
        assert!(matches!(
            policy.decide(&name("ads.home.arpa"), RecordType::A),
            Decision::Blocked(_)
        ));
        assert_eq!(
            policy.decide(&name("tv.home.arpa"), RecordType::A),
            Decision::Forward {
                server: "192.168.1.1:53".parse().unwrap()
            }
        );
    }

    #[test]
    fn the_longest_forwarded_zone_wins() {
        let policy = policy(
            "[local.forward]\n\"lan\" = \"192.168.1.1\"\n\"iot.lan\" = \"192.168.2.1:5353\"\n",
        );
        assert_eq!(
            policy.decide(&name("tv.lan"), RecordType::A),
            Decision::Forward {
                server: "192.168.1.1:53".parse().unwrap()
            }
        );
        assert_eq!(
            policy.decide(&name("cam.iot.lan"), RecordType::A),
            Decision::Forward {
                server: "192.168.2.1:5353".parse().unwrap()
            }
        );
        assert_eq!(
            policy.decide(&name("plan"), RecordType::A),
            Decision::Private { ttl: 300 }
        );
    }

    #[test]
    fn an_alias_of_a_blocked_name_is_blocked_unless_the_name_asked_for_is_allowed() {
        let policy = policy("[blocking]\nblock = [\"tracker.net\"]\nallow = [\"shop.example\"]\n");
        assert!(
            policy
                .block_alias(&name("metrics.cdn.example"), &name("x.tracker.net"))
                .is_some()
        );
        assert!(
            policy
                .block_alias(&name("metrics.shop.example"), &name("x.tracker.net"))
                .is_none()
        );
        assert!(
            policy
                .block_alias(&name("metrics.cdn.example"), &name("cdn.example"))
                .is_none()
        );
    }

    #[test]
    fn apply_replaces_local_records_and_inline_rules_at_once() {
        let policy = policy("[local.records]\n\"nas.lan\" = \"10.0.0.10\"\n");
        policy.apply(&settings("[blocking]\nblock = [\"ads.example\"]\n"));
        assert!(!matches!(
            policy.decide(&name("nas.lan"), RecordType::A),
            Decision::Local { .. }
        ));
        assert!(matches!(
            policy.decide(&name("ads.example"), RecordType::A),
            Decision::Blocked(_)
        ));
    }

    #[test]
    fn lists_that_would_weaken_blocking_are_kept_out() {
        let policy = policy("");
        let sources = Sources {
            blocklists: vec![Source::File("/a.txt".into()), Source::File("/b.txt".into())],
            allowlists: Vec::new(),
        };
        let blocks = |text| {
            matches!(
                policy.decide(&name(text), RecordType::A),
                Decision::Blocked(_)
            )
        };

        let first = Lists::from_texts(&sources, &[Some("a.example"), None]);
        assert_eq!(policy.replace_lists(first), Replacement::Replaced);
        let worse = Lists::from_texts(&sources, &[None, None]);
        assert_eq!(policy.replace_lists(worse), Replacement::Kept);
        assert!(blocks("a.example"));
        let better = Lists::from_texts(&sources, &[Some("a.example"), Some("b.example")]);
        assert_eq!(policy.replace_lists(better), Replacement::Replaced);
        assert!(blocks("a.example") && blocks("b.example"));
    }

    #[test]
    fn counts_are_those_of_the_records_and_lists_in_force() {
        let policy = policy(
            "[blocking]\nblock = [\"inline.example\"]\n[local.records]\n\"nas.lan\" = \"10.0.0.10\"\n\"*.apps.lan\" = \"10.0.0.11\"\n",
        );
        assert_eq!(
            policy.counts(),
            Counts {
                local_records: 2,
                blocked_domains: 0,
                allowed_domains: 0
            }
        );
        policy.replace_lists(lists("a.example\nb.example\n", "c.example\n"));
        assert_eq!(
            policy.counts(),
            Counts {
                local_records: 2,
                blocked_domains: 2,
                allowed_domains: 1
            }
        );
    }

    #[test]
    fn decisions_are_consistent_while_lists_are_swapped_concurrently() {
        let policy = Arc::new(policy(""));
        let swapper = {
            let policy = Arc::clone(&policy);
            std::thread::spawn(move || {
                for i in 0..200 {
                    let text = if i % 2 == 0 {
                        "ads.example\n"
                    } else {
                        "other.example\n"
                    };
                    policy.replace_lists(lists(text, ""));
                }
            })
        };
        for _ in 0..2000 {
            let decision = policy.decide(&name("ads.example"), RecordType::A);
            assert!(matches!(
                decision,
                Decision::Blocked(_) | Decision::Upstream
            ));
        }
        swapper.join().unwrap();
    }
}
