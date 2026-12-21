//! Domain names as the Policy compares them: [`DomainName`], which holds a
//! name only in its normalized form, and [`NameMap`], which finds what is
//! kept for a name or for the names above it.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::fmt;

use hickory_proto::rr::Name;

/// The longest name DNS allows, without the trailing dot.
const MAX_LEN: usize = 253;
/// The longest label DNS allows.
const MAX_LABEL_LEN: usize = 63;

/// A domain name in lowercase, without the trailing dot. However a name is
/// written, in a list, in the config or in a query, it has this one form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainName(Box<str>);

impl DomainName {
    /// `text` as a name: labels of 1 to 63 letters, digits, hyphens or
    /// underscores (lists contain names like `_dmarc.example.com`), at most
    /// 253 characters in all. None if it is no name.
    #[must_use]
    pub fn parse(text: &str) -> Option<DomainName> {
        DomainName::zone(text).ok()
    }

    /// Like [`DomainName::parse`], saying what is wrong.
    ///
    /// # Errors
    ///
    /// What is wrong with the name.
    pub fn zone(text: &str) -> Result<DomainName, String> {
        let name = without_dot(text);
        check_lengths(name)?;
        let valid = |byte| is_hostname_byte(byte) || byte == b'_';
        if !name.split('.').all(|label| label.bytes().all(valid)) {
            return Err("only letters, digits, hyphens, underscores and dots".to_owned());
        }
        Ok(DomainName::normalized(name))
    }

    /// `text` as a hostname. Stricter than [`DomainName::parse`], which
    /// takes what lists and zones hold: a hostname has no underscores, and no
    /// hyphen at either end of a label.
    ///
    /// # Errors
    ///
    /// What is wrong with the name.
    pub fn hostname(text: &str) -> Result<DomainName, String> {
        let name = without_dot(text);
        check_lengths(name)?;
        for label in name.split('.') {
            if label.starts_with('-') || label.ends_with('-') {
                return Err("a label may not start or end with a hyphen".to_owned());
            }
            if !label.bytes().all(is_hostname_byte) {
                return Err("only letters, digits, hyphens and dots".to_owned());
            }
        }
        Ok(DomainName::normalized(name))
    }

    /// The name in a DNS message. Not checked further: a query may ask for
    /// any name, and one that could not be in a list simply matches nothing
    /// itself. The names above it count all the same, so where its labels end
    /// must stay clear: a `.` within a label is written `\046`, and a
    /// backslash `\092`, as in a zone file (RFC 1035, section 5.1).
    #[must_use]
    pub fn from_wire(name: &Name) -> DomainName {
        let mut text = String::with_capacity(name.len());
        for (index, label) in name.iter().enumerate() {
            if index > 0 {
                text.push('.');
            }
            for c in String::from_utf8_lossy(label).chars() {
                match c {
                    '.' => text.push_str("\\046"),
                    '\\' => text.push_str("\\092"),
                    c => text.push(c.to_ascii_lowercase()),
                }
            }
        }
        DomainName(text.into())
    }

    fn normalized(name: &str) -> DomainName {
        DomainName(name.to_ascii_lowercase().into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True for a name of one label, such as `printer` or `com`. The root
    /// has none.
    #[must_use]
    pub fn is_single_label(&self) -> bool {
        !self.0.is_empty() && !self.0.contains('.')
    }

    /// The names above this one, nearest first: `a.b.lan` gives `b.lan`,
    /// `lan`.
    fn parents(&self) -> impl Iterator<Item = &str> {
        self.0
            .match_indices('.')
            .filter_map(|(dot, _)| self.0.get(dot + 1..))
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lets a [`NameMap`] look up a part of a name without copying it. Equal and
/// hashed as its text is, as `Borrow` asks.
impl Borrow<str> for DomainName {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// The lengths every name keeps to: its own, and each label's.
fn check_lengths(name: &str) -> Result<(), String> {
    if name.len() > MAX_LEN {
        return Err(format!("longer than {MAX_LEN} characters"));
    }
    if name
        .split('.')
        .any(|label| !(1..=MAX_LABEL_LEN).contains(&label.len()))
    {
        return Err(format!("each label needs 1 to {MAX_LABEL_LEN} characters"));
    }
    Ok(())
}

fn without_dot(text: &str) -> &str {
    text.strip_suffix('.').unwrap_or(text)
}

/// A letter, a digit or a hyphen: what every label may hold.
fn is_hostname_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

/// Something kept per name. A lookup costs at most one hash lookup per label
/// of the name asked for.
///
/// The standard `HashMap` hashes with a key chosen at random per process, so
/// a list cannot be crafted to make lookups slow.
#[derive(Debug, Clone)]
pub struct NameMap<V>(HashMap<DomainName, V>);

impl<V> Default for NameMap<V> {
    fn default() -> Self {
        NameMap(HashMap::new())
    }
}

impl<V> NameMap<V> {
    /// What is kept for `name` itself.
    #[must_use]
    pub fn get(&self, name: &DomainName) -> Option<&V> {
        self.0.get(name)
    }

    /// What is kept for the names above `name`, nearest first.
    pub fn above(&self, name: &DomainName) -> impl Iterator<Item = &V> {
        name.parents().filter_map(|parent| self.0.get(parent))
    }

    /// What is kept for `name`, else for the nearest name above it.
    #[must_use]
    pub fn nearest(&self, name: &DomainName) -> Option<&V> {
        self.get(name).or_else(|| self.above(name).next())
    }

    pub fn insert(&mut self, name: DomainName, value: V) {
        self.0.insert(name, value);
    }

    /// What is kept for `name`, `V::default()` if there was nothing yet.
    pub fn or_default(&mut self, name: DomainName) -> &mut V
    where
        V: Default,
    {
        self.0.entry(name).or_default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns memory the map no longer needs, once it is complete.
    pub fn shrink_to_fit(&mut self) {
        self.0.shrink_to_fit();
    }
}

impl<V> FromIterator<(DomainName, V)> for NameMap<V> {
    fn from_iter<I: IntoIterator<Item = (DomainName, V)>>(entries: I) -> Self {
        NameMap(entries.into_iter().collect())
    }
}

/// The name a query for `text` asks for, for tests.
#[cfg(test)]
pub(crate) fn name(text: &str) -> DomainName {
    DomainName::from_wire(&Name::from_ascii(text).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Option<String> {
        DomainName::parse(text).map(|name| name.to_string())
    }

    #[test]
    fn a_name_is_lowercase_without_the_root_dot_and_valid() {
        assert_eq!(
            parsed("Ads.Example.COM.").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            parsed("_dmarc.example.com").as_deref(),
            Some("_dmarc.example.com")
        );
        for bad in [
            "",
            ".",
            "a..b",
            ".a",
            "a b",
            "ads.example.com##.ad",
            "ex!ample.com",
            "über.de",
        ] {
            assert_eq!(parsed(bad), None, "{bad}");
        }
        assert_eq!(parsed(&"a".repeat(64)), None);
        assert!(parsed(&"a".repeat(63)).is_some());
        let long = vec!["a".repeat(63); 4].join(".");
        assert_eq!(parsed(&long), None);
    }

    #[test]
    fn a_hostname_is_stricter_than_a_name() {
        for good in ["nas.lan", "a-b.example.com", "1.168.192.in-addr.arpa", "x"] {
            assert_eq!(
                DomainName::hostname(good).ok(),
                DomainName::parse(good),
                "{good}"
            );
        }
        assert_eq!(
            DomainName::hostname("NAS.Lan.").unwrap().as_str(),
            "nas.lan"
        );
        for (bad, why) in [
            ("_dmarc.example.com", "only letters"),
            ("-a.lan", "hyphen"),
            ("a-.lan", "hyphen"),
            ("a..lan", "each label"),
            ("", "each label"),
        ] {
            let error = DomainName::hostname(bad).unwrap_err();
            assert!(error.contains(why), "{bad}: {error}");
        }
        // The limits are the ones every name has.
        let label = "a".repeat(MAX_LABEL_LEN);
        assert!(DomainName::hostname(&label).is_ok());
        assert!(DomainName::hostname(&format!("{label}a")).is_err());
        let longest = vec!["a".repeat(MAX_LABEL_LEN); 4].join(".");
        assert!(longest.len() > MAX_LEN);
        assert!(DomainName::hostname(&longest).unwrap_err().contains("253"));
    }

    #[test]
    fn a_name_may_have_what_a_hostname_may_not() {
        for name in ["_msdcs.corp.lan", "_dmarc.example.com", "-a.lan", "a-.lan"] {
            assert!(DomainName::zone(name).is_ok(), "{name}");
            assert!(DomainName::hostname(name).is_err(), "{name}");
        }
        for (bad, why) in [
            ("a b.lan", "only letters"),
            ("ex!ample.com", "only letters"),
            ("a..lan", "each label"),
            ("", "each label"),
        ] {
            assert!(DomainName::zone(bad).unwrap_err().contains(why), "{bad}");
        }
    }

    #[test]
    fn a_name_from_a_message_is_the_one_in_the_lists() {
        assert_eq!(name("NAS.Lan."), DomainName::parse("nas.lan").unwrap());
        assert_eq!(DomainName::from_wire(&Name::root()).as_str(), "");
    }

    #[test]
    fn a_dot_within_a_label_does_not_end_it() {
        let wire = |labels: &[&[u8]]| {
            DomainName::from_wire(&Name::from_labels(labels.iter().copied()).unwrap())
        };
        let dotted = wire(&[b"a.B", b"lan"]);
        assert_eq!(dotted.as_str(), "a\\046b.lan");
        assert_eq!(dotted.parents().collect::<Vec<_>>(), ["lan"]);
        // Not to be mistaken for one that spells out the escape.
        assert_ne!(wire(&[b"a\\046b", b"lan"]), dotted);
        assert!(wire(&[b"a.b"]).is_single_label());
    }

    #[test]
    fn single_labels() {
        assert!(name("printer.").is_single_label());
        assert!(!name("nas.lan.").is_single_label());
        assert!(!name(".").is_single_label());
    }

    #[test]
    fn the_nearest_name_above_wins_and_only_whole_labels_count() {
        let map: NameMap<&str> = ["lan", "iot.lan"]
            .into_iter()
            .map(|zone| (name(zone), zone))
            .collect();
        assert_eq!(map.nearest(&name("cam.iot.lan")), Some(&"iot.lan"));
        assert_eq!(map.nearest(&name("iot.lan")), Some(&"iot.lan"));
        assert_eq!(map.nearest(&name("nas.lan")), Some(&"lan"));
        assert_eq!(map.nearest(&name("plan")), None);
        assert_eq!(map.nearest(&name(".")), None);
        let above: Vec<_> = map.above(&name("a.b.iot.lan")).collect();
        assert_eq!(above, [&"iot.lan", &"lan"], "nearest first");
        assert_eq!(map.above(&name("lan")).count(), 0, "not the name itself");
    }
}
