//! Domain matching: exact names, suffixes, keywords and regular expressions.

use std::collections::HashSet;

use regex::RegexSet;

use crate::{Error, Result, error::quoted};

/// The three kinds of key sing-box's domain matcher stores. Keys are kept
/// ASCII-lowercase and without final dots, the form names are matched in
/// (see [`normalize_domain`]): an entry written with capitals or as a
/// fully qualified name would otherwise never match (sing-box keeps both as
/// written).
///
/// - exact: `domain` entries.
/// - root suffix: `domain_suffix` without a leading dot; matches the name
///   itself and every subdomain (`example.com` matches `a.example.com`, not
///   `aexample.com`).
/// - string suffix: `domain_suffix` with a leading dot, and the legacy
///   `.srs` v1 encoding; matches any name ending in the string.
#[derive(Debug, Default)]
pub(crate) struct DomainSet {
    exact: HashSet<Box<str>>,
    root: HashSet<Box<str>>,
    suffix: HashSet<Box<str>>,
    /// Some string suffix does not start with a dot (only crafted `.srs`
    /// files have these), so every position must be tried, not only dots.
    suffix_any_start: bool,
}

impl DomainSet {
    pub(crate) fn add_domain(&mut self, domain: &str) {
        self.exact.insert(key(domain));
    }

    /// A `domain_suffix` entry as written in rules.
    pub(crate) fn add_suffix(&mut self, suffix: &str) {
        if suffix.starts_with('.') {
            self.add_string_suffix(suffix);
        } else {
            self.add_root_suffix(suffix);
        }
    }

    pub(crate) fn add_root_suffix(&mut self, suffix: &str) {
        self.root.insert(key(suffix));
    }

    pub(crate) fn add_string_suffix(&mut self, suffix: &str) {
        if !suffix.starts_with('.') {
            self.suffix_any_start = true;
        }
        self.suffix.insert(key(suffix));
    }

    pub(crate) fn shrink(&mut self) {
        self.exact.shrink_to_fit();
        self.root.shrink_to_fit();
        self.suffix.shrink_to_fit();
    }

    /// `domain` must be normalized (see [`normalize_domain`]).
    pub(crate) fn matches(&self, domain: &str) -> bool {
        if self.exact.contains(domain) || self.root.contains(domain) || self.suffix.contains(domain)
        {
            return true;
        }
        let check_root = !self.root.is_empty();
        let check_suffix = !self.suffix.is_empty();
        if self.suffix_any_start
            && domain
                .char_indices()
                .skip(1)
                .any(|(i, _)| self.suffix.contains(&domain[i..]))
        {
            return true;
        }
        for (i, byte) in domain.bytes().enumerate() {
            if byte != b'.' {
                continue;
            }
            if check_root && self.root.contains(&domain[i + 1..]) {
                return true;
            }
            if check_suffix && !self.suffix_any_start && self.suffix.contains(&domain[i..]) {
                return true;
            }
        }
        false
    }
}

fn key(entry: &str) -> Box<str> {
    without_final_dots(entry)
        .to_ascii_lowercase()
        .into_boxed_str()
}

/// `name` without its final dots, unless that leaves it empty: `.` stays
/// the root, not an empty name. All of them go, not one: the resolver drops
/// two (its own and `encode_query`'s), so `a.test..` reaches `a.test` and
/// must match as `a.test`, also when a `resolve` action looks it up.
fn without_final_dots(name: &str) -> &str {
    match name.trim_end_matches('.') {
        "" => name,
        trimmed => trimmed,
    }
}

/// `domain_keyword` entries, ASCII-lowercased for the same reason as
/// [`DomainSet`] keys. A final dot stays: a keyword is a substring, and
/// `google.` must not match `googleapis.com`.
pub(crate) fn keywords<'a>(entries: impl IntoIterator<Item = &'a str>) -> Box<[Box<str>]> {
    entries
        .into_iter()
        .map(|k| k.to_ascii_lowercase().into_boxed_str())
        .collect()
}

/// The destination-address items of one rule: any of them matching satisfies the group.
#[derive(Debug, Default)]
pub(crate) struct DomainItems {
    pub(crate) set: Option<DomainSet>,
    pub(crate) keywords: Box<[Box<str>]>,
    pub(crate) regex: Option<RegexSet>,
}

impl DomainItems {
    pub(crate) fn is_empty(&self) -> bool {
        self.set.is_none() && self.keywords.is_empty() && self.regex.is_none()
    }

    pub(crate) fn matches(&self, domain: Option<&str>) -> bool {
        let Some(domain) = domain else {
            return false;
        };
        self.set.as_ref().is_some_and(|s| s.matches(domain))
            || self.keywords.iter().any(|k| domain.contains(&**k))
            || self.regex.as_ref().is_some_and(|r| r.is_match(domain))
    }
}

/// Compile limit per rule's regular expressions, so a hostile rule-set
/// cannot make compilation take gigabytes.
const REGEX_SIZE_LIMIT: usize = 8 << 20;

pub(crate) fn compile_regex(patterns: &[impl AsRef<str>]) -> Result<RegexSet> {
    regex::RegexSetBuilder::new(patterns)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| regex_error(patterns, &e))
}

/// A syntax error names the pattern by index and quotes only its head: the
/// crate's message repeats the pattern verbatim, newlines included, and
/// patterns can come from a remote rule-set.
fn regex_error(patterns: &[impl AsRef<str>], e: &regex::Error) -> Error {
    let regex::Error::Syntax(message) = e else {
        return Error::new(format!("domain_regex: {e}"));
    };
    // The last line is the kind of error, without the pattern.
    let why = message
        .lines()
        .last()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("error: ");
    // A zero size limit stops each pattern right after parsing, so a syntax
    // error is the only one left. This parses again up to the culprit; the
    // regex byte budget bounds that as it bounds the set build.
    let culprit = patterns.iter().enumerate().find(|(_, p)| {
        matches!(
            regex::RegexBuilder::new(p.as_ref()).size_limit(0).build(),
            Err(regex::Error::Syntax(_))
        )
    });
    match culprit {
        Some((i, p)) => Error::new(format!("domain_regex[{i}] {}: {why}", quoted(p.as_ref()))),
        None => Error::new(format!("domain_regex: {why}")),
    }
}

/// A DNS host name as the server takes one from a sniffed handshake or the
/// configuration: labels of 1 to 63 letters, digits, `-` and `_` (`_` as
/// in service names; `-` also first or last, as names in use have it and
/// DNS allows, RFC 2181 11), at most 253 bytes without the optional final
/// dot, and a last label that is not all digits (RFC 3696 2: such a name reads as an IPv4 address, as
/// `127.1` and `10.0.0.01` do). Returns the name without the final dot.
#[must_use]
pub fn dns_name(text: &str) -> Option<&str> {
    let name = text.strip_suffix('.').unwrap_or(text);
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let numeric = name
        .rsplit('.')
        .next()
        .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()));
    (name.len() <= 253 && !numeric && name.split('.').all(label)).then_some(name)
}

/// Longest name a destination or sniffed domain can have here.
pub const MAX_DOMAIN_LEN: usize = 255;

/// The form domains are matched in: `domain` ASCII-lowercased and without
/// its final dots (`a.test.` names the same host as `a.test`; `.` stays), written into
/// `buf` without allocating; `None` if it is longer than
/// [`MAX_DOMAIN_LEN`]. sing-box lowercases with full Unicode rules and keeps
/// the dot; non-ASCII names reach a server only as punycode, which is ASCII.
#[must_use]
pub fn normalize_domain<'a>(domain: &str, buf: &'a mut [u8; MAX_DOMAIN_LEN]) -> Option<&'a str> {
    let domain = without_final_dots(domain);
    let out = buf.get_mut(..domain.len())?;
    out.copy_from_slice(domain.as_bytes());
    out.make_ascii_lowercase();
    // ASCII lowercasing keeps UTF-8 valid.
    std::str::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names_have_label_structure() {
        let long_label = "a".repeat(63);
        let long_name = format!("{0}.{0}.{0}.{1}", long_label, "a".repeat(61));
        assert_eq!(long_name.len(), 253);
        for (text, name) in [
            ("a", "a"),
            ("a.test.", "a.test"),
            ("_srv._tcp.a-b.test", "_srv._tcp.a-b.test"),
            ("1a.2b", "1a.2b"),
            ("-a.b-.c--d", "-a.b-.c--d"),
            (&*long_label, &*long_label),
            (&*long_name, &*long_name),
            (&*format!("{long_name}."), &*long_name),
        ] {
            assert_eq!(dns_name(text), Some(name), "{text}");
        }
        for text in [
            "",
            ".",
            "a..b",
            ".a",
            "a..",
            "a b",
            "a*b",
            "127.1",
            "999.1.1.1",
            "10.0.0.01",
            "a.123",
            &format!("{long_label}a"),
            &format!("{long_name}a"),
        ] {
            assert_eq!(dns_name(text), None, "{text:?}");
        }
    }

    fn set(domains: &[&str], suffixes: &[&str]) -> DomainSet {
        let mut s = DomainSet::default();
        for d in domains {
            s.add_domain(d);
        }
        for d in suffixes {
            s.add_suffix(d);
        }
        s
    }

    #[test]
    fn a_final_dot_names_the_same_host() {
        let s = set(&["exact.org."], &["Example.COM.", ".sub.net."]);
        for name in ["exact.org", "example.com", "a.example.com", "a.sub.net"] {
            assert!(s.matches(name), "{name}");
        }
        assert!(!s.matches("sub.net"));
        // Every final dot is dropped.
        let s = set(&["a.test.."], &[]);
        assert!(s.matches("a.test"));
        // The root stays the root.
        let s = set(&["."], &[]);
        assert!(s.matches("."));
        assert!(!s.matches(""));
    }

    #[test]
    fn sing_box_suffix_semantics() {
        let s = set(&["exact.org"], &["example.com", ".sub.net"]);
        assert!(s.matches("exact.org"));
        assert!(!s.matches("a.exact.org"));
        assert!(s.matches("example.com"));
        assert!(s.matches("a.b.example.com"));
        assert!(!s.matches("aexample.com"));
        assert!(!s.matches("example.com.cn"));
        assert!(s.matches("x.sub.net"));
        assert!(!s.matches("sub.net"));
        assert!(!s.matches("xsub.net"));
    }

    #[test]
    fn entries_are_lowercased() {
        let mut s = set(&["Exact.ORG"], &["Example.COM", ".Sub.Net"]);
        s.add_string_suffix("AMPLE.io");
        for name in ["exact.org", "a.example.com", "x.sub.net", "example.io"] {
            assert!(s.matches(name), "{name}");
        }
        assert_eq!(&*keywords(["GooG"])[0], "goog");
        // A keyword is a substring: its final dot stays.
        assert_eq!(&*keywords(["Google."])[0], "google.");
    }

    #[test]
    fn suffix_without_dot_matches_any_ending() {
        let mut s = DomainSet::default();
        s.add_string_suffix("ample.com");
        assert!(s.matches("example.com"));
        assert!(s.matches("ample.com"));
        assert!(!s.matches("mple.com"));
    }

    #[test]
    fn keywords_and_regex() {
        let items = DomainItems {
            set: None,
            keywords: vec!["goog".into()].into_boxed_slice(),
            regex: Some(compile_regex(&["^ad[0-9]+\\.".to_owned()]).unwrap()),
        };
        assert!(items.matches(Some("www.google.com")));
        assert!(items.matches(Some("ad42.example.com")));
        assert!(!items.matches(Some("bad42.example.com")));
        assert!(!items.matches(None));
    }

    #[test]
    fn normalized_form() {
        let mut buf = [0u8; MAX_DOMAIN_LEN];
        assert_eq!(
            normalize_domain("WWW.Example.COM", &mut buf),
            Some("www.example.com")
        );
        assert_eq!(normalize_domain(&"a".repeat(256), &mut buf), None);
        // A final dot does not count towards the length.
        let fqdn = format!("{}.", "a".repeat(MAX_DOMAIN_LEN));
        assert_eq!(
            normalize_domain(&fqdn, &mut buf).map(str::len),
            Some(MAX_DOMAIN_LEN)
        );
        assert_eq!(normalize_domain("A.Test.", &mut buf), Some("a.test"));
        assert_eq!(normalize_domain("a.test..", &mut buf), Some("a.test"));
        assert_eq!(normalize_domain("..", &mut buf), Some(".."));
        assert_eq!(normalize_domain(".", &mut buf), Some("."));
    }
}
