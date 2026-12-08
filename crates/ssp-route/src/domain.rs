//! Domain matching: exact names, suffixes, keywords and regular expressions.

use std::hash::{BuildHasher, RandomState};

use regex::RegexSet;

use crate::{Error, Result, error::quoted};

const KIND_EXACT: u8 = 1;
const KIND_ROOT: u8 = 2;
const KIND_SUFFIX: u8 = 4;

// Packed 64-bit hash table slot (0 means empty; valid entries have kind != 0):
// - bits  0..3  (3 bits):  kind bitmask (exact | root | suffix)
// - bits  3..12 (9 bits):  key byte length (up to 511)
// - bits 12..40 (28 bits): byte offset into `arena` (up to 256 MiB)
// - bits 40..64 (24 bits): top 24 bits of 64-bit hash (fast-reject fingerprint)
const KIND_MASK: u64 = 0x7;
const LEN_SHIFT: u32 = 3;
const LEN_BITS: u32 = 9;
const MAX_SLOT_LEN: usize = (1 << LEN_BITS) - 1;
const LEN_MASK: u64 = (1 << LEN_BITS) - 1;
const OFF_SHIFT: u32 = 12;
const OFF_BITS: u32 = 28;
const MAX_SLOT_OFF: usize = (1 << OFF_BITS) - 1;
const OFF_MASK: u64 = (1 << OFF_BITS) - 1;
const TAG_SHIFT: u32 = 40;
const TAG_MASK: u64 = u64::MAX << TAG_SHIFT;
const TAG_LEN_MASK: u64 = TAG_MASK | (LEN_MASK << LEN_SHIFT);

const HASH_K0: u64 = 0xa076_1d64_78bd_642f;
const HASH_K1: u64 = 0xe703_7ed1_a0b4_28db;

#[inline]
fn folded_mul(a: u64, b: u64) -> u64 {
    let r = u128::from(a) * u128::from(b);
    let bytes = r.to_le_bytes();
    let lo = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let hi = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    lo ^ hi
}

#[inline]
fn read_u64_le(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline]
fn read_u32_le(b: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Fast, per-set seeded 64-bit hash (wyhash-style 128-bit folded multiply).
/// Keys are immutable after build, and each set gets a fresh random seed.
#[inline]
fn hash_bytes(bytes: &[u8], seed: u64) -> u64 {
    let len = bytes.len();
    let mut s = seed ^ folded_mul(seed ^ HASH_K0, HASH_K1);
    let (a, b) = if len <= 16 {
        if len >= 4 {
            let mid = (len >> 3) << 2;
            let lo = (read_u32_le(bytes) << 32) | read_u32_le(&bytes[mid..]);
            let hi = (read_u32_le(&bytes[len - 4..]) << 32) | read_u32_le(&bytes[len - 4 - mid..]);
            (lo, hi)
        } else if len > 0 {
            let v = (u64::from(bytes[0]) << 16)
                | (u64::from(bytes[len >> 1]) << 8)
                | u64::from(bytes[len - 1]);
            (v, 0)
        } else {
            (0, 0)
        }
    } else {
        let mut rest = bytes;
        while rest.len() > 16 {
            s = folded_mul(read_u64_le(rest) ^ HASH_K1, read_u64_le(&rest[8..]) ^ s);
            rest = &rest[16..];
        }
        (
            read_u64_le(&bytes[len - 16..]),
            read_u64_le(&bytes[len - 8..]),
        )
    };
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    folded_mul(HASH_K1 ^ len_u64, folded_mul(a ^ HASH_K1, b ^ s))
}

/// Builder for [`DomainSet`]: accumulates normalized keys in one contiguous
/// arena and compiles them into a single packed open-addressing table.
#[derive(Debug, Default)]
pub(crate) struct DomainSetBuilder {
    arena: Vec<u8>,
    entries: Vec<(u32, u16, u8)>,
    overflow: Vec<(Box<str>, u8)>,
    kinds: u8,
    suffix_any_start: bool,
}

impl DomainSetBuilder {
    pub(crate) fn with_capacity(entries: usize) -> Self {
        Self {
            // Typical domain key is ~16 bytes; pre-sizing avoids repeated reallocs.
            arena: Vec::with_capacity(entries.saturating_mul(16).min(4 << 20)),
            entries: Vec::with_capacity(entries),
            overflow: Vec::new(),
            kinds: 0,
            suffix_any_start: false,
        }
    }

    pub(crate) fn add_domain(&mut self, domain: &str) {
        self.add(domain, KIND_EXACT);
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
        self.add(suffix, KIND_ROOT);
    }

    pub(crate) fn add_string_suffix(&mut self, suffix: &str) {
        if !suffix.starts_with('.') {
            self.suffix_any_start = true;
        }
        self.add(suffix, KIND_SUFFIX);
    }

    fn add(&mut self, entry: &str, kind: u8) {
        self.kinds |= kind;
        let trimmed = without_final_dots(entry);
        let len = trimmed.len();
        let off = self.arena.len();
        if len <= MAX_SLOT_LEN
            && off <= MAX_SLOT_OFF
            && let (Ok(off_u32), Ok(len_u16)) = (u32::try_from(off), u16::try_from(len))
        {
            self.arena
                .extend(trimmed.bytes().map(|b| b.to_ascii_lowercase()));
            self.entries.push((off_u32, len_u16, kind));
            return;
        }
        let lower = trimmed.to_ascii_lowercase().into_boxed_str();
        if let Some((_, existing)) = self.overflow.iter_mut().find(|(s, _)| *s == lower) {
            *existing |= kind;
        } else {
            self.overflow.push((lower, kind));
        }
    }

    pub(crate) fn build(self) -> DomainSet {
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        for &(_, len_u16, _) in &self.entries {
            let l = usize::from(len_u16);
            min_len = min_len.min(l);
            max_len = max_len.max(l);
        }
        for (s, _) in &self.overflow {
            min_len = min_len.min(s.len());
            max_len = max_len.max(s.len());
        }
        if min_len == usize::MAX {
            min_len = 0;
        }
        let seed = RandomState::new().hash_one(0u64);
        if self.entries.is_empty() {
            return DomainSet {
                arena: Box::default(),
                table: Box::default(),
                overflow: self.overflow.into_boxed_slice(),
                seed,
                min_len: u16::try_from(min_len).unwrap_or(u16::MAX),
                max_len: u16::try_from(max_len).unwrap_or(u16::MAX),
                kinds: self.kinds,
                suffix_any_start: self.suffix_any_start,
            };
        }
        // Keep load factor <= 75% (and at least one empty slot) for short probes.
        let min_slots = self
            .entries
            .len()
            .saturating_mul(4)
            .div_ceil(3)
            .max(self.entries.len() + 1);
        let cap = min_slots.next_power_of_two().max(4);
        let mask = cap - 1;
        let mut table = vec![0u64; cap].into_boxed_slice();
        let arena = self.arena.into_boxed_slice();
        let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
        for (off_u32, len_u16, kind) in self.entries {
            let off = usize::try_from(off_u32).unwrap_or(0);
            let len = usize::from(len_u16);
            let bytes = &arena[off..off + len];
            let h = hash_bytes(bytes, seed);
            let tag_len = (h & TAG_MASK) | (u64::from(len_u16) << LEN_SHIFT);
            let packed = tag_len | (u64::from(off_u32) << OFF_SHIFT) | u64::from(kind);
            let mut idx = usize::try_from(h & mask_u64).unwrap_or(0);
            loop {
                let slot = table[idx];
                if slot == 0 {
                    table[idx] = packed;
                    break;
                }
                if (slot & TAG_LEN_MASK) == tag_len {
                    let s_off = usize::try_from((slot >> OFF_SHIFT) & OFF_MASK).unwrap_or(0);
                    if arena.get(s_off..s_off + len) == Some(bytes) {
                        table[idx] = slot | u64::from(kind);
                        break;
                    }
                }
                idx = (idx + 1) & mask;
            }
        }
        DomainSet {
            arena,
            table,
            overflow: self.overflow.into_boxed_slice(),
            seed,
            min_len: u16::try_from(min_len).unwrap_or(u16::MAX),
            max_len: u16::try_from(max_len).unwrap_or(u16::MAX),
            kinds: self.kinds,
            suffix_any_start: self.suffix_any_start,
        }
    }
}

/// The three kinds of key sing-box's domain matcher stores, packed into one
/// contiguous byte arena and one flat fingerprint-tagged open-addressing table.
/// Keys are kept ASCII-lowercase and without final dots, the form names are
/// matched in (see [`normalize_domain`]): an entry written with capitals or as
/// a fully qualified name would otherwise never match (sing-box keeps both as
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
    arena: Box<[u8]>,
    table: Box<[u64]>,
    overflow: Box<[(Box<str>, u8)]>,
    seed: u64,
    min_len: u16,
    max_len: u16,
    kinds: u8,
    /// Some string suffix does not start with a dot (only crafted `.srs`
    /// files have these), so every position must be tried, not only dots.
    suffix_any_start: bool,
}

impl DomainSet {
    #[inline]
    fn lookup(&self, domain: &str) -> u8 {
        let bytes = domain.as_bytes();
        let len = bytes.len();
        if len < usize::from(self.min_len) || len > usize::from(self.max_len) {
            return 0;
        }
        if !self.table.is_empty() && len <= MAX_SLOT_LEN {
            let h = hash_bytes(bytes, self.seed);
            let len_u64 = u64::try_from(len).unwrap_or(0);
            let tag_len = (h & TAG_MASK) | (len_u64 << LEN_SHIFT);
            let mask = self.table.len() - 1;
            let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
            let mut idx = usize::try_from(h & mask_u64).unwrap_or(0);
            loop {
                let slot = self.table[idx];
                if slot == 0 {
                    break;
                }
                if (slot & TAG_LEN_MASK) == tag_len {
                    let off = usize::try_from((slot >> OFF_SHIFT) & OFF_MASK).unwrap_or(0);
                    if self.arena.get(off..off + len) == Some(bytes) {
                        return u8::try_from(slot & KIND_MASK).unwrap_or(0);
                    }
                }
                idx = (idx + 1) & mask;
            }
        }
        if !self.overflow.is_empty()
            && let Some((_, kind)) = self.overflow.iter().find(|(s, _)| &**s == domain)
        {
            return *kind;
        }
        0
    }

    /// `domain` must be normalized (see [`normalize_domain`]).
    pub(crate) fn matches(&self, domain: &str) -> bool {
        let min_len = usize::from(self.min_len);
        if self.kinds == 0 || domain.len() < min_len {
            return false;
        }
        // Any kind (exact, root suffix, or string suffix) matches the full name.
        if self.lookup(domain) != 0 {
            return true;
        }
        let check_root = self.kinds & KIND_ROOT != 0;
        let check_suffix = self.kinds & KIND_SUFFIX != 0;
        if !check_root && !check_suffix {
            return false;
        }
        if self.suffix_any_start
            && domain
                .char_indices()
                .skip(1)
                .take_while(|&(i, _)| domain.len() - i >= min_len)
                .any(|(i, _)| self.lookup(&domain[i..]) & KIND_SUFFIX != 0)
        {
            return true;
        }
        let check_dot_suffix = check_suffix && !self.suffix_any_start;
        for (i, byte) in domain.bytes().enumerate() {
            if byte != b'.' {
                continue;
            }
            let rem = domain.len() - i;
            if rem < min_len {
                break;
            }
            if check_root && rem > min_len && self.lookup(&domain[i + 1..]) & KIND_ROOT != 0 {
                return true;
            }
            if check_dot_suffix && self.lookup(&domain[i..]) & KIND_SUFFIX != 0 {
                return true;
            }
        }
        false
    }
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
        let mut s = DomainSetBuilder::default();
        for d in domains {
            s.add_domain(d);
        }
        for d in suffixes {
            s.add_suffix(d);
        }
        s.build()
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
        let mut b = DomainSetBuilder::default();
        b.add_domain("Exact.ORG");
        b.add_suffix("Example.COM");
        b.add_suffix(".Sub.Net");
        b.add_string_suffix("AMPLE.io");
        let s = b.build();
        for name in ["exact.org", "a.example.com", "x.sub.net", "example.io"] {
            assert!(s.matches(name), "{name}");
        }
        assert_eq!(&*keywords(["GooG"])[0], "goog");
        // A keyword is a substring: its final dot stays.
        assert_eq!(&*keywords(["Google."])[0], "google.");
    }

    #[test]
    fn suffix_without_dot_matches_any_ending() {
        let mut b = DomainSetBuilder::default();
        b.add_string_suffix("ample.com");
        let s = b.build();
        assert!(s.matches("example.com"));
        assert!(s.matches("ample.com"));
        assert!(!s.matches("mple.com"));
    }

    #[test]
    fn compact_domain_set_merges_kinds_and_covers_all_key_lengths() {
        // Exercise empty set, every hash length branch (1..=64 bytes), kind
        // merging when the same key is added under multiple kinds, length
        // pruning, and the >511-byte overflow fallback.
        let empty = DomainSetBuilder::default().build();
        assert!(!empty.matches("example.com"));
        assert!(!empty.matches(""));

        let mut b = DomainSetBuilder::with_capacity(128);
        b.add_domain("merge.test");
        b.add_root_suffix("merge.test");
        b.add_string_suffix(".dot.test");
        for len in [1, 2, 3, 4, 7, 8, 12, 15, 16, 17, 24, 31, 32, 48, 63] {
            let name = format!("{}.k", "a".repeat(len));
            b.add_domain(&name);
        }
        let over = "x".repeat(520);
        b.add_domain(&over);
        let s = b.build();

        assert!(s.matches("merge.test"));
        assert!(s.matches("sub.merge.test"));
        assert!(s.matches("a.dot.test"));
        assert!(!s.matches("dot.test"));
        assert!(!s.matches("z")); // pruned by min_len
        for len in [1, 2, 3, 4, 7, 8, 12, 15, 16, 17, 24, 31, 32, 48, 63] {
            let name = format!("{}.k", "a".repeat(len));
            assert!(s.matches(&name), "len {len}");
            assert!(!s.matches(&format!("x.{name}")), "exact only len {len}");
        }
        assert!(s.matches(&over));
        assert!(!s.matches(&format!("{over}y")));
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
