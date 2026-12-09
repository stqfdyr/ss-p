//! Domain matching: exact names, suffixes, keywords and regular expressions.

use std::{collections::hash_map::RandomState, hash::BuildHasher as _};

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use crate::{Error, Result, error::quoted, ruleset::MAX_ENTRY_BYTES, srs::MAX_KEY_LEN};

/// Bit flags for the kinds of key stored in a [`DomainSet`] slot.
/// Zero marks an empty slot.
const KIND_EXACT: u8 = 1 << 0;
const KIND_ROOT: u8 = 1 << 1;
const KIND_DOT_SUFFIX: u8 = 1 << 2;
const KIND_SUFFIX: u8 = 1 << 3;

const KIND_MASK: u64 = 0x0f;
const LEN_SHIFT: u32 = 4;
const LEN_BITS: u32 = 9;
const MAX_PACKED_LEN: usize = (1 << LEN_BITS) - 1;
const LEN_MASK: u64 = MAX_PACKED_LEN as u64;
const OFF_SHIFT: u32 = LEN_SHIFT + LEN_BITS;
const OFF_BITS: u32 = 27;
const MAX_PACKED_OFF: usize = (1 << OFF_BITS) - 1;
const OFF_MASK: u64 = MAX_PACKED_OFF as u64;
const TAG_SHIFT: u32 = OFF_SHIFT + OFF_BITS;
const TAG_MASK: u64 = !((1u64 << TAG_SHIFT) - 1);
const TAG_LEN_MASK: u64 = TAG_MASK | (LEN_MASK << LEN_SHIFT);

const _: () = assert!(MAX_PACKED_LEN >= MAX_DOMAIN_LEN);
const _: () = assert!(MAX_PACKED_LEN >= MAX_KEY_LEN);
const _: () = assert!(MAX_PACKED_OFF >= MAX_ENTRY_BYTES);
const _: () = assert!(TAG_SHIFT == 40);

const PRIME0: u64 = 0xa076_1d64_78bd_642f;
const PRIME1: u64 = 0xe703_7ed1_a0b4_28db;
const PRIME2: u64 = 0x8ebc_6af0_9c88_c6e3;

/// Compact domain matcher storing exact names, root suffixes, leading-dot
/// suffixes and arbitrary string suffixes in a single flat open-addressing
/// table backed by one contiguous byte arena.
///
/// Keys are kept ASCII-lowercase and without final dots, the form names are
/// matched in (see [`normalize_domain`]). Leading-dot suffixes (e.g.
/// `.sub.net`) strip the dot and store [`KIND_DOT_SUFFIX`], so each dot in a
/// queried name needs only one hash lookup to test both root suffixes and
/// leading-dot suffixes.
#[derive(Debug, Default)]
pub(crate) struct DomainSet {
    arena: Box<[u8]>,
    /// Packed 64-bit slots: `[tag:24 | off:27 | len:9 | kind:4]`; 0 is empty.
    slots: Box<[u64]>,
    mask: usize,
    seed: u64,
    has_dot_check: bool,
    /// True only when a string suffix does not start with a dot (crafted
    /// `.srs` files), requiring every UTF-8 character boundary to be tried.
    has_any_suffix: bool,
}

/// Builder for [`DomainSet`], deduplicating identical keys directly into the
/// arena so `.srs` v1 pairs (`exact` + `.`-prefixed suffix) share one slot.
pub(crate) struct DomainSetBuilder {
    arena: Vec<u8>,
    slots: Vec<u64>,
    len: usize,
    seed: u64,
    has_dot_check: bool,
    has_any_suffix: bool,
}

impl Default for DomainSetBuilder {
    fn default() -> Self {
        Self::with_capacity(0)
    }
}

impl DomainSetBuilder {
    pub(crate) fn with_capacity(entries: usize) -> Self {
        let cap = table_len_for(entries);
        // Per-set random seed defends against hash-collision DoS from
        // untrusted client-supplied SNI / Host / target domains.
        let raw_seed = RandomState::new().hash_one(0u64);
        Self {
            arena: Vec::new(),
            slots: vec![0u64; cap],
            len: 0,
            seed: wymix(raw_seed ^ PRIME0, PRIME1),
            has_dot_check: false,
            has_any_suffix: false,
        }
    }

    pub(crate) fn add_domain(&mut self, domain: &str) -> Result<()> {
        self.insert_str(without_final_dots(domain), KIND_EXACT)
    }

    /// A `domain_suffix` entry as written in rules.
    pub(crate) fn add_suffix(&mut self, suffix: &str) -> Result<()> {
        if suffix.starts_with('.') {
            self.add_string_suffix(suffix)
        } else {
            self.add_root_suffix(suffix)
        }
    }

    pub(crate) fn add_root_suffix(&mut self, suffix: &str) -> Result<()> {
        self.has_dot_check = true;
        self.insert_str(without_final_dots(suffix), KIND_ROOT)
    }

    pub(crate) fn add_string_suffix(&mut self, suffix: &str) -> Result<()> {
        let trimmed = without_final_dots(suffix);
        if let Some(rest) = trimmed.strip_prefix('.') {
            self.has_dot_check = true;
            self.insert_str(rest, KIND_DOT_SUFFIX)
        } else {
            self.has_any_suffix = true;
            self.insert_str(trimmed, KIND_SUFFIX)
        }
    }

    fn insert_str(&mut self, raw: &str, kind: u8) -> Result<()> {
        if raw.len() > MAX_PACKED_LEN {
            return Err(Error::new("domain entry exceeds packed length limit"));
        }
        if !raw.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.insert_bytes(raw.as_bytes(), kind);
        }
        let mut buf = [0u8; MAX_PACKED_LEN];
        let out = &mut buf[..raw.len()];
        out.copy_from_slice(raw.as_bytes());
        out.make_ascii_lowercase();
        self.insert_bytes(out, kind)
    }

    fn insert_bytes(&mut self, key: &[u8], kind: u8) -> Result<()> {
        if self.slots.is_empty() {
            self.slots.resize(8, 0);
        } else if (self.len + 1) * 4 > self.slots.len() * 3 {
            self.rehash(self.slots.len() * 2);
        }
        let mask = self.slots.len() - 1;
        let hash = hash_bytes(key, self.seed);
        let expected = tag_len(hash, key.len());
        let mut idx = index(hash, mask);
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                let off = self.arena.len();
                if off > MAX_PACKED_OFF {
                    return Err(Error::new("domain set exceeds packed arena limit"));
                }
                self.arena.extend_from_slice(key);
                self.slots[idx] = pack_slot(expected, off, kind);
                self.len += 1;
                return Ok(());
            }
            if (slot & TAG_LEN_MASK) == expected {
                let off = slot_off(slot);
                if &self.arena[off..off + key.len()] == key {
                    self.slots[idx] = slot | u64::from(kind);
                    return Ok(());
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    fn rehash(&mut self, new_cap: usize) {
        debug_assert!(new_cap.is_power_of_two());
        let mut next = vec![0u64; new_cap];
        let mask = new_cap - 1;
        for &slot in &self.slots {
            if slot == 0 {
                continue;
            }
            let off = slot_off(slot);
            let len = slot_len(slot);
            let hash = hash_bytes(&self.arena[off..off + len], self.seed);
            let mut idx = index(hash, mask);
            while next[idx] != 0 {
                idx = (idx + 1) & mask;
            }
            next[idx] = slot;
        }
        self.slots = next;
    }

    pub(crate) fn build(mut self) -> DomainSet {
        if self.len == 0 {
            return DomainSet::default();
        }
        let ideal = table_len_for(self.len);
        if ideal < self.slots.len() {
            self.rehash(ideal);
        }
        let mask = self.slots.len() - 1;
        DomainSet {
            arena: self.arena.into_boxed_slice(),
            slots: self.slots.into_boxed_slice(),
            mask,
            seed: self.seed,
            has_dot_check: self.has_dot_check,
            has_any_suffix: self.has_any_suffix,
        }
    }
}

impl DomainSet {
    #[inline]
    fn lookup(&self, key: &[u8]) -> u8 {
        if key.len() > MAX_PACKED_LEN {
            return 0;
        }
        let hash = hash_bytes(key, self.seed);
        let expected = tag_len(hash, key.len());
        let mut idx = index(hash, self.mask);
        loop {
            let slot = self.slots[idx];
            if slot == 0 {
                return 0;
            }
            if (slot & TAG_LEN_MASK) == expected {
                let off = slot_off(slot);
                if &self.arena[off..off + key.len()] == key {
                    return (slot & KIND_MASK) as u8;
                }
            }
            idx = (idx + 1) & self.mask;
        }
    }

    /// `domain` must be normalized (see [`normalize_domain`]).
    pub(crate) fn matches(&self, domain: &str) -> bool {
        if self.slots.is_empty() {
            return false;
        }
        let bytes = domain.as_bytes();
        if self.lookup(bytes) & (KIND_EXACT | KIND_ROOT | KIND_SUFFIX) != 0 {
            return true;
        }
        if self.has_any_suffix
            && domain
                .char_indices()
                .skip(1)
                .any(|(i, _)| self.lookup(&bytes[i..]) & KIND_SUFFIX != 0)
        {
            return true;
        }
        if self.has_dot_check {
            for (i, &byte) in bytes.iter().enumerate() {
                if byte == b'.' && self.lookup(&bytes[i + 1..]) & (KIND_ROOT | KIND_DOT_SUFFIX) != 0
                {
                    return true;
                }
            }
        }
        false
    }
}

const fn table_len_for(entries: usize) -> usize {
    if entries == 0 {
        return 0;
    }
    let need = entries.saturating_mul(4) / 3 + 1;
    let pow2 = need.next_power_of_two();
    if pow2 < 8 { 8 } else { pow2 }
}

#[inline]
const fn tag_len(hash: u64, len: usize) -> u64 {
    (hash & TAG_MASK) | ((len as u64) << LEN_SHIFT)
}

#[inline]
const fn pack_slot(expected_tag_len: u64, off: usize, kind: u8) -> u64 {
    expected_tag_len | (((off as u64) & OFF_MASK) << OFF_SHIFT) | (kind as u64)
}

#[inline]
fn slot_off(slot: u64) -> usize {
    usize::try_from((slot >> OFF_SHIFT) & OFF_MASK).unwrap_or(0)
}

#[inline]
fn slot_len(slot: u64) -> usize {
    usize::try_from((slot >> LEN_SHIFT) & LEN_MASK).unwrap_or(0)
}

#[inline]
#[expect(
    clippy::cast_possible_truncation,
    reason = "table length is a power of two fitting in usize; only low bits select the bucket"
)]
const fn index(hash: u64, mask: usize) -> usize {
    (hash as usize) & mask
}

#[inline]
const fn wymix(a: u64, b: u64) -> u64 {
    let r = (a as u128).wrapping_mul(b as u128);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "low 64 bits of 128-bit product"
    )]
    let lo = r as u64;
    let hi = (r >> 64) as u64;
    lo ^ hi
}

#[inline]
const fn split_u64_pair(chunk: &[u8; 16]) -> (u64, u64) {
    let [
        a0,
        a1,
        a2,
        a3,
        a4,
        a5,
        a6,
        a7,
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
    ] = *chunk;
    (
        u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
    )
}

#[inline]
fn hash_bytes(bytes: &[u8], seed: u64) -> u64 {
    let len = bytes.len() as u64;
    match bytes {
        [] => wymix(seed ^ PRIME1, PRIME2),
        [a] => wymix(u64::from(*a) ^ seed, 1 ^ PRIME1),
        [a, b] => {
            let v = (u64::from(*a) << 8) | u64::from(*b);
            wymix(v ^ seed, 2 ^ PRIME1)
        }
        [a, b, c] => {
            let v = (u64::from(*a) << 16) | (u64::from(*b) << 8) | u64::from(*c);
            wymix(v ^ seed, 3 ^ PRIME1)
        }
        _ if bytes.len() <= 8 => {
            let (Some(&head), Some(&tail)) = (bytes.first_chunk::<4>(), bytes.last_chunk::<4>())
            else {
                return seed;
            };
            let v =
                (u64::from(u32::from_le_bytes(head)) << 32) | u64::from(u32::from_le_bytes(tail));
            wymix(v ^ seed, len ^ PRIME1)
        }
        _ if bytes.len() <= 16 => {
            let (Some(&head), Some(&tail)) = (bytes.first_chunk::<8>(), bytes.last_chunk::<8>())
            else {
                return seed;
            };
            let a = u64::from_le_bytes(head);
            let b = u64::from_le_bytes(tail);
            wymix(a ^ seed, b ^ len ^ PRIME1)
        }
        _ => {
            let mut acc = seed;
            let mut rest = bytes;
            while let Some((chunk, tail)) = rest.split_first_chunk::<16>() {
                let (a, b) = split_u64_pair(chunk);
                acc = wymix(a ^ acc, b ^ PRIME1);
                rest = tail;
            }
            if let Some(last) = bytes.last_chunk::<16>() {
                let (a, b) = split_u64_pair(last);
                wymix(a ^ acc, b ^ len ^ PRIME2)
            } else {
                acc
            }
        }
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

/// Compiled `domain_regex` matcher. Uses a single combined [`Regex`] when
/// safe (avoiding [`RegexSet`]'s multi-match bookkeeping), falling back to
/// [`RegexSet`] when a pattern contains `#` and could open an inline `(?x)`
/// comment.
#[derive(Debug)]
pub(crate) enum DomainRegex {
    Single(Regex),
    Set(RegexSet),
}

impl DomainRegex {
    pub(crate) fn is_match(&self, domain: &str) -> bool {
        match self {
            Self::Single(re) => re.is_match(domain),
            Self::Set(set) => set.is_match(domain),
        }
    }
}

/// The destination-address items of one rule: any of them matching satisfies the group.
#[derive(Debug, Default)]
pub(crate) struct DomainItems {
    pub(crate) set: Option<DomainSet>,
    pub(crate) keywords: Box<[Box<str>]>,
    pub(crate) regex: Option<DomainRegex>,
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

pub(crate) fn compile_regex(patterns: &[impl AsRef<str>]) -> Result<DomainRegex> {
    if patterns.is_empty() {
        return Ok(DomainRegex::Set(RegexSet::empty()));
    }
    if patterns.len() == 1 {
        return RegexBuilder::new(patterns[0].as_ref())
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(DomainRegex::Single)
            .map_err(|e| regex_error(patterns, &e));
    }
    // Validate each pattern individually first so malformed alternation or
    // mismatched parentheses (e.g. `a)(b`) cannot become valid when wrapped.
    for (i, p) in patterns.iter().enumerate() {
        if let Err(regex::Error::Syntax(message)) =
            RegexBuilder::new(p.as_ref()).size_limit(0).build()
        {
            return Err(syntax_error(i, p.as_ref(), &message));
        }
    }
    if patterns.iter().any(|p| p.as_ref().contains('#')) {
        return RegexSetBuilder::new(patterns)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(DomainRegex::Set)
            .map_err(|e| regex_error(patterns, &e));
    }
    let total: usize = patterns.iter().map(|p| p.as_ref().len() + 5).sum();
    let mut combined = String::with_capacity(total);
    for (i, p) in patterns.iter().enumerate() {
        if i > 0 {
            combined.push('|');
        }
        combined.push_str("(?:");
        combined.push_str(p.as_ref());
        combined.push(')');
    }
    RegexBuilder::new(&combined)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map(DomainRegex::Single)
        .map_err(|e| regex_error(patterns, &e))
}

fn syntax_error(index: usize, pattern: &str, message: &str) -> Error {
    // The last line is the kind of error, without the pattern.
    let why = message
        .lines()
        .last()
        .unwrap_or_default()
        .trim()
        .trim_start_matches("error: ");
    Error::new(format!("domain_regex[{index}] {}: {why}", quoted(pattern)))
}

/// A syntax error names the pattern by index and quotes only its head: the
/// crate's message repeats the pattern verbatim, newlines included, and
/// patterns can come from a remote rule-set.
fn regex_error(patterns: &[impl AsRef<str>], e: &regex::Error) -> Error {
    let regex::Error::Syntax(message) = e else {
        return Error::new(format!("domain_regex: {e}"));
    };
    let culprit = patterns.iter().enumerate().find(|(_, p)| {
        matches!(
            RegexBuilder::new(p.as_ref()).size_limit(0).build(),
            Err(regex::Error::Syntax(_))
        )
    });
    if let Some((i, p)) = culprit {
        syntax_error(i, p.as_ref(), message)
    } else {
        let why = message
            .lines()
            .last()
            .unwrap_or_default()
            .trim()
            .trim_start_matches("error: ");
        Error::new(format!("domain_regex: {why}"))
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
/// its final dots (`a.test.` names the same host as `a.test`; `.` stays),
/// borrowing `domain` directly when already lowercase and otherwise writing
/// into `buf` without allocating; `None` if it is longer than
/// [`MAX_DOMAIN_LEN`]. sing-box lowercases with full Unicode rules and keeps
/// the dot; non-ASCII names reach a server only as punycode, which is ASCII.
#[inline]
#[must_use]
pub fn normalize_domain<'a>(domain: &'a str, buf: &'a mut [u8; MAX_DOMAIN_LEN]) -> Option<&'a str> {
    let domain = without_final_dots(domain);
    if domain.len() > MAX_DOMAIN_LEN {
        return None;
    }
    if !domain.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(domain);
    }
    let out = &mut buf[..domain.len()];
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
            s.add_domain(d).unwrap();
        }
        for d in suffixes {
            s.add_suffix(d).unwrap();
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
        assert!(s.matches(".sub.net"));
        assert!(!s.matches("sub.net"));
        assert!(!s.matches("xsub.net"));
    }

    #[test]
    fn dot_suffix_edge_cases_and_deduplication() {
        // Single-dot string suffix matches any name ending in a dot.
        let mut b = DomainSetBuilder::default();
        b.add_string_suffix(".").unwrap();
        let s = b.build();
        assert!(s.matches("."));
        assert!(s.matches(".."));
        assert!(s.matches("a."));
        assert!(!s.matches("a.b"));
        assert!(!s.matches(""));

        // Double-dot leading suffix and empty string suffix coexist cleanly.
        let mut b = DomainSetBuilder::default();
        b.add_string_suffix("..sub.net").unwrap();
        b.add_string_suffix("").unwrap();
        let s = b.build();
        assert!(s.matches(""));
        assert!(s.matches("a..sub.net"));
        assert!(s.matches("..sub.net"));
        assert!(!s.matches(".sub.net"));
        assert!(!s.matches("sub.net"));
        assert!(!s.matches("other"));

        // `.srs` v1 style pair (exact + dot-prefixed suffix) shares one slot
        // and shrinks the table when pre-allocated for the pair count.
        let mut b = DomainSetBuilder::with_capacity(40);
        for i in 0..20 {
            let name = format!("host{i}.example.com");
            let dot = format!(".{name}");
            b.add_domain(&name).unwrap();
            b.add_string_suffix(&dot).unwrap();
        }
        let s = b.build();
        assert_eq!(s.slots.len(), table_len_for(20));
        assert!(s.matches("host0.example.com"));
        assert!(s.matches("sub.host0.example.com"));
        assert!(!s.matches("xhost0.example.com"));

        // Inserting the same (key, kind) twice keeps the bit set rather than toggling it.
        let mut b = DomainSetBuilder::default();
        b.add_domain("dup.example.com").unwrap();
        b.add_domain("dup.example.com").unwrap();
        // Grow across multiple rehashes (8 -> 16 -> 32 -> 64 -> 128 -> 256).
        for i in 0..120 {
            b.add_domain(&format!("host-{i}.example.com")).unwrap();
        }
        let s = b.build();
        assert!(s.matches("dup.example.com"));
        for i in 0..120 {
            assert!(s.matches(&format!("host-{i}.example.com")));
        }

        // Exact MAX_PACKED_LEN (511) key is accepted and matched; 512 is rejected.
        let max_key = "a".repeat(MAX_PACKED_LEN);
        let too_long = "a".repeat(MAX_PACKED_LEN + 1);
        let mut b = DomainSetBuilder::default();
        b.add_domain(&max_key).unwrap();
        assert!(b.add_domain(&too_long).is_err());
        let s = b.build();
        assert!(s.matches(&max_key));
        assert!(!s.matches(&too_long));
    }

    #[test]
    fn entries_are_lowercased() {
        let mut s = DomainSetBuilder::default();
        s.add_domain("Exact.ORG").unwrap();
        s.add_suffix("Example.COM").unwrap();
        s.add_suffix(".Sub.Net").unwrap();
        s.add_string_suffix("AMPLE.io").unwrap();
        let s = s.build();
        for name in ["exact.org", "a.example.com", "x.sub.net", "example.io"] {
            assert!(s.matches(name), "{name}");
        }
        assert_eq!(&*keywords(["GooG"])[0], "goog");
        // A keyword is a substring: its final dot stays.
        assert_eq!(&*keywords(["Google."])[0], "google.");
    }

    #[test]
    fn suffix_without_dot_matches_any_ending() {
        let mut s = DomainSetBuilder::default();
        s.add_string_suffix("ample.com").unwrap();
        let s = s.build();
        assert!(s.matches("example.com"));
        assert!(s.matches("ample.com"));
        assert!(!s.matches("mple.com"));
    }

    #[test]
    fn hash_covers_all_length_buckets_and_oversized_queries() {
        let mut b = DomainSetBuilder::default();
        let names: Vec<String> = [1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 255]
            .into_iter()
            .map(|n| "a".repeat(n))
            .collect();
        for name in &names {
            b.add_domain(name).unwrap();
        }
        b.add_root_suffix("tail.test").unwrap();
        let s = b.build();
        for name in &names {
            assert!(s.matches(name), "len {}", name.len());
        }
        // Queries longer than MAX_PACKED_LEN never panic and still match suffixes.
        let huge = format!("{}.tail.test", "x".repeat(MAX_PACKED_LEN + 10));
        assert!(s.matches(&huge));
        assert!(!s.matches(&"x".repeat(MAX_PACKED_LEN + 10)));
        assert!(!DomainSet::default().matches("anything"));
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
    fn combined_regex_preserves_scoping_errors_and_comments() {
        // Inline flags must stay scoped to their own pattern.
        let re = compile_regex(&["(?i)^foo$", "^bar$"]).unwrap();
        assert!(matches!(re, DomainRegex::Single(_)));
        assert!(re.is_match("FOO"));
        assert!(re.is_match("bar"));
        assert!(!re.is_match("BAR"));

        // Alternation precedence inside a pattern is preserved.
        let re = compile_regex(&["^a|b$", "^c$"]).unwrap();
        assert!(re.is_match("ax"));
        assert!(re.is_match("xb"));
        assert!(re.is_match("c"));
        assert!(!re.is_match("xc"));

        // Mismatched parens cannot become valid across the combined wrapper.
        let err = compile_regex(&["a)(b", "c"]).unwrap_err();
        assert!(err.to_string().contains("domain_regex[0]"), "{err}");

        // Patterns containing `#` (e.g. `(?x)` comment) fall back to RegexSet
        // so a comment cannot swallow subsequent patterns.
        let re = compile_regex(&["(?x)^a # comment", "^b\n$"]).unwrap();
        assert!(matches!(re, DomainRegex::Set(_)));
        assert!(re.is_match("a"));
        assert!(re.is_match("b\n"));
        assert!(!re.is_match("c"));
    }

    #[test]
    fn normalized_form() {
        let mut buf = [0u8; MAX_DOMAIN_LEN];
        assert_eq!(
            normalize_domain("WWW.Example.COM", &mut buf),
            Some("www.example.com")
        );
        // Already lowercase borrows directly without touching buf.
        buf.fill(b'!');
        assert_eq!(
            normalize_domain("www.example.com.", &mut buf),
            Some("www.example.com")
        );
        assert!(buf.iter().all(|&b| b == b'!'));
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
