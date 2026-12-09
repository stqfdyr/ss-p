//! sing-box binary rule-sets (`common/srs/binary.go`), versions 1 to 5.
//!
//! `"SRS"`, a version byte, then a zlib stream holding a uvarint rule count
//! and the rules. Input may come from a remote URL: every count is checked
//! against the bytes left before anything is allocated, the inflated size is
//! capped, nesting and key length are bounded, and what the rules compile to
//! is charged to a [`Budget`].

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    Error, HeadlessRuleOptions, InterfaceAddresses, PlainRuleSet, Result,
    domain::{DomainItems, DomainSet, DomainSetBuilder, compile_regex, keywords},
    ip::{IpSet, IpSetBuilder, prefix_count, prefixes},
    rule::{DefaultRule, IpItems, LogicalRule, MAX_DEPTH, Matcher, network_bit, port_set},
    ruleset::{Budget, MAX_BODY, MAX_VERSION},
    srs_write::{INTERFACE_TYPES, QUERY_TYPES},
};

pub(crate) const MAGIC: &[u8; 3] = b"SRS";
/// Longest key in a domain trie: a 253-byte name plus a marker byte, with room.
pub(crate) const MAX_KEY_LEN: usize = 300;

pub(crate) const ITEM_QUERY_TYPE: u8 = 0;
pub(crate) const ITEM_NETWORK: u8 = 1;
pub(crate) const ITEM_DOMAIN: u8 = 2;
pub(crate) const ITEM_DOMAIN_KEYWORD: u8 = 3;
pub(crate) const ITEM_DOMAIN_REGEX: u8 = 4;
pub(crate) const ITEM_SOURCE_IP_CIDR: u8 = 5;
pub(crate) const ITEM_IP_CIDR: u8 = 6;
pub(crate) const ITEM_SOURCE_PORT: u8 = 7;
pub(crate) const ITEM_SOURCE_PORT_RANGE: u8 = 8;
pub(crate) const ITEM_PORT: u8 = 9;
pub(crate) const ITEM_PORT_RANGE: u8 = 10;
pub(crate) const ITEM_PROCESS_NAME: u8 = 11;
pub(crate) const ITEM_PROCESS_PATH: u8 = 12;
pub(crate) const ITEM_PACKAGE_NAME: u8 = 13;
pub(crate) const ITEM_WIFI_SSID: u8 = 14;
pub(crate) const ITEM_WIFI_BSSID: u8 = 15;
pub(crate) const ITEM_ADGUARD_DOMAIN: u8 = 16;
pub(crate) const ITEM_PROCESS_PATH_REGEX: u8 = 17;
pub(crate) const ITEM_NETWORK_TYPE: u8 = 18;
pub(crate) const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
pub(crate) const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
pub(crate) const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
pub(crate) const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
pub(crate) const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
pub(crate) const ITEM_FINAL: u8 = 0xFF;

/// Trie markers: a key starting with `\r` is a string suffix, `\n` a root suffix.
pub(crate) const PREFIX_LABEL: u8 = b'\r';
pub(crate) const ROOT_LABEL: u8 = b'\n';

/// The rules, and the list entries they hold as the size limit counts them.
pub(crate) fn read(
    bytes: &[u8],
    client_only: &mut Vec<&'static str>,
) -> Result<(Vec<Matcher>, usize)> {
    let (_, body) = inflate(bytes)?;
    let mut r = Reader {
        buf: &body,
        client_only,
        budget: Budget::new(),
    };
    let count = r.count(2)?;
    let rules = (0..count)
        .map(|i| r.rule(0).map_err(|e| e.at(format_args!("rules[{i}]"))))
        .collect::<Result<_>>()?;
    Ok((rules, r.budget.entries_spent()))
}

/// Recovers source-format rules, as sing-box `rule-set decompile` does:
/// domain tries become `domain` and `domain_suffix` lists, IP sets the
/// fewest CIDR prefixes. `AdGuard` rules cannot be recovered.
pub(crate) fn decompile(bytes: &[u8]) -> Result<PlainRuleSet> {
    let (version, body) = inflate(bytes)?;
    let mut client_only = Vec::new();
    let mut r = Reader {
        buf: &body,
        client_only: &mut client_only,
        budget: Budget::new(),
    };
    let count = r.count(2)?;
    let rules = (0..count)
        .map(|i| {
            r.rule_options(0)
                .map_err(|e| e.at(format_args!("rules[{i}]")))
        })
        .collect::<Result<_>>()?;
    Ok(PlainRuleSet { version, rules })
}

/// The version byte and the inflated body.
fn inflate(bytes: &[u8]) -> Result<(u8, Vec<u8>)> {
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| Error::new("not a sing-box rule-set"))?;
    let (&version, compressed) = rest
        .split_first()
        .ok_or_else(|| Error::new("truncated header"))?;
    if version > MAX_VERSION {
        return Err(Error::new(format!("unsupported version {version}")));
    }
    let body = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, MAX_BODY)
        .map_err(|e| Error::new(format!("zlib: {:?}", e.status)))?;
    Ok((version, body))
}

struct Reader<'a, 'c> {
    buf: &'a [u8],
    client_only: &'c mut Vec<&'static str>,
    budget: Budget,
}

fn truncated() -> Error {
    Error::new("unexpected end of data")
}

impl<'a> Reader<'a, '_> {
    fn byte(&mut self) -> Result<u8> {
        let (&b, rest) = self.buf.split_first().ok_or_else(truncated)?;
        self.buf = rest;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return Err(truncated());
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    fn uvarint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            if shift == 63 && b > 1 {
                return Err(Error::new("uvarint overflows 64 bits"));
            }
            value |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Error::new("uvarint overflows 64 bits"))
    }

    /// A uvarint element count, checked against the bytes left given each
    /// element's minimum encoded size.
    fn count(&mut self, min_size: usize) -> Result<usize> {
        let n = self.uvarint()?;
        Self::check_count(n, min_size, self.buf.len())
    }

    fn check_count(n: u64, min_size: usize, left: usize) -> Result<usize> {
        usize::try_from(n)
            .ok()
            .filter(|&n| n.checked_mul(min_size).is_some_and(|need| need <= left))
            .ok_or_else(truncated)
    }

    fn rule(&mut self, depth: usize) -> Result<Matcher> {
        if depth > MAX_DEPTH {
            return Err(Error::new("logical rules nested too deep"));
        }
        self.budget.rule()?;
        match self.byte()? {
            0 => self.default_rule().map(Matcher::Default),
            1 => {
                let and = match self.byte()? {
                    0 => true,
                    1 => false,
                    mode => return Err(Error::new(format!("unknown logical mode {mode}"))),
                };
                let count = self.count(2)?;
                let rules = (0..count)
                    .map(|i| {
                        self.rule(depth + 1)
                            .map_err(|e| e.at(format_args!("rules[{i}]")))
                    })
                    .collect::<Result<_>>()?;
                let invert = self.byte()? != 0;
                Ok(Matcher::Logical(LogicalRule { and, rules, invert }))
            }
            other => Err(Error::new(format!("unknown rule type {other}"))),
        }
    }

    fn default_rule(&mut self) -> Result<DefaultRule> {
        let mut rule = DefaultRule::default();
        // A repeated item replaces the earlier one, as in sing-box; the
        // list and range items of a port group are kept apart until the end.
        let mut source_ports: Vec<u16> = Vec::new();
        let mut source_ranges: Vec<&str> = Vec::new();
        let mut ports: Vec<u16> = Vec::new();
        let mut ranges: Vec<&str> = Vec::new();
        // Client-only fields present with entries; the last of a repeated one counts.
        let mut client: Vec<(&'static str, bool)> = Vec::new();
        loop {
            let item = self.byte()?;
            match item {
                ITEM_NETWORK => {
                    // Unknown names are kept as an item that never matches, as sing-box does.
                    let names = self.strings()?;
                    let bits = names
                        .iter()
                        .fold(0, |bits, name| bits | network_bit(name).unwrap_or(0));
                    rule.networks = (!names.is_empty()).then_some(bits);
                }
                ITEM_DOMAIN => {
                    let set = self.domain_set()?;
                    rule.domain.get_or_insert_with(DomainItems::default).set = Some(set);
                }
                ITEM_DOMAIN_KEYWORD => {
                    let keywords = keywords(self.strings()?);
                    rule.domain
                        .get_or_insert_with(DomainItems::default)
                        .keywords = keywords;
                }
                ITEM_DOMAIN_REGEX => {
                    let patterns = self.strings()?;
                    let regex = if patterns.is_empty() {
                        None
                    } else {
                        self.budget.regex(&patterns)?;
                        Some(compile_regex(&patterns)?)
                    };
                    rule.domain.get_or_insert_with(DomainItems::default).regex = regex;
                }
                ITEM_SOURCE_IP_CIDR => {
                    rule.source_address
                        .get_or_insert_with(IpItems::default)
                        .cidr = Some(self.ip_set()?);
                }
                ITEM_IP_CIDR => {
                    rule.destination_ip
                        .get_or_insert_with(IpItems::default)
                        .cidr = Some(self.ip_set()?);
                }
                ITEM_SOURCE_PORT => source_ports = self.ports()?,
                ITEM_SOURCE_PORT_RANGE => source_ranges = self.strings()?,
                ITEM_PORT => ports = self.ports()?,
                ITEM_PORT_RANGE => ranges = self.strings()?,
                ITEM_FINAL => {
                    rule.invert = self.byte()? != 0;
                    // An empty list is no condition, as in sing-box (a domain
                    // trie or IP set, even empty, is one).
                    if rule.domain.as_ref().is_some_and(DomainItems::is_empty) {
                        rule.domain = None;
                    }
                    for (field, present) in client {
                        if present {
                            self.never(&mut rule, field);
                        }
                    }
                    rule.source_port = port_set(&source_ports, &source_ranges)?;
                    rule.destination_port = port_set(&ports, &ranges)?;
                    return Ok(rule);
                }
                other => {
                    let (field, present) = self.client_only_item(other)?;
                    match client.iter_mut().find(|(f, _)| *f == field) {
                        Some(seen) => seen.1 = present,
                        None => client.push((field, present)),
                    }
                }
            }
        }
    }

    /// Skips a condition only a client device can evaluate; returns its
    /// name and whether it has entries (an empty list is no condition).
    fn client_only_item(&mut self, item: u8) -> Result<(&'static str, bool)> {
        let (count, name) = match item {
            ITEM_ADGUARD_DOMAIN => {
                // DNS filtering rules: parsed to stay in sync, never matched.
                self.skip_succinct_set()?;
                (1, "adguard_domain")
            }
            ITEM_QUERY_TYPE => {
                let count = self.count(2)?;
                self.bytes(count * 2)?;
                self.budget.entries(count)?;
                (count, "query_type")
            }
            ITEM_NETWORK_TYPE => {
                let count = self.count(1)?;
                self.bytes(count)?;
                self.budget.entries(count)?;
                (count, "network_type")
            }
            ITEM_NETWORK_IS_EXPENSIVE => (1, "network_is_expensive"),
            ITEM_NETWORK_IS_CONSTRAINED => (1, "network_is_constrained"),
            ITEM_NETWORK_INTERFACE_ADDRESS => {
                let entries = self.count(2)?;
                self.budget.entries(entries)?;
                for _ in 0..entries {
                    self.byte()?;
                    self.skip_prefixes()?;
                }
                (entries, "network_interface_address")
            }
            ITEM_DEFAULT_INTERFACE_ADDRESS => (self.skip_prefixes()?, "default_interface_address"),
            ITEM_PROCESS_NAME
            | ITEM_PROCESS_PATH
            | ITEM_PROCESS_PATH_REGEX
            | ITEM_PACKAGE_NAME
            | ITEM_PACKAGE_NAME_REGEX
            | ITEM_WIFI_SSID
            | ITEM_WIFI_BSSID => {
                let count = self.skip_strings()?;
                let name = match item {
                    ITEM_PROCESS_NAME => "process_name",
                    ITEM_PROCESS_PATH => "process_path",
                    ITEM_PROCESS_PATH_REGEX => "process_path_regex",
                    ITEM_PACKAGE_NAME => "package_name",
                    ITEM_PACKAGE_NAME_REGEX => "package_name_regex",
                    ITEM_WIFI_SSID => "wifi_ssid",
                    _ => "wifi_bssid",
                };
                (count, name)
            }
            other => return Err(Error::new(format!("unknown rule item {other}"))),
        };
        Ok((name, count > 0))
    }

    fn never(&mut self, rule: &mut DefaultRule, field: &'static str) {
        rule.never = true;
        if !self.client_only.contains(&field) {
            self.client_only.push(field);
        }
    }

    fn strings(&mut self) -> Result<Vec<&'a str>> {
        let count = self.count(1)?;
        self.budget.entries(count)?;
        (0..count)
            .map(|_| {
                let len = self.count(1)?;
                self.budget.entry_bytes(len)?;
                std::str::from_utf8(self.bytes(len)?).map_err(|_| Error::new("string is not UTF-8"))
            })
            .collect()
    }

    /// Returns the count skipped. Charged as if kept, so loading and
    /// decompiling a set agree on whether it fits.
    fn skip_strings(&mut self) -> Result<usize> {
        let count = self.count(1)?;
        self.budget.entries(count)?;
        for _ in 0..count {
            let len = self.count(1)?;
            self.budget.entry_bytes(len)?;
            self.bytes(len)?;
        }
        Ok(count)
    }

    /// Returns the count skipped, charged as [`Self::skip_strings`] does.
    fn skip_prefixes(&mut self) -> Result<usize> {
        let count = self.count(6)?;
        self.budget.entries(count)?;
        for _ in 0..count {
            self.ip_bytes()?;
            self.byte()?; // prefix length
        }
        Ok(count)
    }

    fn ports(&mut self) -> Result<Vec<u16>> {
        let count = self.count(2)?;
        self.budget.entries(count)?;
        (0..count)
            .map(|_| self.bytes(2).map(|b| u16::from_be_bytes([b[0], b[1]])))
            .collect()
    }

    fn ip_set(&mut self) -> Result<IpSet> {
        if self.byte()? != 1 {
            return Err(Error::new("unknown IP set version"));
        }
        let raw = u64::from_be_bytes(self.bytes(8)?.try_into().map_err(|_| truncated())?);
        let count = Self::check_count(raw, 10, self.buf.len())?;
        self.budget.entries(count)?;
        let mut builder = IpSetBuilder::default();
        // Overlaps and adjacent ranges merge, as sing-box's ipset does.
        for _ in 0..count {
            let from = self.ip_bytes()?;
            let to = self.ip_bytes()?;
            match (from.len(), to.len()) {
                (4, 4) => builder.add_range4(be_u32(from), be_u32(to)),
                (16, 16) => builder.add_range6(be_u128(from), be_u128(to)),
                _ => return Err(Error::new("IP range mixes address families")),
            }
        }
        Ok(builder.build())
    }

    fn ip_bytes(&mut self) -> Result<&'a [u8]> {
        match self.uvarint()? {
            4 => self.bytes(4),
            16 => self.bytes(16),
            _ => Err(Error::new("bad IP address length")),
        }
    }

    fn succinct(&mut self) -> Result<Succinct<'a>> {
        self.byte()?; // Format version; sing-box ignores it.
        let leaves = self.words()?;
        let bitmap = self.words()?;
        let label_count = self.count(1)?;
        let labels = self.bytes(label_count)?;
        Ok(Succinct {
            leaves,
            bitmap,
            labels,
        })
    }

    fn words(&mut self) -> Result<&'a [u8]> {
        let count = self.count(8)?;
        self.bytes(count * 8)
    }

    fn skip_succinct_set(&mut self) -> Result<()> {
        self.succinct().map(|_| ())
    }

    fn domain_set(&mut self) -> Result<DomainSet> {
        let trie = self.succinct()?;
        let keys = trie.key_count();
        self.budget.entries(keys)?;
        // A valid trie has at most one key per label; bounding pre-allocation
        // by `labels.len()` keeps malformed bitmaps from allocating early.
        let mut builder = DomainSetBuilder::with_capacity(keys.min(trie.labels.len()));
        let budget = &mut self.budget;
        trie.for_each_key(|key| {
            budget.entry_bytes(stored_len(key))?;
            match key.first() {
                Some(&PREFIX_LABEL) => builder.add_string_suffix(utf8(&key[1..])?)?,
                Some(&ROOT_LABEL) => builder.add_root_suffix(utf8(&key[1..])?)?,
                Some(_) => builder.add_domain(utf8(key)?)?,
                None => {}
            }
            Ok(())
        })?;
        Ok(builder.build())
    }
}

/// Decompiling: the same items read into source-format options.
impl Reader<'_, '_> {
    fn rule_options(&mut self, depth: usize) -> Result<HeadlessRuleOptions> {
        if depth > MAX_DEPTH {
            return Err(Error::new("logical rules nested too deep"));
        }
        self.budget.rule()?;
        match self.byte()? {
            0 => self.default_options(),
            1 => {
                let mode = match self.byte()? {
                    0 => "and",
                    1 => "or",
                    mode => return Err(Error::new(format!("unknown logical mode {mode}"))),
                };
                let count = self.count(2)?;
                let rules = (0..count)
                    .map(|i| {
                        self.rule_options(depth + 1)
                            .map_err(|e| e.at(format_args!("rules[{i}]")))
                    })
                    .collect::<Result<_>>()?;
                Ok(HeadlessRuleOptions {
                    kind: Some("logical".to_owned()),
                    mode: Some(mode.to_owned()),
                    rules,
                    invert: self.byte()? != 0,
                    ..HeadlessRuleOptions::default()
                })
            }
            other => Err(Error::new(format!("unknown rule type {other}"))),
        }
    }

    fn default_options(&mut self) -> Result<HeadlessRuleOptions> {
        let mut o = HeadlessRuleOptions::default();
        loop {
            let item = self.byte()?;
            match item {
                ITEM_QUERY_TYPE => {
                    let count = self.count(2)?;
                    self.budget.entries(count)?;
                    o.query_type = (0..count)
                        .map(|_| {
                            let b = self.bytes(2)?;
                            let t = u16::from_be_bytes([b[0], b[1]]);
                            Ok(QUERY_TYPES
                                .iter()
                                .find(|(_, v)| *v == t)
                                .map_or_else(|| Value::from(t), |(name, _)| Value::from(*name)))
                        })
                        .collect::<Result<_>>()?;
                }
                ITEM_NETWORK => o.network = self.owned_strings()?,
                ITEM_DOMAIN => {
                    let (domains, suffixes) = self.dump_domains()?;
                    o.domain = domains;
                    o.domain_suffix = suffixes;
                }
                ITEM_DOMAIN_KEYWORD => o.domain_keyword = self.owned_strings()?,
                ITEM_DOMAIN_REGEX => o.domain_regex = self.owned_strings()?,
                ITEM_SOURCE_IP_CIDR => o.source_ip_cidr = self.prefixes()?,
                ITEM_IP_CIDR => o.ip_cidr = self.prefixes()?,
                ITEM_SOURCE_PORT => o.source_port = self.ports()?,
                ITEM_PORT => o.port = self.ports()?,
                ITEM_SOURCE_PORT_RANGE => o.source_port_range = self.owned_strings()?,
                ITEM_PORT_RANGE => o.port_range = self.owned_strings()?,
                ITEM_PROCESS_NAME => o.process_name = self.values()?,
                ITEM_PROCESS_PATH => o.process_path = self.values()?,
                ITEM_PROCESS_PATH_REGEX => o.process_path_regex = self.values()?,
                ITEM_PACKAGE_NAME => o.package_name = self.values()?,
                ITEM_PACKAGE_NAME_REGEX => o.package_name_regex = self.values()?,
                ITEM_WIFI_SSID => o.wifi_ssid = self.values()?,
                ITEM_WIFI_BSSID => o.wifi_bssid = self.values()?,
                ITEM_NETWORK_TYPE => {
                    let count = self.count(1)?;
                    self.budget.entries(count)?;
                    o.network_type = self
                        .bytes(count)?
                        .iter()
                        .map(|&t| interface_name(t))
                        .collect();
                }
                ITEM_NETWORK_IS_EXPENSIVE => o.network_is_expensive = true,
                ITEM_NETWORK_IS_CONSTRAINED => o.network_is_constrained = true,
                ITEM_NETWORK_INTERFACE_ADDRESS => {
                    let entries = self.count(2)?;
                    self.budget.entries(entries)?;
                    let mut map = Vec::with_capacity(entries);
                    for _ in 0..entries {
                        let name = interface_name(self.byte()?);
                        let name = name
                            .as_str()
                            .map_or_else(|| name.to_string(), str::to_owned);
                        map.push((name, self.prefix_list()?));
                    }
                    o.network_interface_address = Some(InterfaceAddresses(map));
                }
                ITEM_DEFAULT_INTERFACE_ADDRESS => {
                    o.default_interface_address = self.prefix_list()?;
                }
                ITEM_ADGUARD_DOMAIN => {
                    return Err(Error::new("AdGuard rules cannot be decompiled"));
                }
                ITEM_FINAL => {
                    o.invert = self.byte()? != 0;
                    return Ok(o);
                }
                other => return Err(Error::new(format!("unknown rule item {other}"))),
            }
        }
    }

    /// An IP set as CIDR strings; a range splits into up to 254 prefixes,
    /// each charged beyond the one the range was.
    fn prefixes(&mut self) -> Result<Vec<String>> {
        let set = self.ip_set()?;
        let (count, ranges) = prefix_count(&set);
        self.budget.entries(count - ranges)?;
        Ok(prefixes(&set))
    }

    fn owned_strings(&mut self) -> Result<Vec<String>> {
        Ok(self.strings()?.into_iter().map(str::to_owned).collect())
    }

    fn values(&mut self) -> Result<Vec<Value>> {
        Ok(self.strings()?.into_iter().map(Value::from).collect())
    }

    /// sing-box `ReadPrefix` list, as `addr/bits` strings.
    fn prefix_list(&mut self) -> Result<Vec<Value>> {
        let count = self.count(6)?;
        self.budget.entries(count)?;
        let mut list = Vec::with_capacity(count);
        for _ in 0..count {
            let addr = self.ip_bytes()?;
            let bits = self.byte()?;
            let ip: std::net::IpAddr = match addr.len() {
                4 => std::net::Ipv4Addr::from(be_u32(addr)).into(),
                _ => std::net::Ipv6Addr::from(be_u128(addr)).into(),
            };
            // sing-box `Prefixable`: a full-length prefix is written as the address.
            let full = if ip.is_ipv4() { 32 } else { 128 };
            list.push(Value::from(if bits == full {
                ip.to_string()
            } else {
                format!("{ip}/{bits}")
            }));
        }
        Ok(list)
    }

    /// sing `Matcher.Dump`: domains, and suffixes (a domain whose
    /// `.`-prefixed string suffix is also present becomes one suffix).
    fn dump_domains(&mut self) -> Result<(Vec<String>, Vec<String>)> {
        let trie = self.succinct()?;
        let mut domains: BTreeSet<String> = BTreeSet::new();
        let mut prefixed: BTreeSet<String> = BTreeSet::new();
        let mut suffixes: Vec<String> = Vec::new();
        self.budget.entries(trie.key_count())?;
        let budget = &mut self.budget;
        trie.for_each_key(|key| {
            budget.entry_bytes(stored_len(key))?;
            match key.first() {
                Some(&PREFIX_LABEL) => {
                    prefixed.insert(utf8(&key[1..])?.to_owned());
                }
                Some(&ROOT_LABEL) => suffixes.push(utf8(&key[1..])?.to_owned()),
                Some(_) => {
                    domains.insert(utf8(key)?.to_owned());
                }
                None => {}
            }
            Ok(())
        })?;
        for raw in prefixed {
            if let Some(root) = raw.strip_prefix('.')
                && domains.remove(root)
            {
                suffixes.push(root.to_owned());
                continue;
            }
            suffixes.push(raw);
        }
        suffixes.sort_unstable();
        Ok((domains.into_iter().collect(), suffixes))
    }
}

fn interface_name(t: u8) -> Value {
    INTERFACE_TYPES
        .get(usize::from(t))
        .map_or_else(|| Value::from(t), |name| Value::from(*name))
}

fn utf8(bytes: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::new("domain is not UTF-8"))?;
    if text.bytes().any(|b| b == PREFIX_LABEL || b == ROOT_LABEL) {
        return Err(Error::new("marker byte inside a domain key"));
    }
    Ok(text)
}

fn be_u32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(b);
    u32::from_be_bytes(a)
}

fn be_u128(b: &[u8]) -> u128 {
    let mut a = [0u8; 16];
    a.copy_from_slice(b);
    u128::from_be_bytes(a)
}

/// A LOUDS-encoded trie of reversed keys (sing `common/domain/set.go`).
///
/// Nodes are numbered breadth-first; the label bitmap holds, for each node in
/// turn, a 0 per child followed by a 1. The k-th 0 overall (with label
/// `labels[k]`) creates node k + 1. `leaves` marks nodes that end a key.
/// Words are big-endian u64s, bits numbered from the least significant.
struct Succinct<'a> {
    leaves: &'a [u8],
    bitmap: &'a [u8],
    labels: &'a [u8],
}

fn word(words: &[u8], i: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&words[i * 8..i * 8 + 8]);
    u64::from_be_bytes(a)
}

fn bit(words: &[u8], i: usize) -> bool {
    let w = i / 64;
    w * 8 < words.len() && word(words, w) >> (i % 64) & 1 == 1
}

/// Bytes of the name a trie key holds: the key without its suffix marker,
/// as the source-format entry is charged.
fn stored_len(key: &[u8]) -> usize {
    match key.first() {
        Some(&PREFIX_LABEL | &ROOT_LABEL) => key.len() - 1,
        _ => key.len(),
    }
}

impl Succinct<'_> {
    /// Keys the trie claims, counted before anything is decoded.
    fn key_count(&self) -> usize {
        self.leaves.iter().map(|b| b.count_ones() as usize).sum()
    }

    /// Calls `f` with every key, un-reversed: the original string.
    fn for_each_key(&self, mut f: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        let malformed = || Error::new("malformed domain trie");
        let words = self.bitmap.len() / 8;
        let Some(last_one) = (0..words).rev().find_map(|w| {
            let v = word(self.bitmap, w);
            (v != 0).then(|| w * 64 + 63 - v.leading_zeros() as usize)
        }) else {
            return Err(malformed());
        };
        // parent and depth of every node but the root (node 0).
        let mut parent: Vec<u32> = Vec::with_capacity(self.labels.len());
        let mut depth: Vec<u16> = Vec::with_capacity(self.labels.len() + 1);
        depth.push(0);
        let mut ones = 0usize;
        for i in 0..=last_one {
            if bit(self.bitmap, i) {
                ones += 1;
                continue;
            }
            let child = parent.len() + 1;
            // Breadth-first numbering puts every parent before its children.
            if ones >= child || parent.len() >= self.labels.len() {
                return Err(malformed());
            }
            let d = depth[ones] + 1;
            if usize::from(d) > MAX_KEY_LEN {
                return Err(Error::new("domain key too long"));
            }
            parent.push(u32::try_from(ones).map_err(|_| malformed())?);
            depth.push(d);
        }
        if ones != parent.len() + 1 || parent.len() != self.labels.len() {
            return Err(malformed());
        }
        let mut key = Vec::with_capacity(MAX_KEY_LEN);
        let mut reversed = Vec::with_capacity(MAX_KEY_LEN);
        for node in 1..=parent.len() {
            if !bit(self.leaves, node) {
                continue;
            }
            // Walking up yields the stored (reversed) key backwards: byte
            // reversed, which is the original for ASCII keys.
            key.clear();
            let mut n = node;
            while n != 0 {
                key.push(self.labels[n - 1]);
                n = parent[n - 1] as usize;
            }
            if key.is_ascii() {
                f(&key)?;
            } else {
                // sing-box reverses by runes: undo that on the stored order.
                key.reverse();
                let stored =
                    std::str::from_utf8(&key).map_err(|_| Error::new("domain is not UTF-8"))?;
                reversed.clear();
                let mut buf = [0u8; 4];
                for c in stored.chars().rev() {
                    reversed.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                }
                f(&reversed)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_ok(bytes: &[u8]) -> Result<Vec<Matcher>> {
        read(bytes, &mut Vec::new()).map(|(rules, _)| rules)
    }

    fn zlib(body: &[u8]) -> Vec<u8> {
        let mut out = b"SRS\x03".to_vec();
        out.extend(miniz_oxide::deflate::compress_to_vec_zlib(body, 6));
        out
    }

    #[test]
    fn rejects_bad_headers() {
        assert!(read_ok(b"").is_err());
        assert!(read_ok(b"SRX\x01").is_err());
        assert!(read_ok(b"SRS\x06").is_err());
        assert!(read_ok(b"SRS\x01garbage").is_err());
    }

    #[test]
    fn huge_counts_fail_without_allocating() {
        // One rule claimed, then a domain-keyword item claiming 2^60 strings.
        let body = [
            1,
            0,
            ITEM_DOMAIN_KEYWORD,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x80,
            0x10,
        ];
        assert!(read_ok(&zlib(&body)).is_err());
        // An IP set claiming u64::MAX ranges.
        let mut body = vec![1, 0, ITEM_IP_CIDR, 1];
        body.extend([0xff; 8]);
        assert!(read_ok(&zlib(&body)).is_err());
    }

    #[test]
    fn nesting_is_bounded() {
        let mut body = vec![1];
        for _ in 0..=MAX_DEPTH + 1 {
            body.extend([1, 0, 1]); // logical, and, one sub-rule
        }
        assert!(
            read_ok(&zlib(&body))
                .unwrap_err()
                .to_string()
                .contains("too deep")
        );
    }

    #[test]
    fn empty_set() {
        assert_eq!(read_ok(&zlib(&[0])).unwrap().len(), 0);
    }

    fn uvarint(out: &mut Vec<u8>, v: usize) {
        crate::srs_write::uvarint(out, v as u64);
    }

    /// `n` copies of `rule` (one encoded rule).
    fn rules(n: usize, rule: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        uvarint(&mut body, n);
        for _ in 0..n {
            body.extend(rule);
        }
        body
    }

    fn error(body: &[u8]) -> String {
        read_ok(&zlib(body)).unwrap_err().to_string()
    }

    const EMPTY_RULE: [u8; 3] = [0, ITEM_FINAL, 0];
    const REGEX_RULE: [u8; 7] = [0, ITEM_DOMAIN_REGEX, 1, 1, b'a', ITEM_FINAL, 0];

    #[test]
    fn rules_are_budgeted() {
        assert!(read_ok(&zlib(&rules(4096, &EMPTY_RULE))).is_ok());
        assert!(error(&rules(4097, &EMPTY_RULE)).contains("more than 4096 rules"));
        // Sub-rules count too.
        let mut logical = vec![1, 0];
        logical.extend(rules(4096, &EMPTY_RULE));
        logical.push(0);
        assert!(error(&rules(1, &logical)).contains("rules"));
    }

    #[test]
    fn regex_rules_are_budgeted() {
        assert!(read_ok(&zlib(&rules(8, &REGEX_RULE))).is_ok());
        assert!(error(&rules(9, &REGEX_RULE)).contains("more than 8 rules with domain_regex"));
        // An empty pattern list compiles nothing.
        let empty_regex = [0, ITEM_DOMAIN_REGEX, 0, ITEM_FINAL, 0];
        assert!(read_ok(&zlib(&rules(9, &empty_regex))).is_ok());
    }

    #[test]
    fn entries_are_budgeted() {
        let ports = |n: usize| {
            let mut rule = vec![0, ITEM_PORT];
            uvarint(&mut rule, n);
            rule.extend(std::iter::repeat_n([0, 80], n).flatten());
            rule.extend([ITEM_FINAL, 0]);
            rules(1, &rule)
        };
        assert!(read_ok(&zlib(&ports(1_000_000))).is_ok());
        assert!(error(&ports(1_000_001)).contains("more than 1000000 list entries"));
        // A domain trie is charged by the keys it claims, before decoding.
        let words = 1_000_000 / 64 + 1;
        let mut rule = vec![0, ITEM_DOMAIN, 1];
        uvarint(&mut rule, words);
        rule.extend(std::iter::repeat_n(0xff, words * 8));
        rule.extend([0, 0, ITEM_FINAL, 0]);
        assert!(error(&rules(1, &rule)).contains("list entries"));
    }

    #[test]
    fn inflated_size_is_capped() {
        let mut body = rules(1, &[0, ITEM_DOMAIN_KEYWORD, 1]);
        uvarint(&mut body, MAX_BODY);
        body.resize(body.len() + MAX_BODY, b'a');
        body.extend([ITEM_FINAL, 0]);
        assert!(error(&body).contains("zlib"));
    }

    fn matches(body: &[u8], port: u16) -> bool {
        matches_domain(body, "a.test", port)
    }

    fn matches_domain(body: &[u8], domain: &str, port: u16) -> bool {
        let set = crate::RuleSet::from_binary(&zlib(body)).unwrap();
        let md = crate::Metadata {
            network: crate::Network::Tcp,
            source: "192.0.2.1:1".parse().unwrap(),
            destination: crate::Destination::Domain(domain, port),
            sniffed_domain: None,
            protocol: None,
            resolved: &[],
        };
        !set.matching_rules(&md).is_empty()
    }

    #[test]
    fn empty_lists_are_no_condition() {
        // Empty port, network, keyword, regex, port-range and process lists,
        // as sing-box reads them: the rule has no conditions.
        let rule = [
            0,
            ITEM_PORT,
            0,
            ITEM_NETWORK,
            0,
            ITEM_DOMAIN_KEYWORD,
            0,
            ITEM_DOMAIN_REGEX,
            0,
            ITEM_PORT_RANGE,
            0,
            ITEM_PROCESS_NAME,
            0,
            ITEM_FINAL,
            0,
        ];
        assert!(matches(&rules(1, &rule), 443));
        // A non-empty client-only list still never matches.
        let process = [0, ITEM_PROCESS_NAME, 1, 1, b'x', ITEM_FINAL, 0];
        assert!(!matches(&rules(1, &process), 443));
    }

    #[test]
    fn repeated_items_replace() {
        // port [80], then port [443]: sing-box keeps the last.
        let rule = [0, ITEM_PORT, 1, 0, 80, ITEM_PORT, 1, 1, 187, ITEM_FINAL, 0];
        assert!(matches(&rules(1, &rule), 443));
        assert!(!matches(&rules(1, &rule), 80));
        // A port list and a range list are one group.
        let rule = [
            0,
            ITEM_PORT,
            1,
            0,
            80,
            ITEM_PORT_RANGE,
            1,
            3,
            b'1',
            b':',
            b'2',
            ITEM_FINAL,
            0,
        ];
        assert!(matches(&rules(1, &rule), 80));
        assert!(matches(&rules(1, &rule), 2));
        assert!(!matches(&rules(1, &rule), 443));
    }

    #[test]
    fn uvarints() {
        let read = |bytes: &[u8]| {
            let mut client_only = Vec::new();
            Reader {
                buf: bytes,
                client_only: &mut client_only,
                budget: Budget::new(),
            }
            .uvarint()
        };
        assert_eq!(read(&[0xac, 0x02]).unwrap(), 300);
        let mut max = vec![0xff; 9];
        max.push(1);
        assert_eq!(read(&max).unwrap(), u64::MAX);
        *max.last_mut().unwrap() = 2;
        assert!(read(&max).is_err());
        assert!(read(&[0xff; 10]).is_err());
        for v in [0, 127, 128, 300, u64::MAX] {
            let mut out = Vec::new();
            crate::srs_write::uvarint(&mut out, v);
            assert_eq!(read(&out).unwrap(), v);
        }
    }

    /// A rule holding one domain trie.
    fn trie_rule(leaves: &[u64], bitmap: &[u64], labels: &[u8]) -> Vec<u8> {
        let mut rule = vec![0, ITEM_DOMAIN, 1];
        for words in [leaves, bitmap] {
            uvarint(&mut rule, words.len());
            rule.extend(words.iter().flat_map(|w| w.to_be_bytes()));
        }
        uvarint(&mut rule, labels.len());
        rule.extend(labels);
        rule.extend([ITEM_FINAL, 0]);
        rules(1, &rule)
    }

    /// The trie of one key of `n` letters: a chain of nodes.
    fn chain(n: usize) -> Vec<u8> {
        chain_of(&vec![b'a'; n], true)
    }

    /// A chain trie of `labels` (stored order); `all_leaves` false keeps
    /// only the first leaves word.
    fn chain_of(labels: &[u8], all_leaves: bool) -> Vec<u8> {
        let n = labels.len();
        let bits = 2 * n + 1;
        let mut bitmap = vec![0u64; bits.div_ceil(64)];
        for node in 0..=n {
            // Each node: one child (a 0), then its end (a 1); the last has none.
            let one = if node < n { 2 * node + 1 } else { 2 * n };
            bitmap[one / 64] |= 1 << (one % 64);
        }
        let mut leaves = vec![0u64; (n + 1).div_ceil(64)];
        leaves[n / 64] |= 1 << (n % 64);
        if !all_leaves {
            leaves.truncate(1);
        }
        trie_rule(&leaves, &bitmap, labels)
    }

    #[test]
    fn tries_decode() {
        // Root with child "a", which is a leaf: bits 0 (child), 1, 1.
        let one_key = trie_rule(&[0b10], &[0b110], b"a");
        assert!(matches_domain(&one_key, "a", 1));
        assert!(!matches_domain(&one_key, "b", 1));
        // Leaves shorter than the nodes: those nodes are not leaves.
        assert!(!matches_domain(&trie_rule(&[], &[0b110], b"a"), "a", 1));
        assert!(matches_domain(&chain(300), &"a".repeat(300), 1));
        assert!(error(&chain(301)).contains("too long"));
        // The leaf bit of node 70 lies past the one leaves word given.
        assert!(!matches_domain(
            &chain_of(&[b'a'; 70], false),
            &"a".repeat(70),
            1
        ));
        assert!(error(&chain_of(b"a\rb", true)).contains("marker"));
    }

    #[test]
    fn repeated_network_names() {
        let rule = [
            0,
            ITEM_NETWORK,
            2,
            3,
            b't',
            b'c',
            b'p',
            3,
            b't',
            b'c',
            b'p',
            ITEM_FINAL,
            0,
        ];
        assert!(matches(&rules(1, &rule), 443));
    }

    #[test]
    fn malformed_tries_are_refused() {
        for (leaves, bitmap, labels) in [
            (&[0b10][..], &[0b110][..], &b""[..]), // fewer labels than nodes
            (&[0b10], &[0b110], b"ab"),            // more labels than nodes
            (&[0b10], &[0b101], b"a"),             // a node its own parent
            (&[0b10], &[0], b"a"),                 // no end bit at all
        ] {
            let err = error(&trie_rule(leaves, bitmap, labels));
            assert!(err.contains("malformed"), "{bitmap:?} {labels:?}: {err}");
        }
    }

    /// `n` logical rules around an empty one.
    fn nested(n: usize) -> Vec<u8> {
        let mut rule = EMPTY_RULE.to_vec();
        for _ in 0..n {
            let mut outer = vec![1, 0, 1];
            outer.extend(rule);
            outer.push(0);
            rule = outer;
        }
        rules(1, &rule)
    }

    #[test]
    fn nesting_limit_is_exact() {
        assert!(read_ok(&zlib(&nested(MAX_DEPTH))).is_ok());
        assert!(error(&nested(MAX_DEPTH + 1)).contains("too deep"));
        assert!(decompile(&zlib(&nested(MAX_DEPTH))).is_ok());
        let err = decompile(&zlib(&nested(MAX_DEPTH + 1))).unwrap_err();
        assert!(err.to_string().contains("too deep"));
    }

    #[test]
    fn adguard_rules_are_skipped() {
        // An AdGuard trie (version, one leaves word, one bitmap word, one
        // label), then a port.
        let mut rule = vec![0, ITEM_ADGUARD_DOMAIN, 1, 1];
        rule.extend(2u64.to_be_bytes());
        rule.push(1);
        rule.extend(6u64.to_be_bytes());
        rule.extend([1, b'a', ITEM_PORT, 1, 1, 187, ITEM_FINAL, 0]);
        let set = crate::RuleSet::from_binary(&zlib(&rules(1, &rule))).unwrap();
        assert_eq!(set.client_only_fields(), ["adguard_domain"]);
        assert!(!set.is_empty());
        assert!(crate::RuleSet::empty().is_empty());
        assert!(!matches(&rules(1, &rule), 443));
    }

    #[test]
    fn entry_bytes_are_budgeted() {
        // Keys sharing a 252-byte prefix: a small trie of full-length names.
        let trie = |n: usize| {
            let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
            let keys: Vec<Vec<u8>> = (0..n)
                .map(|mut i| {
                    let mut key = vec![b'a'; 252];
                    for _ in 0..4 {
                        key.push(alphabet[i % alphabet.len()]);
                        i /= alphabet.len();
                    }
                    key
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut rule = vec![0, ITEM_DOMAIN];
            crate::srs_write::write_succinct(&mut rule, &keys);
            rule.extend([ITEM_FINAL, 0]);
            rules(1, &rule)
        };
        assert!(read_ok(&zlib(&trie(65_536))).is_ok());
        assert!(error(&trie(65_537)).contains("bytes of entries"));
    }

    #[test]
    fn repeated_client_only_items_replace() {
        let set = |rule: &[u8]| rules(1, rule);
        let emptied = [
            0,
            ITEM_PROCESS_NAME,
            1,
            1,
            b'x',
            ITEM_PROCESS_NAME,
            0,
            ITEM_FINAL,
            0,
        ];
        assert!(matches(&set(&emptied), 443));
        let filled = [
            0,
            ITEM_PROCESS_NAME,
            0,
            ITEM_PROCESS_NAME,
            1,
            1,
            b'x',
            ITEM_FINAL,
            0,
        ];
        assert!(!matches(&set(&filled), 443));
        // Each field is recorded once, however often it repeats.
        let mut rule = vec![0];
        rule.extend([ITEM_NETWORK_IS_EXPENSIVE; 1000]);
        rule.extend([ITEM_FINAL, 0]);
        let mut client_only = Vec::new();
        read(&zlib(&set(&rule)), &mut client_only).unwrap();
        assert_eq!(client_only, ["network_is_expensive"]);
    }

    #[test]
    fn decompiling_is_budgeted() {
        let err = decompile(&zlib(&rules(4097, &EMPTY_RULE))).unwrap_err();
        assert!(err.to_string().contains("more than 4096 rules"), "{err}");
        // IPv6 ranges that each split into 198 prefixes: they load as
        // ranges, but decompile into more strings than the budget allows.
        let n: u16 = 5100;
        let mut rule = vec![0, ITEM_IP_CIDR, 1];
        rule.extend(u64::from(n).to_be_bytes());
        for i in 0..u128::from(n) {
            let base = i << 101;
            for ip in [base + 1, base + (1 << 100) - 2] {
                rule.push(16);
                rule.extend(ip.to_be_bytes());
            }
        }
        rule.extend([ITEM_FINAL, 0]);
        let body = rules(1, &rule);
        assert!(read_ok(&zlib(&body)).is_ok());
        let err = decompile(&zlib(&body)).unwrap_err();
        assert!(err.to_string().contains("list entries"), "{err}");
    }

    #[test]
    fn client_only_entries_are_charged_alike() {
        // 999 999 ports and two process names: one entry over, whether the
        // set is loaded or decompiled.
        let mut rule = vec![0, ITEM_PORT];
        uvarint(&mut rule, 999_999);
        rule.extend(std::iter::repeat_n([0, 80], 999_999).flatten());
        rule.extend([ITEM_PROCESS_NAME, 2, 1, b'a', 1, b'b', ITEM_FINAL, 0]);
        let body = rules(1, &rule);
        assert!(error(&body).contains("list entries"));
        let err = decompile(&zlib(&body)).unwrap_err();
        assert!(err.to_string().contains("list entries"), "{err}");
        // A network_type list is one entry per byte on both paths.
        let mut rule = vec![0, ITEM_NETWORK_TYPE];
        uvarint(&mut rule, 1_000_001);
        rule.extend(std::iter::repeat_n(0, 1_000_001));
        rule.extend([ITEM_FINAL, 0]);
        let body = rules(1, &rule);
        assert!(error(&body).contains("list entries"));
        let err = decompile(&zlib(&body)).unwrap_err();
        assert!(err.to_string().contains("list entries"), "{err}");
    }
}
