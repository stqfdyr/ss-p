//! Writes sing-box binary rule-sets (`common/srs/binary.go` `Write`) and
//! the client-only items shared with the decompiler.
//!
//! Output matches sing-box 1.14 item for item: the inflated body is the same
//! bytes; only the zlib stream may differ.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    Error, HeadlessRuleOptions, InterfaceAddresses, PlainRuleSet, Result, RuleSet,
    error::quoted_value,
    ip::{IpSetBuilder, parse_prefix},
    rule::logical_mode,
    ruleset::MAX_VERSION,
    srs::{
        ITEM_DEFAULT_INTERFACE_ADDRESS, ITEM_DOMAIN, ITEM_DOMAIN_KEYWORD, ITEM_DOMAIN_REGEX,
        ITEM_FINAL, ITEM_IP_CIDR, ITEM_NETWORK, ITEM_NETWORK_INTERFACE_ADDRESS,
        ITEM_NETWORK_IS_CONSTRAINED, ITEM_NETWORK_IS_EXPENSIVE, ITEM_NETWORK_TYPE,
        ITEM_PACKAGE_NAME, ITEM_PACKAGE_NAME_REGEX, ITEM_PORT, ITEM_PORT_RANGE, ITEM_PROCESS_NAME,
        ITEM_PROCESS_PATH, ITEM_PROCESS_PATH_REGEX, ITEM_QUERY_TYPE, ITEM_SOURCE_IP_CIDR,
        ITEM_SOURCE_PORT, ITEM_SOURCE_PORT_RANGE, ITEM_WIFI_BSSID, ITEM_WIFI_SSID, MAGIC,
        PREFIX_LABEL, ROOT_LABEL,
    },
};

/// Encodes `set` at its declared version, lowered as sing-box does when no
/// rule needs the newer items. The rules are compiled first, and the output
/// is loaded back, so a set that would not load here is refused.
pub(crate) fn write(set: &PlainRuleSet) -> Result<Vec<u8>> {
    if set.version == 0 || set.version > MAX_VERSION {
        return Err(Error::new(format!(
            "unsupported rule-set version {}",
            set.version
        )));
    }
    RuleSet::from_rules(&set.rules)?;
    let version = downgrade(set.version, &set.rules);
    let mut w = Writer {
        out: Vec::new(),
        version,
    };
    w.uvarint(set.rules.len() as u64);
    for (i, rule) in set.rules.iter().enumerate() {
        w.rule(rule).map_err(|e| e.at(format_args!("rules[{i}]")))?;
    }
    let mut out = MAGIC.to_vec();
    out.push(version);
    out.extend(miniz_oxide::deflate::compress_to_vec_zlib(&w.out, 9));
    // Encoding can grow a set past the budget: a version-1 suffix is two keys.
    crate::srs::read(&out, &mut Vec::new()).map_err(|e| e.at("compiled set would not load"))?;
    Ok(out)
}

/// sing-box `downgradeRuleSetVersion`.
fn downgrade(mut version: u8, rules: &[HeadlessRuleOptions]) -> u8 {
    if version == 5 && !any_rule(rules, &|r| !r.package_name_regex.is_empty()) {
        version = 4;
    }
    if version == 4
        && !any_rule(rules, &|r| {
            has_entries(r.network_interface_address.as_ref())
                || !r.default_interface_address.is_empty()
        })
    {
        version = 3;
    }
    if version == 3
        && !any_rule(rules, &|r| {
            !r.network_type.is_empty() || r.network_is_expensive || r.network_is_constrained
        })
    {
        version = 2;
    }
    version
}

fn any_rule(rules: &[HeadlessRuleOptions], f: &dyn Fn(&HeadlessRuleOptions) -> bool) -> bool {
    rules.iter().any(|r| {
        if r.rules.is_empty() {
            f(r)
        } else {
            any_rule(&r.rules, f)
        }
    })
}

fn has_entries(map: Option<&InterfaceAddresses>) -> bool {
    map.is_some_and(|m| !m.0.is_empty())
}

struct Writer {
    out: Vec<u8>,
    version: u8,
}

impl Writer {
    fn uvarint(&mut self, v: u64) {
        uvarint(&mut self.out, v);
    }

    fn rule(&mut self, r: &HeadlessRuleOptions) -> Result<()> {
        match logical_mode(r.kind.as_deref(), r.mode.as_deref(), r.rules.len())? {
            None => self.default_rule(r),
            Some(and) => {
                self.out.push(1);
                self.out.push(u8::from(!and));
                self.uvarint(r.rules.len() as u64);
                for (i, sub) in r.rules.iter().enumerate() {
                    self.rule(sub)
                        .map_err(|e| e.at(format_args!("rules[{i}]")))?;
                }
                self.out.push(u8::from(r.invert));
                Ok(())
            }
        }
    }

    fn need(&self, version: u8, field: &str) -> Result<()> {
        if self.version < version {
            return Err(Error::new(format!(
                "{field} needs rule-set version {version} or later"
            )));
        }
        Ok(())
    }

    fn default_rule(&mut self, r: &HeadlessRuleOptions) -> Result<()> {
        self.out.push(0);
        if !r.query_type.is_empty() {
            let types = r
                .query_type
                .iter()
                .map(query_type)
                .collect::<Result<Vec<u16>>>()
                .map_err(|e| e.at("query_type"))?;
            self.out.push(ITEM_QUERY_TYPE);
            self.u16s(&types);
        }
        self.strings(ITEM_NETWORK, &r.network);
        if !r.domain.is_empty() || !r.domain_suffix.is_empty() {
            if r.domain.iter().any(String::is_empty) {
                return Err(Error::new("domain: empty item is not allowed"));
            }
            if r.domain_suffix.iter().any(String::is_empty) {
                return Err(Error::new("domain_suffix: empty item is not allowed"));
            }
            self.out.push(ITEM_DOMAIN);
            let keys = domain_keys(&r.domain, &r.domain_suffix, self.version == 1);
            write_succinct(&mut self.out, &keys);
        }
        self.strings(ITEM_DOMAIN_KEYWORD, &r.domain_keyword);
        self.strings(ITEM_DOMAIN_REGEX, &r.domain_regex);
        self.cidrs(ITEM_SOURCE_IP_CIDR, &r.source_ip_cidr)
            .map_err(|e| e.at("source_ip_cidr"))?;
        self.cidrs(ITEM_IP_CIDR, &r.ip_cidr)
            .map_err(|e| e.at("ip_cidr"))?;
        if !r.source_port.is_empty() {
            self.out.push(ITEM_SOURCE_PORT);
            self.u16s(&r.source_port);
        }
        self.strings(ITEM_SOURCE_PORT_RANGE, &r.source_port_range);
        if !r.port.is_empty() {
            self.out.push(ITEM_PORT);
            self.u16s(&r.port);
        }
        self.strings(ITEM_PORT_RANGE, &r.port_range);
        self.values(ITEM_PROCESS_NAME, &r.process_name, "process_name")?;
        self.values(ITEM_PROCESS_PATH, &r.process_path, "process_path")?;
        self.values(
            ITEM_PROCESS_PATH_REGEX,
            &r.process_path_regex,
            "process_path_regex",
        )?;
        self.values(ITEM_PACKAGE_NAME, &r.package_name, "package_name")?;
        if !r.package_name_regex.is_empty() {
            self.need(5, "package_name_regex")?;
            self.values(
                ITEM_PACKAGE_NAME_REGEX,
                &r.package_name_regex,
                "package_name_regex",
            )?;
        }
        if !r.network_type.is_empty() {
            self.need(3, "network_type")?;
            let types = r
                .network_type
                .iter()
                .map(interface_type)
                .collect::<Result<Vec<u8>>>()
                .map_err(|e| e.at("network_type"))?;
            self.out.push(ITEM_NETWORK_TYPE);
            self.uvarint(types.len() as u64);
            self.out.extend(types);
        }
        if r.network_is_expensive {
            self.need(3, "network_is_expensive")?;
            self.out.push(ITEM_NETWORK_IS_EXPENSIVE);
        }
        if r.network_is_constrained {
            self.need(3, "network_is_constrained")?;
            self.out.push(ITEM_NETWORK_IS_CONSTRAINED);
        }
        if let Some(map) = r
            .network_interface_address
            .as_ref()
            .filter(|m| !m.0.is_empty())
        {
            self.need(4, "network_interface_address")?;
            self.interface_addresses(map)
                .map_err(|e| e.at("network_interface_address"))?;
        }
        if !r.default_interface_address.is_empty() {
            self.need(4, "default_interface_address")?;
            self.out.push(ITEM_DEFAULT_INTERFACE_ADDRESS);
            self.prefixes(&r.default_interface_address)
                .map_err(|e| e.at("default_interface_address"))?;
        }
        self.values(ITEM_WIFI_SSID, &r.wifi_ssid, "wifi_ssid")?;
        self.values(ITEM_WIFI_BSSID, &r.wifi_bssid, "wifi_bssid")?;
        self.out.push(ITEM_FINAL);
        self.out.push(u8::from(r.invert));
        Ok(())
    }

    fn u16s(&mut self, values: &[u16]) {
        self.uvarint(values.len() as u64);
        for v in values {
            self.out.extend(v.to_be_bytes());
        }
    }

    fn strings(&mut self, item: u8, values: &[String]) {
        if values.is_empty() {
            return;
        }
        self.out.push(item);
        self.uvarint(values.len() as u64);
        for s in values {
            self.uvarint(s.len() as u64);
            self.out.extend(s.as_bytes());
        }
    }

    /// A client-only string list.
    fn values(&mut self, item: u8, values: &[Value], field: &str) -> Result<()> {
        let strings = values
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| Error::new(format!("{field}: expected strings")))
            })
            .collect::<Result<Vec<String>>>()?;
        self.strings(item, &strings);
        Ok(())
    }

    fn cidrs(&mut self, item: u8, values: &[String]) -> Result<()> {
        if values.is_empty() {
            return Ok(());
        }
        let mut builder = IpSetBuilder::default();
        for v in values {
            let (ip, bits) = parse_prefix(v)?;
            builder.add_prefix(ip, bits)?;
        }
        let set = builder.build();
        let (v4, v6) = set.ranges();
        self.out.push(item);
        self.out.push(1);
        self.out
            .extend(((v4.len() + v6.len()) as u64).to_be_bytes());
        for (from, to) in v4 {
            for addr in [from, to] {
                self.uvarint(4);
                self.out.extend(addr.to_be_bytes());
            }
        }
        for (from, to) in v6 {
            for addr in [from, to] {
                self.uvarint(16);
                self.out.extend(addr.to_be_bytes());
            }
        }
        Ok(())
    }

    /// sing-box `WritePrefix` list: uvarint count, then address length,
    /// address and prefix length each. The address is written as given.
    fn prefixes(&mut self, values: &[Value]) -> Result<()> {
        self.uvarint(values.len() as u64);
        for v in values {
            let text = v
                .as_str()
                .ok_or_else(|| Error::new("expected prefix strings"))?;
            let (ip, bits) = parse_prefix(text)?;
            match ip {
                std::net::IpAddr::V4(ip) => {
                    self.uvarint(4);
                    self.out.extend(ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    self.uvarint(16);
                    self.out.extend(ip.octets());
                }
            }
            self.out.push(bits);
        }
        Ok(())
    }

    fn interface_addresses(&mut self, map: &InterfaceAddresses) -> Result<()> {
        self.out.push(ITEM_NETWORK_INTERFACE_ADDRESS);
        self.uvarint(map.0.len() as u64);
        for (name, prefixes) in &map.0 {
            self.out.push(interface_type(&Value::from(name.as_str()))?);
            self.prefixes(prefixes)?;
        }
        Ok(())
    }
}

/// Names of sing-box `InterfaceType`, by value.
pub(crate) const INTERFACE_TYPES: [&str; 4] = ["wifi", "cellular", "ethernet", "other"];

fn interface_type(v: &Value) -> Result<u8> {
    v.as_str()
        .and_then(|name| INTERFACE_TYPES.iter().position(|t| *t == name))
        .map(|i| u8::try_from(i).expect("4 interface types"))
        .ok_or_else(|| Error::new(format!("unknown interface type {}", quoted_value(v))))
}

/// DNS query type names (miekg/dns `TypeToString`) sing-box reads and writes.
pub(crate) const QUERY_TYPES: &[(&str, u16)] = &[
    ("None", 0),
    ("A", 1),
    ("NS", 2),
    ("MD", 3),
    ("MF", 4),
    ("CNAME", 5),
    ("SOA", 6),
    ("MB", 7),
    ("MG", 8),
    ("MR", 9),
    ("NULL", 10),
    ("PTR", 12),
    ("HINFO", 13),
    ("MINFO", 14),
    ("MX", 15),
    ("TXT", 16),
    ("RP", 17),
    ("AFSDB", 18),
    ("X25", 19),
    ("ISDN", 20),
    ("RT", 21),
    ("NSAPPTR", 23),
    ("SIG", 24),
    ("KEY", 25),
    ("PX", 26),
    ("GPOS", 27),
    ("AAAA", 28),
    ("LOC", 29),
    ("NXT", 30),
    ("EID", 31),
    ("NIMLOC", 32),
    ("SRV", 33),
    ("ATMA", 34),
    ("NAPTR", 35),
    ("KX", 36),
    ("CERT", 37),
    ("DNAME", 39),
    ("OPT", 41),
    ("APL", 42),
    ("DS", 43),
    ("SSHFP", 44),
    ("IPSECKEY", 45),
    ("RRSIG", 46),
    ("NSEC", 47),
    ("DNSKEY", 48),
    ("DHCID", 49),
    ("NSEC3", 50),
    ("NSEC3PARAM", 51),
    ("TLSA", 52),
    ("SMIMEA", 53),
    ("HIP", 55),
    ("NINFO", 56),
    ("RKEY", 57),
    ("TALINK", 58),
    ("CDS", 59),
    ("CDNSKEY", 60),
    ("OPENPGPKEY", 61),
    ("CSYNC", 62),
    ("ZONEMD", 63),
    ("SVCB", 64),
    ("HTTPS", 65),
    ("SPF", 99),
    ("UINFO", 100),
    ("UID", 101),
    ("GID", 102),
    ("UNSPEC", 103),
    ("NID", 104),
    ("L32", 105),
    ("L64", 106),
    ("LP", 107),
    ("EUI48", 108),
    ("EUI64", 109),
    ("NXNAME", 128),
    ("TKEY", 249),
    ("TSIG", 250),
    ("IXFR", 251),
    ("AXFR", 252),
    ("MAILB", 253),
    ("MAILA", 254),
    ("ANY", 255),
    ("URI", 256),
    ("CAA", 257),
    ("AVC", 258),
    ("AMTRELAY", 260),
    ("RESINFO", 261),
    ("TA", 32768),
    ("DLV", 32769),
    ("Reserved", 65535),
];

/// A query type as sing-box reads it: a number or a name.
fn query_type(v: &Value) -> Result<u16> {
    if let Some(n) = v.as_u64() {
        return u16::try_from(n)
            .map_err(|_| Error::new(format!("unknown DNS query type {}", quoted_value(v))));
    }
    v.as_str()
        .and_then(|name| QUERY_TYPES.iter().find(|(n, _)| *n == name))
        .map(|(_, t)| *t)
        .ok_or_else(|| Error::new(format!("unknown DNS query type {}", quoted_value(v))))
}

/// sing `NewMatcher`: the trie keys for domains and suffixes, reversed and
/// sorted. Legacy (version 1) sets spell a suffix as the domain plus a
/// `.`-prefixed string suffix.
fn domain_keys(domains: &[String], suffixes: &[String], legacy: bool) -> Vec<Vec<u8>> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let marked = |marker: u8, s: &str| {
        let mut key = String::with_capacity(s.len() + 1);
        key.push(char::from(marker));
        key.push_str(s);
        reverse(&key)
    };
    for suffix in suffixes {
        if !seen.insert(suffix.clone()) {
            continue;
        }
        if suffix.starts_with('.') {
            keys.push(marked(PREFIX_LABEL, suffix));
        } else if legacy {
            keys.push(reverse(suffix));
            let dotted = format!(".{suffix}");
            if seen.insert(dotted.clone()) {
                keys.push(marked(PREFIX_LABEL, &dotted));
            }
        } else {
            keys.push(marked(ROOT_LABEL, suffix));
        }
    }
    for domain in domains {
        if seen.insert(domain.clone()) {
            keys.push(reverse(domain));
        }
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

/// Reverses by characters, as sing's `reverseDomain` does by runes.
fn reverse(s: &str) -> Vec<u8> {
    s.chars().rev().collect::<String>().into_bytes()
}

/// sing `newSuccinctSet` and `Write`: a breadth-first LOUDS trie of the
/// sorted keys.
pub(crate) fn write_succinct(out: &mut Vec<u8>, keys: &[Vec<u8>]) {
    let mut leaves: Vec<u64> = Vec::new();
    let mut bitmap: Vec<u64> = Vec::new();
    let mut labels: Vec<u8> = Vec::new();
    let mut queue: Vec<(usize, usize, usize)> = vec![(0, keys.len(), 0)];
    let mut index = 0;
    let mut i = 0;
    while i < queue.len() {
        let (mut start, end, col) = queue[i];
        if keys[start].len() == col {
            start += 1;
            set_bit(&mut leaves, i, true);
        }
        let mut j = start;
        while j < end {
            let from = j;
            while j < end && keys[j][col] == keys[from][col] {
                j += 1;
            }
            queue.push((from, j, col + 1));
            labels.push(keys[from][col]);
            set_bit(&mut bitmap, index, false);
            index += 1;
        }
        set_bit(&mut bitmap, index, true);
        index += 1;
        i += 1;
    }
    out.push(0);
    for words in [&leaves, &bitmap] {
        uvarint(out, words.len() as u64);
        for w in words {
            out.extend(w.to_be_bytes());
        }
    }
    uvarint(out, labels.len() as u64);
    out.extend(labels);
}

/// Grows the word list to hold bit `i` even when clearing, as sing does.
fn set_bit(words: &mut Vec<u64>, i: usize, value: bool) {
    while i / 64 >= words.len() {
        words.push(0);
    }
    words[i / 64] |= u64::from(value) << (i % 64);
}

pub(crate) fn uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v.to_le_bytes()[0] | 0x80);
        v >>= 7;
    }
    out.push(v.to_le_bytes()[0]);
}
