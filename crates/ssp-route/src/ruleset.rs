//! Rule-sets: inline rules, JSON source files and `.srs` binaries.

use crate::{
    Error, HeadlessRuleOptions, Metadata, PlainRuleSet, Result,
    rule::{Common, Cx, DefaultRule, LogicalRule, MAX_DEPTH, Matcher, logical_mode},
    srs, srs_write,
};

impl PlainRuleSet {
    /// Parses a source-format (JSON) rule-set and checks its version.
    ///
    /// # Errors
    /// Not valid JSON, over 16 MiB or more objects and values than a
    /// rule-set may hold, or an unsupported version.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BODY {
            return Err(Error::new(format!(
                "rule-set JSON over {} MiB",
                MAX_BODY >> 20
            )));
        }
        check_json_shape(bytes)?;
        let plain: Self =
            serde_json::from_slice(bytes).map_err(|e| Error::new(format!("rule-set JSON: {e}")))?;
        if plain.version == 0 || plain.version > MAX_VERSION {
            return Err(Error::new(format!(
                "unsupported rule-set version {}",
                plain.version
            )));
        }
        Ok(plain)
    }

    /// Recovers the source of a binary (`.srs`) rule-set (sing-box
    /// `rule-set decompile`).
    ///
    /// # Errors
    /// Malformed data, or `AdGuard` rules, which have no source form.
    pub fn from_binary(bytes: &[u8]) -> Result<Self> {
        srs::decompile(bytes).map_err(|e| e.at("rule-set binary"))
    }

    /// Encodes as a binary rule-set (sing-box `rule-set compile`).
    ///
    /// # Errors
    /// A rule that does not compile, an item newer than the version, or an
    /// encoding that would not load (version 1 writes each `domain_suffix`
    /// as two keys, which can pass the budget).
    pub fn to_binary(&self) -> Result<Vec<u8>> {
        srs_write::write(self)
    }

    /// Pretty JSON, two-space indented like sing-box, with a final newline.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

/// Highest rule-set version read, as in sing-box 1.14.
pub(crate) const MAX_VERSION: u8 = 5;

/// Most bytes of rule-set source: JSON text, or the inflated body of a
/// binary rule-set. Published sets are at most a few hundred KiB.
pub const MAX_BODY: usize = 16 << 20;

/// What one rule-set may compile to. A rule-set can come from a remote URL,
/// and its size says little about its compiled size: measured, a 1 KiB
/// `.srs` of 100 000 one-pattern `domain_regex` rules took 750 MiB, a
/// 39 KiB one of 10 million short names 710 MiB. Published sets are one rule
/// with a few regexes and tens of thousands of names.
#[derive(Debug)]
pub(crate) struct Budget {
    rules: usize,
    entries: usize,
    entry_bytes: usize,
    regex_rules: usize,
    regex_bytes: usize,
}

/// Rules at every nesting level; about 360 bytes each.
const MAX_RULES: usize = 4096;
/// List entries (names, keywords, patterns, prefixes, ports...); short names
/// cost about 90 bytes each.
const MAX_ENTRIES: usize = 1_000_000;
/// Bytes of names, keywords and other strings held. Caps what long entries
/// cost, which the entry count alone does not: a trie sharing one long
/// prefix decodes into as many full-length names as it has keys.
pub(crate) const MAX_ENTRY_BYTES: usize = 16 << 20;
// Strings parsed from a JSON body need no separate byte cap.
const _: () = assert!(MAX_ENTRY_BYTES >= MAX_BODY);
/// Rules with `domain_regex`; each compiles to as much as the regex size limit.
const MAX_REGEX_RULES: usize = 8;
/// Bytes of `domain_regex` patterns. Parsing expands each Unicode class
/// before the size limit applies: measured, 16 KiB of `(?i)\pL` peaks at
/// 150 MiB. The largest published set has 4.2 KB of patterns.
const MAX_REGEX_BYTES: usize = 16 << 10;

impl Budget {
    pub(crate) const fn new() -> Self {
        Self {
            rules: MAX_RULES,
            entries: MAX_ENTRIES,
            entry_bytes: MAX_ENTRY_BYTES,
            regex_rules: MAX_REGEX_RULES,
            regex_bytes: MAX_REGEX_BYTES,
        }
    }

    pub(crate) fn rule(&mut self) -> Result<()> {
        spend(&mut self.rules, 1, MAX_RULES, "rules")
    }

    pub(crate) fn entries(&mut self, n: usize) -> Result<()> {
        spend(&mut self.entries, n, MAX_ENTRIES, "list entries")
    }

    pub(crate) const fn entries_spent(&self) -> usize {
        MAX_ENTRIES - self.entries
    }

    pub(crate) fn entry_bytes(&mut self, n: usize) -> Result<()> {
        spend(
            &mut self.entry_bytes,
            n,
            MAX_ENTRY_BYTES,
            "bytes of entries",
        )
    }

    /// One rule's `domain_regex` patterns, before they are compiled.
    pub(crate) fn regex<S: AsRef<str>>(&mut self, patterns: &[S]) -> Result<()> {
        spend(
            &mut self.regex_rules,
            1,
            MAX_REGEX_RULES,
            "rules with domain_regex",
        )?;
        spend(
            &mut self.regex_bytes,
            patterns.iter().map(|p| p.as_ref().len()).sum(),
            MAX_REGEX_BYTES,
            "bytes of domain_regex",
        )
    }
}

/// Objects the JSON text of a rule-set may hold: every rule and its
/// `network_interface_address` map, and the root.
const MAX_JSON_OBJECTS: usize = 2 * MAX_RULES + 1;
/// Values: every entry, plus the fields of every rule.
const MAX_JSON_VALUES: usize = MAX_ENTRIES + 64 * MAX_RULES;

/// Counts objects and values outside strings before parsing: serde builds
/// every rule (about 600 bytes, from a 3-byte `{},`) and every string before
/// the budget can see them. A value follows `[`, `{` or `,`, so their count
/// bounds the values.
fn check_json_shape(bytes: &[u8]) -> Result<()> {
    let (mut objects, mut values) = (0usize, 0usize);
    let (mut in_string, mut escaped) = (false, false);
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                objects += 1;
                values += 1;
            }
            b'[' | b',' => values += 1,
            _ => {}
        }
    }
    if objects > MAX_JSON_OBJECTS || values > MAX_JSON_VALUES {
        return Err(Error::new(format!(
            "rule-set JSON holds more than {MAX_JSON_OBJECTS} objects or {MAX_JSON_VALUES} values"
        )));
    }
    Ok(())
}

fn spend(left: &mut usize, n: usize, max: usize, what: &str) -> Result<()> {
    *left = left
        .checked_sub(n)
        .ok_or_else(|| Error::new(format!("more than {max} {what} in one rule-set")))?;
    Ok(())
}

/// A compiled rule-set. Replace a loaded one with [`crate::Router::set_rule_set`].
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Box<[Matcher]>,
    entries: usize,
    client_only: Vec<&'static str>,
}

impl RuleSet {
    /// The empty set, standing in until the real one has loaded. It matches nothing.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles inline rules.
    ///
    /// # Errors
    /// A rule is invalid; the message names it.
    pub fn from_rules(rules: &[HeadlessRuleOptions]) -> Result<Self> {
        let mut client_only = Vec::new();
        let mut budget = Budget::new();
        let rules = rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                compile(r, 0, &mut client_only, &mut budget)
                    .map_err(|e| e.at(format_args!("rules[{i}]")))
            })
            .collect::<Result<_>>()?;
        Ok(Self::new(rules, budget.entries_spent(), client_only))
    }

    /// Parses a source-format (JSON) rule-set.
    ///
    /// # Errors
    /// Not valid JSON, an unsupported version, an invalid rule, or more
    /// than a rule-set may hold (see [`PlainRuleSet::from_json`]).
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        Self::from_rules(&PlainRuleSet::from_json(bytes)?.rules)
    }

    /// Parses a binary (`.srs`) rule-set, versions 1 to 5.
    ///
    /// # Errors
    /// Malformed, truncated or oversized data, or an invalid rule.
    pub fn from_binary(bytes: &[u8]) -> Result<Self> {
        let mut client_only = Vec::new();
        let (rules, entries) =
            srs::read(bytes, &mut client_only).map_err(|e| e.at("rule-set binary"))?;
        Ok(Self::new(rules, entries, client_only))
    }

    fn new(rules: Vec<Matcher>, entries: usize, mut client_only: Vec<&'static str>) -> Self {
        client_only.sort_unstable();
        client_only.dedup();
        Self {
            rules: rules.into_boxed_slice(),
            entries,
            client_only,
        }
    }

    /// Client-only fields the set uses (process, Wi-Fi...); rules depending on
    /// them never match here. Worth a warning when loading.
    #[must_use]
    pub fn client_only_fields(&self) -> &[&'static str] {
        &self.client_only
    }

    /// Top-level rules. Published sets are mostly one rule holding every entry.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// List entries in every rule (names, keywords, patterns, CIDRs, ports...)
    /// as the size limit counts them, client-only ones included: the same
    /// rules may count differently in source and binary form. What a set
    /// holds, where [`RuleSet::len`] says little.
    #[must_use]
    pub fn entries(&self) -> usize {
        self.entries
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Indexes of the top-level rules `md` matches, for `rule-set match`.
    #[must_use]
    pub fn matching_rules(&self, md: &Metadata<'_>) -> Vec<usize> {
        let cx = Cx {
            md,
            sets: &[],
            match_source: false,
        };
        (0..self.rules.len())
            .filter(|&i| self.rules[i].matches(&cx))
            .collect()
    }

    pub(crate) fn mergeable(&self) -> Option<&DefaultRule> {
        match &*self.rules {
            [only] => only.as_mergeable(),
            _ => None,
        }
    }

    pub(crate) fn matches(&self, cx: &Cx<'_>) -> bool {
        self.rules.iter().any(|r| r.matches(cx))
    }
}

fn compile(
    o: &HeadlessRuleOptions,
    depth: usize,
    client_only: &mut Vec<&'static str>,
    budget: &mut Budget,
) -> Result<Matcher> {
    if depth > MAX_DEPTH {
        return Err(Error::new("logical rules nested too deep"));
    }
    budget.rule()?;
    budget.entries(
        [
            o.network.len(),
            o.domain.len(),
            o.domain_suffix.len(),
            o.domain_keyword.len(),
            o.domain_regex.len(),
            o.source_ip_cidr.len(),
            o.ip_cidr.len(),
            o.source_port.len(),
            o.source_port_range.len(),
            o.port.len(),
            o.port_range.len(),
        ]
        .iter()
        .sum(),
    )?;
    let (client_entries, client_bytes) = o.client_only_entries();
    budget.entries(client_entries)?;
    budget.entry_bytes(
        [
            &o.network,
            &o.domain,
            &o.domain_suffix,
            &o.domain_keyword,
            &o.domain_regex,
            &o.source_port_range,
            &o.port_range,
        ]
        .into_iter()
        .flatten()
        .map(String::len)
        .sum::<usize>()
            + client_bytes,
    )?;
    if !o.domain_regex.is_empty() {
        budget.regex(&o.domain_regex)?;
    }
    let mut rule = DefaultRule {
        invert: o.invert,
        ..DefaultRule::default()
    };
    rule.apply_common(&Common {
        network: &o.network,
        domain: &o.domain,
        domain_suffix: &o.domain_suffix,
        domain_keyword: &o.domain_keyword,
        domain_regex: &o.domain_regex,
        source_ip_cidr: &o.source_ip_cidr,
        ip_cidr: &o.ip_cidr,
        source_port: &o.source_port,
        source_port_range: &o.source_port_range,
        port: &o.port,
        port_range: &o.port_range,
    })?;
    let device = o.client_only_fields();
    if !device.is_empty() {
        rule.never = true;
        client_only.extend(device);
    }
    match logical_mode(o.kind.as_deref(), o.mode.as_deref(), o.rules.len())? {
        None => {
            if rule.is_empty() {
                return Err(Error::new("missing conditions"));
            }
            Ok(Matcher::Default(rule))
        }
        Some(and) => {
            if !rule.is_empty() {
                return Err(Error::new(
                    "logical rules take conditions only in their sub-rules",
                ));
            }
            let rules = o
                .rules
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    compile(r, depth + 1, client_only, budget)
                        .map_err(|e| e.at(format_args!("rules[{i}]")))
                })
                .collect::<Result<_>>()?;
            Ok(Matcher::Logical(LogicalRule {
                and,
                rules,
                invert: o.invert,
            }))
        }
    }
}
