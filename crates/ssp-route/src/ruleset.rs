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
    /// Not valid JSON, or an unsupported version.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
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
    /// A rule that does not compile, or an item newer than the version.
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

/// A compiled rule-set. Replace a loaded one with [`crate::Router::set_rule_set`].
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Box<[Matcher]>,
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
        let rules = rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                compile(r, 0, &mut client_only).map_err(|e| e.at(format_args!("rules[{i}]")))
            })
            .collect::<Result<_>>()?;
        Ok(Self::new(rules, client_only))
    }

    /// Parses a source-format (JSON) rule-set.
    ///
    /// # Errors
    /// Not valid JSON, an unsupported version, or an invalid rule.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        Self::from_rules(&PlainRuleSet::from_json(bytes)?.rules)
    }

    /// Parses a binary (`.srs`) rule-set, versions 1 to 5.
    ///
    /// # Errors
    /// Malformed, truncated or oversized data, or an invalid rule.
    pub fn from_binary(bytes: &[u8]) -> Result<Self> {
        let mut client_only = Vec::new();
        let rules = srs::read(bytes, &mut client_only).map_err(|e| e.at("rule-set binary"))?;
        Ok(Self::new(rules, client_only))
    }

    fn new(rules: Vec<Matcher>, mut client_only: Vec<&'static str>) -> Self {
        client_only.sort_unstable();
        client_only.dedup();
        Self {
            rules: rules.into_boxed_slice(),
            client_only,
        }
    }

    /// Client-only fields the set uses (process, Wi-Fi...); rules depending on
    /// them never match here. Worth a warning when loading.
    #[must_use]
    pub fn client_only_fields(&self) -> &[&'static str] {
        &self.client_only
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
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
) -> Result<Matcher> {
    if depth > MAX_DEPTH {
        return Err(Error::new("logical rules nested too deep"));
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
                    compile(r, depth + 1, client_only).map_err(|e| e.at(format_args!("rules[{i}]")))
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
