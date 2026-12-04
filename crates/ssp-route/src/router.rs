//! The rule list: first match wins, non-final actions continue the search.

use std::sync::Arc;

use crate::{
    Action, Error, Metadata, Protocol, Result, RuleOptions, RuleSet, action,
    rule::{
        Common, Cx, DefaultRule, IpItems, LogicalRule, MAX_DEPTH, Matcher, RuleSetRef, logical_mode,
    },
};

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    action: Action,
}

/// Compiled route rules plus the rule-sets they reference. Cloning is cheap;
/// swap a rule-set by cloning and calling [`Router::set_rule_set`].
#[derive(Debug, Clone)]
pub struct Router {
    rules: Arc<[Rule]>,
    sets: Vec<Arc<RuleSet>>,
}

impl Default for Router {
    /// No rules and no rule-sets: everything goes to the final outbound.
    fn default() -> Self {
        Self {
            rules: Arc::new([]),
            sets: Vec::new(),
        }
    }
}

impl Router {
    /// Compiles `rules`. Rule-set references resolve against `rule_sets`
    /// (tags; every set starts empty until loaded) and route actions against
    /// `outbounds` (tags; actions carry the index).
    ///
    /// # Errors
    /// An invalid rule; the message starts with `rules[i]`.
    pub fn compile(rules: &[RuleOptions], rule_sets: &[&str], outbounds: &[&str]) -> Result<Self> {
        let rules = rules
            .iter()
            .enumerate()
            .map(|(i, o)| {
                let compile = || -> Result<Rule> {
                    let matcher = compile_matcher(o, rule_sets, 0)?;
                    let action = action::compile(o, outbounds)?;
                    Ok(Rule { matcher, action })
                };
                compile().map_err(|e| e.at(format_args!("rules[{i}]")))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            rules: rules.into(),
            sets: rule_sets
                .iter()
                .map(|_| Arc::new(RuleSet::empty()))
                .collect(),
        })
    }

    /// Installs a loaded rule-set at the index of its tag in the list given to [`Router::compile`].
    ///
    /// # Panics
    /// `index` is out of range.
    pub fn set_rule_set(&mut self, index: usize, set: Arc<RuleSet>) {
        self.sets[index] = set;
    }

    /// The rule-sets, by index; empty sets for those not loaded.
    #[must_use]
    pub fn rule_sets(&self) -> &[Arc<RuleSet>] {
        &self.sets
    }

    /// The first rule at or after `from` that matches, with its index. After
    /// a non-final action the caller updates `md` (resolved addresses,
    /// sniffed domain and protocol) and continues from `index + 1`; `None`
    /// means the final outbound.
    #[must_use]
    pub fn first_match(&self, from: usize, md: &Metadata<'_>) -> Option<(usize, &Action)> {
        let cx = Cx {
            md,
            sets: &self.sets,
            match_source: false,
        };
        self.rules
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, rule)| rule.matcher.matches(&cx))
            .map(|(i, rule)| (i, &rule.action))
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// How long to wait for the client's first bytes before matching, if
    /// any rule sniffs: the longest sniff timeout, `default` where unset.
    #[must_use]
    pub fn sniff_timeout(&self, default: std::time::Duration) -> Option<std::time::Duration> {
        self.rules
            .iter()
            .filter_map(|rule| match &rule.action {
                Action::Sniff(s) => Some(s.timeout.unwrap_or(default)),
                _ => None,
            })
            .max()
    }

    /// Whether any rule tests destination IP addresses, so a domain
    /// destination is worth resolving before matching.
    #[must_use]
    pub fn uses_destination_ip(&self) -> bool {
        let mut found = false;
        for rule in self.rules.iter() {
            rule.matcher
                .visit(&mut |r: &DefaultRule| found |= r.destination_ip.is_some());
        }
        found
    }
}

fn compile_matcher(o: &RuleOptions, rule_sets: &[&str], depth: usize) -> Result<Matcher> {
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
    match o.ip_version {
        None | Some(0) => {}
        Some(4) => rule.ipv6 = Some(false),
        Some(6) => rule.ipv6 = Some(true),
        Some(v) => return Err(Error::new(format!("ip_version {v}: use 4 or 6"))),
    }
    if !o.protocol.is_empty() {
        rule.protocols = Some(
            o.protocol
                .iter()
                .map(|p| {
                    Protocol::from_name(p)
                        .ok_or_else(|| Error::new(format!("unknown protocol {p:?}")))
                })
                .collect::<Result<_>>()?,
        );
    }
    if o.source_ip_is_private {
        rule.source_address
            .get_or_insert_with(IpItems::default)
            .private = true;
    }
    if o.ip_is_private {
        rule.destination_ip
            .get_or_insert_with(IpItems::default)
            .private = true;
    }
    if !o.rule_set.is_empty() {
        let ids = o
            .rule_set
            .iter()
            .map(|tag| {
                rule_sets
                    .iter()
                    .position(|t| t == tag)
                    .ok_or_else(|| Error::new(format!("rule-set {tag:?} not found")))
            })
            .collect::<Result<_>>()?;
        rule.rule_sets = Some(RuleSetRef {
            ids,
            match_source: o.rule_set_ip_cidr_match_source,
        });
    } else if o.rule_set_ip_cidr_match_source {
        return Err(Error::new("rule_set_ip_cidr_match_source needs rule_set"));
    }
    match logical_mode(o.kind.as_deref(), o.mode.as_deref(), o.rules.len())? {
        // A route rule without conditions matches everything (sing-box counts
        // the action as content, so `{ action = "sniff" }` is valid).
        None => Ok(Matcher::Default(rule)),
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
                .map(|(i, sub)| {
                    action::check_no_action(sub)
                        .and_then(|()| compile_matcher(sub, rule_sets, depth + 1))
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
