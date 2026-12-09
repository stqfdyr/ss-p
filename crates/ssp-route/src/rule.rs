//! Compiled rules and sing-box's matching semantics.
//!
//! A default rule sorts its conditions into four groups: source address,
//! source port, destination address (domain items, and `ip_cidr` /
//! `ip_is_private`) and destination port. Items inside a group are
//! alternatives; every group present must hold, as must the ungrouped items
//! (network, IP version, protocol). A `rule_set` condition merges the groups of a
//! single-rule set into the outer rule's groups, so an outer `domain` and a
//! set's `ip_cidr` are alternatives (sing-box `rule_item_rule_set.go`).
//! sing-box's deferred IP-CIDR state only serves DNS rules and is left out.

use std::{net::IpAddr, sync::Arc};

use crate::{
    Error, Metadata, Network, Protocol, Result, RuleSet,
    domain::{DomainItems, DomainSetBuilder, MAX_DOMAIN_LEN, compile_regex, keywords},
    error::quoted,
    ip::{IpSet, IpSetBuilder, is_public, parse_prefix},
    port::{PortSet, PortSetBuilder},
};

const SOURCE_ADDRESS: u8 = 1;
const SOURCE_PORT: u8 = 2;
const DESTINATION_ADDRESS: u8 = 4;
const DESTINATION_PORT: u8 = 8;

/// sing-box's third network; a server never routes ICMP.
const ICMP: u8 = 4;

/// Deepest nesting of logical rules accepted, in configs and rule-sets alike.
pub(crate) const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Groups {
    required: u8,
    satisfied: u8,
}

impl Groups {
    fn require(&mut self, group: u8, matches: impl FnOnce() -> bool) {
        self.required |= group;
        if self.satisfied & group == 0 && matches() {
            self.satisfied |= group;
        }
    }

    const fn done(self) -> bool {
        self.required & !self.satisfied == 0
    }

    const fn merge(self, other: Self) -> Self {
        Self {
            required: self.required | other.required,
            satisfied: self.satisfied | other.satisfied,
        }
    }
}

/// What a match is evaluated against.
pub(crate) struct Cx<'a> {
    pub(crate) md: &'a Metadata<'a>,
    pub(crate) sets: &'a [Arc<RuleSet>],
    /// Inside a `rule_set` with `rule_set_ip_cidr_match_source`: `ip_cidr`
    /// tests the source address and counts toward the source group.
    pub(crate) match_source: bool,
}

impl Cx<'_> {
    const fn nested(&self, match_source: bool) -> Cx<'_> {
        Cx {
            md: self.md,
            sets: self.sets,
            match_source,
        }
    }
}

/// `ip_cidr` and `ip_is_private` (or their `source_` forms).
#[derive(Debug, Default)]
pub(crate) struct IpItems {
    pub(crate) cidr: Option<IpSet>,
    pub(crate) private: bool,
}

impl IpItems {
    fn contains(&self, ip: IpAddr) -> bool {
        self.cidr.as_ref().is_some_and(|c| c.contains(ip)) || (self.private && !is_public(ip))
    }

    /// The destination IP; for a domain, any address a `resolve` found.
    fn destination(&self, md: &Metadata<'_>) -> bool {
        match md.destination_ip() {
            Some(ip) => self.contains(ip),
            None => md.resolved.iter().any(|&ip| self.contains(ip)),
        }
    }

    /// `ip_cidr` of a rule-set rule under `match_source`. Rule-set rules
    /// have no `ip_is_private` (sing-box would keep that on the destination).
    fn cidr_contains_source(&self, md: &Metadata<'_>) -> bool {
        debug_assert!(!self.private, "rule-set rules have no ip_is_private");
        self.cidr
            .as_ref()
            .is_some_and(|c| c.contains(md.source.ip()))
    }
}

#[derive(Debug)]
pub(crate) struct RuleSetRef {
    pub(crate) ids: Box<[usize]>,
    pub(crate) match_source: bool,
}

#[derive(Debug, Default)]
pub(crate) struct DefaultRule {
    /// Bits of [`Network::bit`] and [`ICMP`].
    pub(crate) networks: Option<u8>,
    /// `Some(true)` for `ip_version = 6`.
    pub(crate) ipv6: Option<bool>,
    pub(crate) protocols: Option<Box<[Protocol]>>,
    /// A condition on the client device (process, Wi-Fi...), which a server
    /// never satisfies.
    pub(crate) never: bool,
    pub(crate) source_address: Option<IpItems>,
    pub(crate) source_port: Option<PortSet>,
    pub(crate) domain: Option<DomainItems>,
    pub(crate) destination_ip: Option<IpItems>,
    pub(crate) destination_port: Option<PortSet>,
    pub(crate) rule_sets: Option<RuleSetRef>,
    pub(crate) invert: bool,
}

impl DefaultRule {
    pub(crate) const fn is_empty(&self) -> bool {
        self.networks.is_none()
            && self.ipv6.is_none()
            && self.protocols.is_none()
            && !self.never
            && self.source_address.is_none()
            && self.source_port.is_none()
            && self.domain.is_none()
            && self.destination_ip.is_none()
            && self.destination_port.is_none()
            && self.rule_sets.is_none()
    }

    fn ungrouped(&self, md: &Metadata<'_>) -> bool {
        !self.never
            && self.networks.is_none_or(|n| n & md.network.bit() != 0)
            && self
                .ipv6
                .is_none_or(|v6| md.destination_ip().is_some_and(|ip| ip.is_ipv6() == v6))
            && self
                .protocols
                .as_ref()
                .is_none_or(|p| md.protocol.is_some_and(|proto| p.contains(&proto)))
    }

    fn groups(&self, cx: &Cx<'_>) -> Groups {
        let md = cx.md;
        let mut groups = Groups::default();
        if let Some(items) = &self.source_address {
            groups.require(SOURCE_ADDRESS, || items.contains(md.source.ip()));
        }
        if let Some(items) = self.destination_ip.as_ref().filter(|_| cx.match_source) {
            groups.require(SOURCE_ADDRESS, || items.cidr_contains_source(md));
        }
        if let Some(ports) = &self.source_port {
            groups.require(SOURCE_PORT, || ports.contains(md.source.port()));
        }
        if let Some(items) = &self.domain {
            groups.require(DESTINATION_ADDRESS, || items.matches(md.domain()));
        }
        if let Some(items) = self.destination_ip.as_ref().filter(|_| !cx.match_source) {
            groups.require(DESTINATION_ADDRESS, || items.destination(md));
        }
        if let Some(ports) = &self.destination_port {
            groups.require(DESTINATION_PORT, || ports.contains(md.destination.port()));
        }
        groups
    }

    fn matches(&self, cx: &Cx<'_>) -> bool {
        if self.is_empty() {
            return true;
        }
        let matched = self.ungrouped(cx.md) && {
            let groups = self.groups(cx);
            match &self.rule_sets {
                Some(sets) => sets.matches(cx, groups),
                None => groups.done(),
            }
        };
        matched != self.invert
    }

    /// The one rule of a set whose groups can merge into an outer rule's.
    const fn mergeable(&self) -> bool {
        !self.invert && self.rule_sets.is_none()
    }
}

impl RuleSetRef {
    fn matches(&self, cx: &Cx<'_>, outer: Groups) -> bool {
        let nested = cx.nested(self.match_source);
        self.ids.iter().any(|&id| {
            let set = &cx.sets[id];
            match set.mergeable() {
                Some(branch) => {
                    branch.ungrouped(cx.md) && outer.merge(branch.groups(&nested)).done()
                }
                None => outer.done() && set.matches(&nested),
            }
        })
    }
}

#[derive(Debug)]
pub(crate) struct LogicalRule {
    pub(crate) and: bool,
    pub(crate) rules: Box<[Matcher]>,
    pub(crate) invert: bool,
}

// Matchers sit in boxed slices built once; boxing the large variant would
// add a pointer chase per rule on every match.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum Matcher {
    Default(DefaultRule),
    Logical(LogicalRule),
}

impl Matcher {
    pub(crate) fn matches(&self, cx: &Cx<'_>) -> bool {
        match self {
            Self::Default(rule) => rule.matches(cx),
            Self::Logical(rule) => {
                let matched = if rule.and {
                    rule.rules.iter().all(|r| r.matches(cx))
                } else {
                    rule.rules.iter().any(|r| r.matches(cx))
                };
                matched != rule.invert
            }
        }
    }

    pub(crate) const fn as_mergeable(&self) -> Option<&DefaultRule> {
        match self {
            Self::Default(rule) if rule.mergeable() => Some(rule),
            _ => None,
        }
    }
}

/// Condition fields shared by route rules and rule-set rules.
pub(crate) struct Common<'a> {
    pub(crate) network: &'a [String],
    pub(crate) domain: &'a [String],
    pub(crate) domain_suffix: &'a [String],
    pub(crate) domain_keyword: &'a [String],
    pub(crate) domain_regex: &'a [String],
    pub(crate) source_ip_cidr: &'a [String],
    pub(crate) ip_cidr: &'a [String],
    pub(crate) source_port: &'a [u16],
    pub(crate) source_port_range: &'a [String],
    pub(crate) port: &'a [u16],
    pub(crate) port_range: &'a [String],
}

impl DefaultRule {
    pub(crate) fn apply_common(&mut self, c: &Common<'_>) -> Result<()> {
        if !c.network.is_empty() {
            let mut bits = 0;
            for name in c.network {
                bits |= network_bit(name).ok_or_else(|| {
                    Error::new(format!("network {}: use tcp or udp", quoted(name)))
                })?;
            }
            self.networks = Some(bits);
        }
        if !c.domain.is_empty() || !c.domain_suffix.is_empty() {
            let mut set = DomainSetBuilder::with_capacity(c.domain.len() + c.domain_suffix.len());
            for d in c.domain {
                check_domain_entry(d).map_err(|e| e.at("domain"))?;
                set.add_domain(d).map_err(|e| e.at("domain"))?;
            }
            for d in c.domain_suffix {
                check_domain_entry(d).map_err(|e| e.at("domain_suffix"))?;
                set.add_suffix(d).map_err(|e| e.at("domain_suffix"))?;
            }
            self.domain.get_or_insert_with(DomainItems::default).set = Some(set.build());
        }
        if !c.domain_keyword.is_empty() {
            self.domain
                .get_or_insert_with(DomainItems::default)
                .keywords = keywords(c.domain_keyword.iter().map(String::as_str));
        }
        if !c.domain_regex.is_empty() {
            self.domain.get_or_insert_with(DomainItems::default).regex =
                Some(compile_regex(c.domain_regex)?);
        }
        if !c.source_ip_cidr.is_empty() {
            self.source_address
                .get_or_insert_with(IpItems::default)
                .cidr = Some(ip_set(c.source_ip_cidr).map_err(|e| e.at("source_ip_cidr"))?);
        }
        if !c.ip_cidr.is_empty() {
            self.destination_ip
                .get_or_insert_with(IpItems::default)
                .cidr = Some(ip_set(c.ip_cidr).map_err(|e| e.at("ip_cidr"))?);
        }
        if let Some(ports) =
            port_set(c.source_port, c.source_port_range).map_err(|e| e.at("source_port_range"))?
        {
            self.source_port = Some(ports);
        }
        if let Some(ports) = port_set(c.port, c.port_range).map_err(|e| e.at("port_range"))? {
            self.destination_port = Some(ports);
        }
        Ok(())
    }
}

/// An entry no name can match is a mistake; one with a control character
/// would also corrupt the markers of a binary rule-set's domain trie.
fn check_domain_entry(entry: &str) -> Result<()> {
    if entry.is_empty() {
        return Err(Error::new("empty item is not allowed"));
    }
    if entry.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::new(format!("{}: control character", quoted(entry))));
    }
    if entry.len() > MAX_DOMAIN_LEN {
        return Err(Error::new(format!(
            "{}: longer than {MAX_DOMAIN_LEN} bytes",
            quoted(entry)
        )));
    }
    Ok(())
}

pub(crate) fn network_bit(name: &str) -> Option<u8> {
    match name {
        "tcp" => Some(Network::Tcp.bit()),
        "udp" => Some(Network::Udp.bit()),
        "icmp" => Some(ICMP),
        _ => None,
    }
}

fn ip_set(prefixes: &[String]) -> Result<IpSet> {
    let mut builder = IpSetBuilder::default();
    for (i, text) in prefixes.iter().enumerate() {
        let (ip, bits) = parse_prefix(text).map_err(|e| e.at(i))?;
        builder.add_prefix(ip, bits)?;
    }
    Ok(builder.build())
}

pub(crate) fn port_set(ports: &[u16], ranges: &[impl AsRef<str>]) -> Result<Option<PortSet>> {
    if ports.is_empty() && ranges.is_empty() {
        return Ok(None);
    }
    let mut builder = PortSetBuilder::default();
    for &port in ports {
        builder.add(port);
    }
    for range in ranges {
        builder.add_range(range.as_ref())?;
    }
    Ok(Some(builder.build()))
}

/// Validates the `type`, `mode` and `rules` of a rule; `Some(and)` for a logical rule.
pub(crate) fn logical_mode(
    kind: Option<&str>,
    mode: Option<&str>,
    sub_rules: usize,
) -> Result<Option<bool>> {
    match kind {
        None | Some("" | "default") => {
            if mode.is_some() || sub_rules > 0 {
                return Err(Error::new("mode and rules belong to type = \"logical\""));
            }
            Ok(None)
        }
        Some("logical") => {
            let and = match mode {
                Some("and") => true,
                Some("or") => false,
                Some(other) => {
                    return Err(Error::new(format!(
                        "unknown logical mode {}",
                        quoted(other)
                    )));
                }
                None => return Err(Error::new("logical rule needs a mode (and, or)")),
            };
            if sub_rules == 0 {
                return Err(Error::new("logical rule has no rules"));
            }
            Ok(Some(and))
        }
        Some(other) => Err(Error::new(format!("unknown rule type {}", quoted(other)))),
    }
}
