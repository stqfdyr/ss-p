//! Applying the route rules to a TCP connection or a UDP destination, and
//! the private-address guard every dial goes through.

use std::{
    cell::RefCell,
    collections::VecDeque,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use ssp_route::{
    Action, Destination, Host, MAX_DOMAIN_LEN, Metadata, Network, Protocol, RejectMethod, Resolve,
    RouteOptions, Router, Sniff, Sniffer, Strategy, normalize_domain, server_speaks_first,
};
use tokio::time::{Instant, timeout};

use crate::{
    config::{OUTBOUND_BLOCK, OUTBOUNDS},
    dial::families,
    dns::{Addrs, LookupError},
    server::Live,
    target::{Target, unmap},
};

/// sing-box's flood guard: more than this many rejections by one rule within
/// `FLOOD_WINDOW` turn `reject` into `drop` (unless `no_drop`).
const FLOOD_LIMIT: usize = 50;
const FLOOD_WINDOW: Duration = Duration::from_secs(30);
/// sing-box's default wait for the first bytes to sniff.
pub(crate) const SNIFF_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Debug)]
pub(crate) enum Verdict {
    Direct(Plan),
    Block,
    Reject(RejectMethod),
    /// A `resolve` rule failed: the destination is unusable.
    Unresolved(LookupError),
}

impl Verdict {
    /// The `action` access records report.
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Direct(_) => "direct",
            Self::Block => "block",
            Self::Reject(RejectMethod::Default) => "reject",
            Self::Reject(RejectMethod::Drop) => "drop",
            Self::Unresolved(_) => "unresolved",
        }
    }
}

/// What the rules made of one destination, and what decided it.
#[derive(Debug)]
pub(crate) struct Decision {
    pub(crate) verdict: Verdict,
    pub(crate) rule: Decider,
    pub(crate) sniffed: Option<Sniffed>,
}

/// The rule whose action ended a decision: an index into `route.rules`, or
/// `final`, as `ssp route trace` numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Decider(pub(crate) Option<usize>);

impl fmt::Display for Decider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(index) => index.fmt(f),
            None => f.write_str("final"),
        }
    }
}

/// What a decision reports in an access record: the rule and its action,
/// with the protocol and host a sniff found.
#[derive(Debug, Clone)]
pub(crate) struct Decided {
    pub(crate) rule: Decider,
    pub(crate) action: &'static str,
    pub(crate) sniffed: Option<Sniffed>,
}

impl Decided {
    pub(crate) fn protocol(&self) -> Option<&'static str> {
        self.sniffed.as_ref().map(|(p, _)| p.name())
    }

    pub(crate) fn host(&self) -> Option<&str> {
        self.sniffed.as_ref().and_then(|(_, h)| h.as_deref())
    }
}

impl Decision {
    /// The verdict, and what an access record reports about it.
    pub(crate) fn split(self) -> (Verdict, Decided) {
        let decided = Decided {
            rule: self.rule,
            action: self.verdict.name(),
            sniffed: self.sniffed,
        };
        (self.verdict, decided)
    }
}

/// How to reach the destination.
#[derive(Debug)]
pub(crate) struct Plan {
    /// After `override_address` / `override_port`.
    pub(crate) target: Target,
    /// Addresses a `resolve` rule found for a domain target; dial these
    /// instead of resolving again, so rules and dial see the same addresses.
    pub(crate) resolved: Option<Addrs>,
    pub(crate) strategy: Strategy,
    pub(crate) fallback_delay: Option<Duration>,
    pub(crate) udp_timeout: Option<Duration>,
}

/// Per-rule rejection timestamps for the flood guard. Only the latest
/// `FLOOD_LIMIT + 1` are kept: more than `FLOOD_LIMIT` within the window
/// is the same as the oldest of those being within it.
#[derive(Debug, Default)]
pub(crate) struct FloodGuard(RefCell<Vec<(usize, VecDeque<Instant>)>>);

impl FloodGuard {
    /// Whether one more rejection by `rule` now would be a flood, without
    /// counting it: a trace must not change what the server does.
    fn would_flood(&self, rule: usize, now: Instant) -> bool {
        let all = self.0.borrow();
        let Some((_, times)) = all.iter().find(|(r, _)| *r == rule) else {
            return false;
        };
        // After recording `now`, the oldest kept would be this one.
        times.len() >= FLOOD_LIMIT
            && now.duration_since(times[times.len() - FLOOD_LIMIT]) <= FLOOD_WINDOW
    }

    fn flooded(&self, rule: usize, now: Instant) -> bool {
        let mut all = self.0.borrow_mut();
        let i = if let Some(i) = all.iter().position(|(r, _)| *r == rule) {
            i
        } else {
            all.push((rule, VecDeque::new()));
            all.len() - 1
        };
        let times = &mut all[i].1;
        if times.len() > FLOOD_LIMIT {
            times.pop_front();
        }
        times.push_back(now);
        times
            .front()
            .is_some_and(|t| times.len() > FLOOD_LIMIT && now.duration_since(*t) <= FLOOD_WINDOW)
    }
}

/// A protocol found by sniffing, with the lowercase host it names.
pub(crate) type Sniffed = (Protocol, Option<Box<str>>);

/// Runs the rules for one destination. `sniff` carries out a `sniff` rule on
/// the client's first data; it runs only when such a rule is reached, and
/// only until it finds something; its error ends the decision. Route
/// options apply as soon as their rule matches, as in sing-box: later rules
/// see the overridden destination.
pub(crate) async fn decide<E>(
    live: &Live,
    network: Network,
    source: SocketAddr,
    target: &Target,
    mut sniff: impl AsyncFnMut(&Sniff) -> Result<Option<Sniffed>, E>,
    mut trace: Option<&mut Vec<String>>,
) -> Result<Decision, E> {
    let route = &live.config.route;
    let router = live.router();
    let mut target = target.clone();
    let mut options = RouteOptions::default();
    let mut resolved: Option<Addrs> = None;
    let mut strategy = live.config.dns.strategy.0;
    let mut sniffed: Option<Sniffed> = None;
    let mut from = 0;
    let (verdict, rule) = 'decided: {
        let (outbound, rule) = loop {
            let Some((index, action)) = match_rule(
                &router,
                from,
                network,
                source,
                &target,
                sniffed.as_ref(),
                resolved.as_ref(),
            ) else {
                note(&mut trace, || {
                    format!("final: {}", OUTBOUNDS[route.final_outbound])
                });
                break (route.final_outbound, None);
            };
            note(&mut trace, || {
                format!("rules[{index}] {}", describe(action))
            });
            from = index + 1;
            match action {
                Action::Route {
                    outbound,
                    options: o,
                } => {
                    apply(o, &mut target, &mut resolved, &mut options);
                    break (*outbound, Some(index));
                }
                Action::RouteOptions(o) => apply(o, &mut target, &mut resolved, &mut options),
                Action::Reject(r) => {
                    let method = reject_method(live, index, *r, &mut trace);
                    break 'decided (Verdict::Reject(method), Some(index));
                }
                Action::Resolve(r) => {
                    if let Target::Domain(host, _) = &target {
                        strategy = r.strategy;
                        // Strip final dots as `normalize_domain` does; the
                        // resolver lowercases internally, avoiding an owned copy.
                        let name = match host.trim_end_matches('.') {
                            "" => host.as_ref(),
                            trimmed => trimmed,
                        };
                        match resolve(live, name, r).await {
                            Ok(addrs) => {
                                note(&mut trace, || format!("  resolved: {addrs:?}"));
                                resolved = Some(addrs);
                            }
                            Err(e) => break 'decided (Verdict::Unresolved(e), Some(index)),
                        }
                    } else {
                        note(&mut trace, || {
                            "  not a domain: nothing to resolve".to_owned()
                        });
                    }
                }
                Action::Sniff(s) => {
                    if sniffed.is_some() {
                        note(&mut trace, || "  already sniffed".to_owned());
                    } else if network == Network::Tcp && server_speaks_first(target.port()) {
                        note(&mut trace, || {
                            "  not sniffed: the server speaks first on this port".to_owned()
                        });
                    } else {
                        sniffed = sniff(s).await?;
                        note(&mut trace, || describe_sniffed(sniffed.as_ref()));
                    }
                }
            }
        };
        if outbound == OUTBOUND_BLOCK {
            break 'decided (Verdict::Block, rule);
        }
        let plan = Plan {
            target,
            resolved,
            strategy,
            fallback_delay: options.fallback_delay,
            udp_timeout: options.udp_timeout,
        };
        (Verdict::Direct(plan), rule)
    };
    Ok(Decision {
        verdict,
        rule: Decider(rule),
        sniffed,
    })
}

/// Evaluates rules synchronously so the domain normalization buffer stays on the
/// call stack instead of inside `decide`'s async state machine.
fn match_rule<'a>(
    router: &'a Router,
    from: usize,
    network: Network,
    source: SocketAddr,
    target: &Target,
    sniffed: Option<&Sniffed>,
    resolved: Option<&Addrs>,
) -> Option<(usize, &'a Action)> {
    let mut buf = [0u8; MAX_DOMAIN_LEN];
    let destination = match target {
        Target::Ip(addr) => Destination::Ip(*addr),
        Target::Domain(host, port) => {
            Destination::Domain(normalize_domain(host, &mut buf).unwrap_or(host), *port)
        }
    };
    let md = Metadata {
        network,
        source: unmap(source),
        destination,
        sniffed_domain: sniffed.and_then(|(_, d)| d.as_deref()),
        protocol: sniffed.map(|(p, _)| *p),
        resolved: resolved.map_or(&[], AsRef::as_ref),
    };
    router.first_match(from, &md)
}

/// Applies a matched rule's route options: the overrides to the target at
/// once (a new address drops what a `resolve` found for the old one), the
/// rest kept for the dial, later rules overriding earlier ones.
fn apply(
    o: &RouteOptions,
    target: &mut Target,
    resolved: &mut Option<Addrs>,
    options: &mut RouteOptions,
) {
    if let Some(host) = &o.override_address {
        let port = target.port();
        *target = match host {
            Host::Ip(ip) => Target::Ip(SocketAddr::new(*ip, port)),
            Host::Domain(d) => Target::Domain(d.clone(), port),
        };
        *resolved = None;
    }
    if let Some(port) = o.override_port {
        target.set_port(port);
    }
    options.merge(o);
}

/// A default rejection becomes a drop while the rule is flooded, unless
/// the rule says `no_drop`.
fn reject_method(
    live: &Live,
    index: usize,
    r: ssp_route::Reject,
    trace: &mut Option<&mut Vec<String>>,
) -> RejectMethod {
    let method = degrade(r, || {
        if trace.is_some() {
            live.flood.would_flood(index, Instant::now())
        } else {
            live.flood.flooded(index, Instant::now())
        }
    });
    if method != r.method {
        note(trace, || "  flood guard: drop instead".to_owned());
    }
    method
}

/// The method a rejection uses; the flood guard is consulted, and counts,
/// only for a default rejection without `no_drop`.
fn degrade(r: ssp_route::Reject, flooded: impl FnOnce() -> bool) -> RejectMethod {
    if r.method == RejectMethod::Default && !r.no_drop && flooded() {
        RejectMethod::Drop
    } else {
        r.method
    }
}

/// Adds a line to a trace, building it only when tracing.
fn note(trace: &mut Option<&mut Vec<String>>, line: impl FnOnce() -> String) {
    if let Some(trace) = trace {
        trace.push(line());
    }
}

/// What a sniff found, as `ssp route trace` shows it.
fn describe_sniffed(sniffed: Option<&Sniffed>) -> String {
    match sniffed {
        Some((p, Some(d))) => format!("  sniffed: {} {d}", p.name()),
        Some((p, None)) => format!("  sniffed: {}, no domain", p.name()),
        None => "  sniffed: nothing".to_owned(),
    }
}

/// An action as `ssp route trace` shows it.
fn describe(action: &Action) -> String {
    let options = |o: &RouteOptions| {
        let mut parts = Vec::new();
        if let Some(host) = &o.override_address {
            parts.push(match host {
                Host::Ip(ip) => format!("override_address={ip}"),
                Host::Domain(d) => format!("override_address={d}"),
            });
        }
        if let Some(port) = o.override_port {
            parts.push(format!("override_port={port}"));
        }
        if let Some(d) = o.fallback_delay {
            parts.push(format!("fallback_delay={d:?}"));
        }
        if let Some(d) = o.udp_timeout {
            parts.push(format!("udp_timeout={d:?}"));
        }
        parts.iter().fold(String::new(), |mut out, p| {
            out.push(' ');
            out.push_str(p);
            out
        })
    };
    match action {
        Action::Route {
            outbound,
            options: o,
        } => format!("route {}{}", OUTBOUNDS[*outbound], options(o)),
        Action::RouteOptions(o) => format!("route-options{}", options(o)),
        Action::Reject(r) => format!(
            "reject {}{}",
            match r.method {
                RejectMethod::Default => "default",
                RejectMethod::Drop => "drop",
            },
            if r.no_drop { " no_drop" } else { "" }
        ),
        Action::Resolve(r) => format!("resolve {}", strategy_name(r.strategy)),
        Action::Sniff(s) if s.sniffers.is_empty() => "sniff".to_owned(),
        Action::Sniff(s) => {
            let names: Vec<&str> = s
                .sniffers
                .iter()
                .map(|s| match s {
                    Sniffer::Tls => "tls",
                    Sniffer::Http => "http",
                    Sniffer::Quic => "quic",
                })
                .collect();
            format!("sniff {}", names.join(","))
        }
    }
}

/// The configuration's name for a strategy.
pub(crate) const fn strategy_name(strategy: Strategy) -> &'static str {
    match strategy {
        Strategy::AsIs => "as_is",
        Strategy::PreferIpv4 => "prefer_ipv4",
        Strategy::PreferIpv6 => "prefer_ipv6",
        Strategy::Ipv4Only => "ipv4_only",
        Strategy::Ipv6Only => "ipv6_only",
    }
}

/// Both families the strategy allows, preferred first, as one list.
async fn resolve(live: &Live, name: &str, r: &Resolve) -> Result<Addrs, LookupError> {
    let (first, second) = families(r.strategy);
    let resolver = &live.resolver;
    let limit = r.timeout.unwrap_or(live.config.dns.timeout.get());
    let lookups = async {
        match second {
            None => resolver.lookup(name, first).await,
            Some(second) => {
                let (a, b) =
                    tokio::join!(resolver.lookup(name, first), resolver.lookup(name, second));
                match (a, b) {
                    (Ok(a), Ok(b)) => Ok(a.iter().chain(b.iter()).copied().collect()),
                    (Ok(x), Err(_)) | (Err(_), Ok(x)) => Ok(x),
                    (Err(e), Err(_)) => Err(e),
                }
            }
        }
    };
    timeout(limit, lookups)
        .await
        .unwrap_or(Err(LookupError::Timeout))
}

/// Whether `block_private` refuses this address: every block the IANA
/// special-purpose registries (RFC 6890) mark not globally reachable, as of
/// December 2026, plus multicast, the deprecated site-local `fec0::/10`
/// (RFC 3879) that old stacks still route internally, and IPv6 outside
/// global unicast `2000::/3`, as 240.0.0.0/4 for IPv4. Forms that carry an
/// IPv4 address (IPv4-mapped, NAT64 `64:ff9b::/96`, 6to4) are judged by it,
/// since a host with such a tunnel delivers to that address; Teredo by both
/// of its own, since bubbles go to the server and data to the client.
#[must_use]
pub fn is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6.segments()),
    }
}

#[expect(
    clippy::unnested_or_patterns,
    reason = "one registry block per pattern, so each is named and checkable"
)]
fn forbidden_v4(ip: Ipv4Addr) -> bool {
    match ip.octets() {
        // PCP and TURN anycast: the reachable exceptions in 192.0.0.0/24.
        [192, 0, 0, 9 | 10] => false,
        // This network, private use, loopback.
        [0 | 10 | 127, ..]
        // Shared address space (carrier-grade NAT), link local, private use.
        | [100, 64..=127, ..]
        | [169, 254, ..]
        | [172, 16..=31, ..]
        // IETF protocol assignments, TEST-NET-1, 6a44 relay anycast, private use.
        | [192, 0, 0 | 2, _]
        | [192, 88, 99, 2]
        | [192, 168, ..]
        // Benchmarking, TEST-NET-2, TEST-NET-3.
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _]
        // Multicast, reserved, limited broadcast.
        | [224..=255, ..] => true,
        _ => false,
    }
}

#[expect(
    clippy::unnested_or_patterns,
    reason = "one registry block per pattern, so each is named and checkable"
)]
fn forbidden_v6(s: [u16; 8]) -> bool {
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from(u32::from(hi) << 16 | u32::from(lo));
    match s {
        // IPv4-mapped; NAT64 well-known prefix (RFC 6052); 6to4 (RFC 3056),
        // where the IPv4 address follows the prefix.
        [0, 0, 0, 0, 0, 0xffff, hi, lo]
        | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo]
        | [0x2002, hi, lo, ..] => forbidden_v4(v4(hi, lo)),
        // Teredo (RFC 4380): the server's address, then the client's inverted.
        [0x2001, 0, shi, slo, _, _, chi, clo] => {
            forbidden_v4(v4(shi, slo)) || forbidden_v4(v4(!chi, !clo))
        }
        // The reachable exceptions in 2001::/23: PCP, TURN and DNS-SD SRP
        // anycast, AMT, AS112, ORCHIDv2, drone entity tags.
        [0x2001, 1, 0, 0, 0, 0, 0, 1..=3]
        | [0x2001, 3, ..]
        | [0x2001, 4, 0x112, ..]
        | [0x2001, 0x20..=0x3f, ..] => false,
        // Unspecified, loopback, the deprecated IPv4-compatible form.
        [0, 0, 0, 0, 0, 0, ..]
        // Local-use NAT64 (RFC 8215), whose layout varies by site so the
        // embedded address is unknown; discard-only and dummy prefixes.
        | [0x64, 0xff9b, 1, ..]
        | [0x100, 0, 0, 0 | 1, ..]
        // IETF protocol assignments, benchmarking 2001:2::/48 among them.
        | [0x2001, 0..=0x1ff, ..]
        // Documentation, twice; SRv6 segment identifiers.
        | [0x2001, 0xdb8, ..]
        | [0x3fff, 0..=0xfff, ..]
        | [0x5f00, ..]
        // Unique local, link local, site local, multicast.
        | [0xfc00..=0xfdff, ..]
        | [0xfe80..=0xffff, ..]
        // Outside global unicast (RFC 4291): unallocated or reserved.
        | [0..=0x1fff | 0x4000..=0xffff, ..] => true,
        _ => false,
    }
}

/// Drops forbidden addresses when the guard is on; an empty result is an error.
pub(crate) fn guard(block_private: bool, addrs: Addrs) -> Result<Addrs, LookupError> {
    if !block_private || !addrs.iter().any(|ip| is_forbidden(*ip)) {
        return Ok(addrs);
    }
    let kept: Addrs = addrs
        .iter()
        .copied()
        .filter(|ip| !is_forbidden(*ip))
        .collect();
    if kept.is_empty() {
        Err(LookupError::Forbidden)
    } else {
        Ok(kept)
    }
}

/// Whether a sniff rule with these sniffers would recognize `protocol`.
pub(crate) fn sniffs(sniffers: &[Sniffer], protocol: Protocol) -> bool {
    let sniffer = match protocol {
        Protocol::Tls => Sniffer::Tls,
        Protocol::Http => Sniffer::Http,
        Protocol::Quic => Sniffer::Quic,
        _ => return false,
    };
    sniffers.is_empty() || sniffers.contains(&sniffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_destinations_are_forbidden() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.1",
            "192.0.0.170",
            "192.0.2.1",
            "192.88.99.2",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::",
            "::1",
            "::127.0.0.1",
            "fe80::1",
            "fec0::1",
            "fd00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "64:ff9b:1::808:808",
            "64:ff9b:1:1::808:808",
            "100::1",
            "100:0:0:1::1",
            "2001:2::1",
            "2001:10::1",
            "2001:1ff::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            // Outside 2000::/3.
            "1::1",
            "100:0:0:2::1",
            "200::1",
            "4000::1",
            "e000::1",
            // 6to4 around 10.0.0.1 and 192.168.1.1.
            "2002:a00:1::1",
            "2002:c0a8:101::1",
            // Teredo: server 10.0.0.1; client 192.168.1.1 (inverted).
            "2001:0:a00:1::3f57:fefe",
            "2001:0:4136:e378:8000:63bf:3f57:fefe",
            // Teredo client 192.0.0.1: both halves inverted, not one.
            "2001:0:4136:e378:8000:63bf:3fff:fffe",
        ] {
            assert!(is_forbidden(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "1.1.1.1",
            "100.128.0.1",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.1",
            "192.88.99.1",
            "198.17.255.255",
            "198.20.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2001:1::1",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:3f::1",
            "2001:200::1",
            "2001:db9::1",
            "3fff:1000::1",
            "2000::1",
            "3fff:ffff::1",
            // 6to4 around 8.8.8.8; Teredo between two public addresses.
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
        ] {
            assert!(!is_forbidden(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn guard_keeps_public_addresses() {
        let mixed: Addrs = ["10.0.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()].into();
        assert_eq!(
            &*guard(true, mixed.clone()).unwrap(),
            &["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(guard(false, mixed.clone()).unwrap().len(), 2);
        let private: Addrs = ["10.0.0.1".parse().unwrap()].into();
        assert_eq!(guard(true, private).unwrap_err(), LookupError::Forbidden);
    }

    #[test]
    fn flood_guard_trips_after_the_limit() {
        let guard = FloodGuard::default();
        let t0 = Instant::now();
        for _ in 0..FLOOD_LIMIT {
            assert!(!guard.flooded(3, t0));
        }
        assert!(guard.flooded(3, t0));
        assert!(!guard.flooded(4, t0));
        assert!(!guard.flooded(3, t0 + FLOOD_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn a_peek_predicts_the_next_count_and_counts_nothing() {
        let limit = u32::try_from(FLOOD_LIMIT).unwrap();
        let t0 = Instant::now();
        // Dense, at exactly the flood rate (the window's end included), and sparse.
        for step in [
            Duration::ZERO,
            FLOOD_WINDOW / limit,
            FLOOD_WINDOW / limit * 2,
        ] {
            let guard = FloodGuard::default();
            let mut floods = 0;
            for i in 0..3 * limit {
                let at = t0 + step * i;
                let predicted = guard.would_flood(2, at);
                assert_eq!(guard.would_flood(2, at), predicted);
                assert_eq!(guard.flooded(2, at), predicted, "{step:?} {i}");
                floods += u32::from(predicted);
            }
            assert_eq!(floods > 0, step < FLOOD_WINDOW / limit * 2, "{step:?}");
        }
    }

    #[test]
    fn the_window_includes_its_end() {
        let guard = FloodGuard::default();
        let t0 = Instant::now();
        for _ in 0..FLOOD_LIMIT {
            guard.flooded(1, t0);
        }
        assert!(guard.flooded(1, t0 + FLOOD_WINDOW));
        let guard = FloodGuard::default();
        for _ in 0..FLOOD_LIMIT {
            guard.flooded(1, t0);
        }
        assert!(!guard.flooded(1, t0 + FLOOD_WINDOW + Duration::from_nanos(1)));
    }

    #[test]
    fn only_default_rejections_degrade() {
        use ssp_route::Reject;
        let reject = |method, no_drop| Reject { method, no_drop };
        let asked = std::cell::Cell::new(0);
        let flooded = || {
            asked.set(asked.get() + 1);
            true
        };
        assert_eq!(
            degrade(reject(RejectMethod::Default, false), flooded),
            RejectMethod::Drop
        );
        assert_eq!(
            degrade(reject(RejectMethod::Default, true), flooded),
            RejectMethod::Default
        );
        assert_eq!(
            degrade(reject(RejectMethod::Drop, false), flooded),
            RejectMethod::Drop
        );
        assert_eq!(
            degrade(reject(RejectMethod::Default, false), || false),
            RejectMethod::Default
        );
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn flood_guard_stays_tripped_while_the_flood_lasts() {
        // One rejection a quarter second: 120 per window, as sing-box counts.
        let guard = FloodGuard::default();
        let t0 = Instant::now();
        let at = |i: u32| t0 + Duration::from_millis(250) * i;
        let tripped: Vec<u32> = (0..400).filter(|&i| guard.flooded(0, at(i))).collect();
        assert_eq!(tripped, (50..400).collect::<Vec<_>>());
        // It clears once fewer than the limit fall in the window again.
        let later = at(400) + FLOOD_WINDOW;
        assert!(!guard.flooded(0, later));
        assert!(guard.0.borrow()[0].1.len() <= FLOOD_LIMIT + 1);
    }

    #[test]
    fn flood_guard_outlasts_a_burst_leaving_the_window() {
        // A burst trips the guard; a steady flood after it keeps it tripped
        // when the burst leaves the window together.
        let guard = FloodGuard::default();
        let t0 = Instant::now();
        let burst: Vec<bool> = (0..=FLOOD_LIMIT).map(|_| guard.flooded(0, t0)).collect();
        assert_eq!(burst.iter().filter(|&&f| f).count(), 1);
        let at = |i: u32| t0 + Duration::from_millis(250) * i;
        let let_through: Vec<u32> = (1..400).filter(|&i| !guard.flooded(0, at(i))).collect();
        assert_eq!(let_through, Vec::<u32>::new());
    }
}
