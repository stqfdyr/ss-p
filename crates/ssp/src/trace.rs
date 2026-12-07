//! `ssp route trace`: the rules one destination goes through, step by
//! step, as the server would apply them. Nothing is sniffed from real
//! traffic: the protocol and domain a sniff would find are given.
//!
//! Offline ([`trace`]), rule sets are those on disk (remote ones as last
//! downloaded), lookups go to the configured DNS servers, and whether UDP
//! can reach IPv6 is probed in this process. Inside the running server
//! ([`trace_live`]), the rules, rule-sets and resolver in force are used;
//! lookups fill its cache, and the flood guard is consulted but not counted.

use std::{
    convert::Infallible,
    fmt,
    net::{IpAddr, SocketAddr},
    rc::Rc,
};

use serde::{Deserialize, Serialize};

use ssp_dns::Family;
use ssp_route::{Network, Protocol, RejectMethod, dns_name};

use crate::{
    config::Config,
    dial::{families, is_of},
    dns::Resolver,
    route::{self, Plan, Sniffed, Verdict, guard, is_forbidden},
    server::{Live, dns_servers},
    target::{Target, unmap},
    udp::{self, Skipped},
};

/// What to trace.
#[derive(Debug, Clone)]
pub struct TraceArgs {
    pub network: Network,
    /// Client address rules on `source_*` see; `0.0.0.0:0` when unset.
    pub source: Option<SocketAddr>,
    /// What a sniff finds: `tls`, `http` or `quic`, optionally with
    /// `:domain`. Unset: sniffing finds nothing.
    pub sniff: Option<String>,
    /// `ip:port`, `[ipv6]:port` or `domain:port`.
    pub target: String,
}

/// Where a destination ends up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Direct,
    Block,
    Reject,
    /// A `resolve` rule found no address.
    Unreachable,
}

/// One destination's way through the rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trace {
    /// Each rule visited and what it did, in order.
    pub steps: Vec<String>,
    pub outcome: Outcome,
    /// The outcome with its detail: `direct to 192.0.2.1:443`, `reject (reset)`.
    pub verdict: String,
    /// Direct only: what was looked up or passed over, then the addresses
    /// dialled or sent to.
    pub plan: Vec<String>,
}

impl fmt::Display for Trace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for step in &self.steps {
            writeln!(f, "{step}")?;
        }
        writeln!(f, "=> {}", self.verdict)?;
        for line in &self.plan {
            writeln!(f, "   {line}")?;
        }
        Ok(())
    }
}

/// Runs the rules of `config` for one destination and describes each step.
/// Must run inside a `tokio::task::LocalSet`: `resolve` rules and the
/// final dial plan query the configured DNS servers.
///
/// # Errors
/// The arguments are malformed or no DNS server is known.
pub async fn trace(config: Config, args: &TraceArgs) -> Result<Trace, String> {
    let servers = dns_servers(&config).map_err(|e| e.to_string())?;
    let resolver = Rc::new(Resolver::new(&config.dns, servers));
    let live = Live::new(config, resolver);
    // Only UDP reads it; the probe binds a socket.
    let dual_stack = args.network == Network::Udp && udp::host_is_dual_stack();
    trace_live(&live, args, dual_stack).await
}

/// Runs the rules of a configuration generation for one destination.
///
/// # Errors
/// The arguments are malformed.
pub(crate) async fn trace_live(
    live: &Live,
    args: &TraceArgs,
    dual_stack: bool,
) -> Result<Trace, String> {
    let target = parse_target(&args.target)?;
    let sniffed = args.sniff.as_deref().map(parse_sniff).transpose()?;
    let source = args
        .source
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut steps = Vec::new();
    let sniff = async |rule: &ssp_route::Sniff| {
        Ok::<_, Infallible>(sniffed.clone().filter(|(protocol, _)| {
            // QUIC is only found in datagrams, TLS and HTTP only in streams.
            (*protocol == Protocol::Quic) == (args.network == Network::Udp)
                && route::sniffs(&rule.sniffers, *protocol)
        }))
    };
    let Ok(decision) =
        route::decide(live, args.network, source, &target, sniff, Some(&mut steps)).await;
    let mut lines = Vec::new();
    let (outcome, verdict) = match decision.verdict {
        Verdict::Block => (Outcome::Block, "block".to_owned()),
        Verdict::Reject(method) => (
            Outcome::Reject,
            format!(
                "reject ({})",
                match method {
                    RejectMethod::Default => "reset",
                    RejectMethod::Drop => "drop",
                }
            ),
        ),
        Verdict::Unresolved(e) => (
            Outcome::Unreachable,
            format!("unreachable: resolve failed ({e:?})"),
        ),
        Verdict::Direct(plan) => {
            describe_plan(live, &plan, args.network, dual_stack, &mut lines).await;
            (Outcome::Direct, format!("direct to {}", plan.target))
        }
    };
    Ok(Trace {
        steps,
        outcome,
        verdict,
        plan: lines,
    })
}

/// The dial plan of a TCP connection, or where a UDP datagram goes; UDP
/// sends as the server does, by `dual_stack`.
async fn describe_plan(
    live: &Live,
    plan: &Plan,
    network: Network,
    dual_stack: bool,
    out: &mut Vec<String>,
) {
    if network == Network::Udp {
        describe_send(live, plan, dual_stack, out).await;
        return;
    }
    let block_private = live.config.route.block_private;
    let (first, second) = families(plan.strategy);
    // Addresses a `resolve` rule found pass the guard (`tcp::connect`), then
    // only the strategy's families are dialed (`dial_addrs`).
    let mut by_family = false;
    let addrs: Vec<IpAddr> = match (&plan.target, &plan.resolved) {
        (Target::Ip(addr), _) => vec![addr.ip()],
        (Target::Domain(..), Some(addrs)) => {
            by_family = true;
            addrs.to_vec()
        }
        (Target::Domain(host, _), None) => {
            let mut found = Vec::new();
            for family in [Some(first), second].into_iter().flatten() {
                match live.resolver.lookup(host, family).await {
                    Ok(a) => found.extend(a.iter().copied()),
                    Err(e) => out.push(format!("{}: {e:?}", record(family))),
                }
            }
            found
        }
    };
    let refused: Vec<_> = addrs
        .iter()
        .filter(|ip| block_private && is_forbidden(**ip))
        .collect();
    if !refused.is_empty() {
        out.push(format!("block_private refuses {refused:?}"));
    }
    let strategy = route::strategy_name(plan.strategy);
    let addrs = match guard(block_private, addrs.into()) {
        Ok(addrs) => addrs,
        Err(e) => {
            out.push(format!("nothing to dial ({e:?})"));
            return;
        }
    };
    let (kept, skipped): (Vec<IpAddr>, Vec<IpAddr>) = addrs
        .iter()
        .partition(|ip| !by_family || is_of(**ip, first) || second.is_some_and(|f| is_of(**ip, f)));
    if !skipped.is_empty() {
        out.push(format!("{strategy} skips {skipped:?}"));
    }
    // Attempt order, as `race` makes it: families alternate, preferred first.
    // When looking up, a preferred family that answers over 50 ms after the
    // other lets the other start first; the trace's lookups cannot show that.
    let (preferred, other): (Vec<IpAddr>, Vec<IpAddr>) =
        kept.iter().partition(|ip| is_of(**ip, first));
    let order: Vec<IpAddr> = (0..preferred.len().max(other.len()))
        .flat_map(|i| [preferred.get(i), other.get(i)])
        .flatten()
        .copied()
        .collect();
    out.push(if order.is_empty() {
        "nothing to dial (no address)".to_owned()
    } else {
        format!("dial {order:?} ({strategy})")
    });
}

/// Where a UDP datagram goes, as the server picks it, after what was
/// passed over on the way, in order.
async fn describe_send(live: &Live, plan: &Plan, dual_stack: bool, out: &mut Vec<String>) {
    let mut skipped = Vec::new();
    let route = udp::route_plan(live, plan, dual_stack, |s| skipped.push(s)).await;
    // Where a dual-stack socket would have asked AAAA: first, or after A
    // found nothing usable.
    let (first, second) = families(plan.strategy);
    let unasked =
        !dual_stack && plan.resolved.is_none() && matches!(plan.target, Target::Domain(..));
    let no_aaaa = || "no IPv6 on this host: AAAA not looked up".to_owned();
    if unasked && first == Family::V6 {
        out.push(no_aaaa());
    }
    let block_private = live.config.route.block_private;
    for s in skipped {
        out.push(match s {
            Skipped::Lookup(family, e) => format!("{}: {e:?}", record(family)),
            Skipped::Strategy(ip) => format!("{} skips {ip}", route::strategy_name(plan.strategy)),
            Skipped::Unusable(ip) => match (block_private && is_forbidden(ip), ip.is_ipv6()) {
                (true, true) if !dual_stack => {
                    format!("block_private refuses {ip}; no IPv6 on this host either")
                }
                (true, _) => format!("block_private refuses {ip}"),
                (false, _) => format!("no IPv6 on this host for {ip}"),
            },
        });
    }
    if unasked && second == Some(Family::V6) && route.is_none() {
        out.push(no_aaaa());
    }
    out.push(match route {
        Some(route) => format!(
            "send to {} (session timeout {:?})",
            route.addr, route.timeout
        ),
        None => "nothing to send to (no usable address)".to_owned(),
    });
}

fn record(family: Family) -> &'static str {
    if family == Family::V4 { "A" } else { "AAAA" }
}

/// Checks a target as [`trace`] parses it, for the command line.
///
/// # Errors
/// The text is not `ip:port`, `[ipv6]:port` or `domain:port`.
pub fn check_target(text: &str) -> Result<(), String> {
    parse_target(text).map(|_| ())
}

/// Checks a sniff result as [`trace`] parses it, for the command line.
///
/// # Errors
/// Not `tls`, `http` or `quic`.
pub fn check_sniff(text: &str) -> Result<(), String> {
    parse_sniff(text).map(|_| ())
}

fn parse_target(text: &str) -> Result<Target, String> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(Target::Ip(unmap(addr)));
    }
    let bad = || format!("target {text:?}: use ip:port or domain:port");
    let (host, port) = text.rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().map_err(|_| bad())?;
    if host.is_empty() || host.contains(':') {
        return Err(bad());
    }
    Ok(Target::Domain(host.into(), port))
}

fn parse_sniff(text: &str) -> Result<Sniffed, String> {
    let (name, domain) = match text.split_once(':') {
        Some((name, domain)) => (name, Some(domain)),
        None => (text, None),
    };
    let protocol = Protocol::from_name(name)
        .filter(|p| matches!(p, Protocol::Tls | Protocol::Http | Protocol::Quic))
        .ok_or_else(|| format!("sniff {name:?}: use tls, http or quic"))?;
    // As the server takes a sniffed name: one that is not a DNS name leaves
    // the protocol without a domain.
    let domain = domain
        .and_then(dns_name)
        .map(|d| d.to_ascii_lowercase().into_boxed_str());
    Ok((protocol, domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssp_route::Strategy;

    fn traced(network: Network, target: &str, rules: &str) -> String {
        let config = Config::parse(
            &format!(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                 psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n{rules}"
            ),
            std::path::Path::new("."),
        )
        .unwrap();
        let args = TraceArgs {
            network,
            source: None,
            sniff: None,
            target: target.into(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new()
            .block_on(&runtime, trace(config, &args))
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_final_dot_on_rules_or_targets_changes_nothing() {
        for (target, entry) in [
            ("a.example.com.:443", "example.com"),
            ("A.Example.com:443", "example.com."),
            ("a.example.com.:443", "Example.COM."),
            // The resolver would reach a.example.com for this one.
            ("a.example.com..:443", "example.com"),
        ] {
            let rules =
                format!("[[route.rules]]\ndomain_suffix = [\"{entry}\"]\naction = \"reject\"\n");
            let out = traced(Network::Tcp, target, &rules);
            assert!(
                out.starts_with("rules[0] reject"),
                "{target} {entry}: {out}"
            );
        }
    }

    #[test]
    fn udp_shows_where_datagrams_go() {
        let rules =
            "[[route.rules]]\nport = 4000\naction = \"route-options\"\nudp_timeout = \"1m\"\n";
        assert_eq!(
            traced(Network::Udp, "1.1.1.1:4000", rules),
            "rules[0] route-options udp_timeout=60s\nfinal: direct\n=> direct to 1.1.1.1:4000\n   send to 1.1.1.1:4000 (session timeout 60s)\n"
        );
        assert!(traced(Network::Udp, "10.0.0.1:4000", "").ends_with(
            "   block_private refuses 10.0.0.1\n   nothing to send to (no usable address)\n"
        ));
        // TCP shows the dial plan, and what block_private refuses.
        assert!(
            traced(
                Network::Tcp,
                "10.0.0.1:80",
                "[route]\nblock_private = true\n"
            )
            .ends_with("   block_private refuses [10.0.0.1]\n   nothing to dial (Forbidden)\n")
        );
        let off = traced(
            Network::Tcp,
            "10.0.0.1:80",
            "[route]\nblock_private = false\n",
        );
        assert!(
            off.ends_with("=> direct to 10.0.0.1:80\n   dial [10.0.0.1] (as_is)\n"),
            "{off}"
        );
        // Nothing resolved: port 9 refuses at once.
        assert!(
            traced(Network::Tcp, "a.test:80", "")
                .ends_with("   AAAA: Failed\n   A: Failed\n   nothing to dial (no address)\n")
        );
        assert!(traced(Network::Tcp, "1.1.1.1:4000", "").ends_with("   dial [1.1.1.1] (as_is)\n"));
    }

    fn sent(target: Target, found: &[&str], strategy: Strategy, dual_stack: bool) -> String {
        described(Network::Udp, target, found, strategy, dual_stack)
    }

    fn described(
        network: Network,
        target: Target,
        found: &[&str],
        strategy: Strategy,
        dual_stack: bool,
    ) -> String {
        let config = Config::parse(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
             psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n",
            std::path::Path::new("."),
        )
        .unwrap();
        let servers = dns_servers(&config).unwrap();
        let resolver = Rc::new(Resolver::new(&config.dns, servers));
        let live = Live::new(config, resolver);
        let plan = Plan {
            target,
            resolved: (!found.is_empty())
                .then(|| found.iter().map(|a| a.parse().unwrap()).collect()),
            strategy,
            fallback_delay: None,
            udp_timeout: None,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut out = Vec::new();
        tokio::task::LocalSet::new().block_on(
            &runtime,
            describe_plan(&live, &plan, network, dual_stack, &mut out),
        );
        out.iter().flat_map(|line| ["   ", line, "\n"]).collect()
    }

    #[test]
    fn tcp_dials_resolved_addresses_in_the_strategy_only() {
        let dialed = |found: &[&str], strategy| {
            described(
                Network::Tcp,
                Target::Domain("a.test".into(), 443),
                found,
                strategy,
                true,
            )
        };
        let both = ["2606:4700::1111", "1.1.1.1"];
        assert_eq!(
            dialed(&both, Strategy::Ipv4Only),
            "   ipv4_only skips [2606:4700::1111]\n   dial [1.1.1.1] (ipv4_only)\n"
        );
        assert_eq!(
            dialed(&both, Strategy::PreferIpv4),
            "   dial [1.1.1.1, 2606:4700::1111] (prefer_ipv4)\n"
        );
        // Families alternate, as the attempts do.
        assert_eq!(
            dialed(
                &["2606:4700::1111", "2606:4700::1001", "1.1.1.1"],
                Strategy::PreferIpv4
            ),
            "   dial [1.1.1.1, 2606:4700::1111, 2606:4700::1001] (prefer_ipv4)\n"
        );
        assert_eq!(
            dialed(&both[..1], Strategy::Ipv4Only),
            "   ipv4_only skips [2606:4700::1111]\n   nothing to dial (no address)\n"
        );
        // The guard first, as when dialing: all refused is Forbidden.
        assert_eq!(
            dialed(&["fd00::1"], Strategy::Ipv4Only),
            "   block_private refuses [fd00::1]\n   nothing to dial (Forbidden)\n"
        );
    }

    #[test]
    fn udp_sends_resolved_addresses_in_the_strategy_only() {
        let domain = || Target::Domain("a.test".into(), 53);
        let both = ["2606:4700::1111", "1.1.1.1"];
        let to_v4 = "   send to 1.1.1.1:53 (session timeout 10s)\n";
        assert_eq!(
            sent(domain(), &both, Strategy::Ipv4Only, true),
            format!("   ipv4_only skips 2606:4700::1111\n{to_v4}")
        );
        // The preferred family first, whatever order the rule found them in.
        assert_eq!(sent(domain(), &both, Strategy::PreferIpv4, true), to_v4);
        assert_eq!(
            sent(domain(), &both[1..], Strategy::Ipv6Only, true),
            "   ipv6_only skips 1.1.1.1\n   nothing to send to (no usable address)\n"
        );
    }

    #[test]
    fn udp_says_what_it_passed_over() {
        let ip = |s: &str| Target::Ip(s.parse().unwrap());
        let domain = || Target::Domain("a.test".into(), 53);
        // An IP literal in the domain field: its own family's lookup finds it.
        let literal = || Target::Domain("1.1.1.1".into(), 53);
        let none = "   nothing to send to (no usable address)\n";
        let no_aaaa = "   no IPv6 on this host: AAAA not looked up\n";
        let cases = [
            (
                sent(ip("10.0.0.1:53"), &[], Strategy::AsIs, true),
                format!("   block_private refuses 10.0.0.1\n{none}"),
            ),
            (
                sent(ip("[2606:4700::1111]:53"), &[], Strategy::AsIs, false),
                format!("   no IPv6 on this host for 2606:4700::1111\n{none}"),
            ),
            (
                sent(ip("[fd00::1]:53"), &[], Strategy::AsIs, false),
                format!("   block_private refuses fd00::1; no IPv6 on this host either\n{none}"),
            ),
            // In the order passed over.
            (
                sent(
                    domain(),
                    &["2606:4700::1111", "10.0.0.1"],
                    Strategy::AsIs,
                    false,
                ),
                format!(
                    "   no IPv6 on this host for 2606:4700::1111\n   block_private refuses 10.0.0.1\n{none}"
                ),
            ),
            (
                sent(domain(), &[], Strategy::Ipv6Only, false),
                format!("{no_aaaa}{none}"),
            ),
            // prefer_ipv4 asks AAAA only after A finds nothing usable.
            (
                sent(domain(), &[], Strategy::PreferIpv4, false),
                format!("   A: Failed\n{no_aaaa}{none}"),
            ),
            (
                sent(literal(), &[], Strategy::PreferIpv4, false),
                "   send to 1.1.1.1:53 (session timeout 10s)\n".into(),
            ),
            (
                sent(literal(), &[], Strategy::AsIs, false),
                format!("{no_aaaa}   send to 1.1.1.1:53 (session timeout 10s)\n"),
            ),
            (
                sent(domain(), &[], Strategy::Ipv4Only, false),
                format!("   A: Failed\n{none}"),
            ),
            // Port 9 refuses each lookup at once; each is asked once.
            (
                sent(domain(), &[], Strategy::AsIs, false),
                format!("{no_aaaa}   A: Failed\n{none}"),
            ),
            (
                sent(domain(), &[], Strategy::AsIs, true),
                format!("   AAAA: Failed\n   A: Failed\n{none}"),
            ),
        ];
        for (got, want) in cases {
            assert_eq!(got, want);
        }
        let out = sent(domain(), &["10.0.0.1", "1.1.1.1"], Strategy::AsIs, false);
        assert!(
            out.starts_with(
                "   block_private refuses 10.0.0.1\n   send to 1.1.1.1:53 (session timeout "
            ),
            "{out}"
        );
    }

    #[test]
    fn sniffs_find_only_what_the_rule_and_network_allow() {
        let run = |network, target: &str, sniff: &str, rules: &str| {
            let config = Config::parse(
                &format!(
                    "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                     psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n{rules}"
                ),
                std::path::Path::new("."),
            )
            .unwrap();
            let args = TraceArgs {
                network,
                source: None,
                sniff: Some(sniff.into()),
                target: target.into(),
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            tokio::task::LocalSet::new()
                .block_on(&runtime, trace(config, &args))
                .unwrap()
                .to_string()
        };
        let sniffed = |network, sniff: &str, sniffers: &str| {
            let rules = format!("[[route.rules]]\naction = \"sniff\"\n{sniffers}");
            run(network, "1.1.1.1:443", sniff, &rules)
                .lines()
                .take(2)
                .collect::<Vec<_>>()
                .join("\n")
        };
        assert_eq!(
            sniffed(Network::Tcp, "tls:a.test", ""),
            "rules[0] sniff\n  sniffed: tls a.test"
        );
        assert_eq!(
            sniffed(Network::Tcp, "tls:a.test..", ""),
            "rules[0] sniff\n  sniffed: tls, no domain"
        );
        assert_eq!(
            sniffed(Network::Tcp, "http", "sniffer = [\"tls\", \"http\"]"),
            "rules[0] sniff tls,http\n  sniffed: http, no domain"
        );
        assert_eq!(
            sniffed(Network::Tcp, "tls:a.test", "sniffer = [\"http\"]"),
            "rules[0] sniff http\n  sniffed: nothing"
        );
        assert_eq!(
            sniffed(Network::Tcp, "quic:a.test", ""),
            "rules[0] sniff\n  sniffed: nothing"
        );
        assert_eq!(
            sniffed(Network::Udp, "quic:a.test", "sniffer = [\"quic\"]"),
            "rules[0] sniff quic\n  sniffed: quic a.test"
        );
        assert_eq!(
            sniffed(Network::Udp, "tls:a.test", ""),
            "rules[0] sniff\n  sniffed: nothing"
        );
        // A sniffed name that is not a DNS name leaves no domain and does
        // not mask the target's domain.
        let rules = "[[route.rules]]\naction = \"sniff\"\n\
                     [[route.rules]]\ndomain = \"keep.test\"\naction = \"reject\"\n";
        for bad in ["tls:", "tls:a.test.."] {
            let out = run(Network::Tcp, "keep.test:443", bad, rules);
            assert!(
                out.starts_with("rules[0] sniff\n  sniffed: tls, no domain\nrules[1] reject"),
                "{bad}: {out}"
            );
        }
    }

    #[test]
    fn arguments() {
        assert_eq!(
            parse_target("[::ffff:1.2.3.4]:443").unwrap(),
            Target::Ip("1.2.3.4:443".parse().unwrap())
        );
        assert_eq!(
            parse_target("Example.com:80").unwrap(),
            Target::Domain("Example.com".into(), 80)
        );
        assert!(parse_target("example.com").is_err());
        assert!(parse_target("::1:80").is_err());
        assert_eq!(
            parse_sniff("tls:WWW.Example.com").unwrap(),
            (Protocol::Tls, Some("www.example.com".into()))
        );
        assert_eq!(
            parse_sniff("http:a.test.").unwrap(),
            (Protocol::Http, Some("a.test".into()))
        );
        let label = "a".repeat(63);
        let over_253 = format!("tls:{label}.{label}.{label}.{}", "a".repeat(62));
        let over_255 = format!("tls:{}", "a".repeat(256));
        for unnamed in [
            "tls:",
            "tls:a..b",
            "tls:127.1",
            "tls:a.test..",
            "tls:[::1]",
            &over_253,
            &over_255,
        ] {
            assert_eq!(
                parse_sniff(unnamed).unwrap(),
                (Protocol::Tls, None),
                "{unnamed}"
            );
        }
        assert!(check_sniff(&over_255).is_ok());
        assert_eq!(parse_sniff("quic").unwrap(), (Protocol::Quic, None));
        assert!(parse_sniff("ssh").is_err());
    }
}
