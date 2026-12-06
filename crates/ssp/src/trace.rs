//! `ssp route trace`: the rules one destination goes through, step by
//! step, as the server would apply them. Nothing is sniffed from real
//! traffic: the protocol and domain a sniff would find are given. The rule
//! sets are those on disk: remote ones as last downloaded.

use std::{
    convert::Infallible,
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
    rc::Rc,
};

use ssp_dns::Family;
use ssp_route::{MAX_DOMAIN_LEN, Network, Protocol, RejectMethod, lowercase};

use crate::{
    config::Config,
    dial::families,
    dns::Resolver,
    route::{self, Plan, Sniffed, Verdict, guard, is_forbidden},
    server::{Live, dns_servers},
    target::{Target, unmap},
    udp,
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

/// Runs the rules of `config` for one destination and describes each step.
/// Must run inside a `tokio::task::LocalSet`: `resolve` rules and the
/// final dial plan query the configured DNS servers.
///
/// # Errors
/// The arguments are malformed or no DNS server is known.
pub async fn trace(config: Config, args: &TraceArgs) -> Result<String, String> {
    let target = parse_target(&args.target)?;
    let sniffed = args.sniff.as_deref().map(parse_sniff).transpose()?;
    let source = args
        .source
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let servers = dns_servers(&config).map_err(|e| e.to_string())?;
    let resolver = Rc::new(Resolver::new(&config.dns, servers));
    let live = Live::new(config, resolver);
    let mut steps = Vec::new();
    let sniff = async |rule: &ssp_route::Sniff| {
        Ok::<_, Infallible>(sniffed.clone().filter(|(protocol, _)| {
            // QUIC is only found in datagrams, TLS and HTTP only in streams.
            (*protocol == Protocol::Quic) == (args.network == Network::Udp)
                && route::sniffs(&rule.sniffers, *protocol)
        }))
    };
    let Ok(verdict) = route::decide(
        &live,
        args.network,
        source,
        &target,
        sniff,
        Some(&mut steps),
    )
    .await;
    let mut out = String::new();
    for step in &steps {
        let _ = writeln!(out, "{step}");
    }
    let _ = match verdict {
        Verdict::Block => writeln!(out, "=> block"),
        Verdict::Reject(method) => writeln!(
            out,
            "=> reject ({})",
            match method {
                RejectMethod::Default => "reset",
                RejectMethod::Drop => "drop",
            }
        ),
        Verdict::Unresolved(e) => writeln!(out, "=> unreachable: resolve failed ({e:?})"),
        Verdict::Direct(plan) => {
            describe_plan(&live, &plan, args.network, &mut out).await;
            Ok(())
        }
    };
    Ok(out)
}

/// The dial plan of a TCP connection, or where a UDP datagram goes.
async fn describe_plan(live: &Live, plan: &Plan, network: Network, out: &mut String) {
    let _ = writeln!(out, "=> direct to {}", plan.target);
    if network == Network::Udp {
        describe_send(live, plan, udp::host_is_dual_stack(), out).await;
        return;
    }
    let block_private = live.config.route.block_private;
    let addrs = candidates(live, plan, Some(families(plan.strategy)), out).await;
    let refused: Vec<_> = addrs
        .iter()
        .filter(|ip| block_private && is_forbidden(**ip))
        .collect();
    if !refused.is_empty() {
        let _ = writeln!(out, "   block_private refuses {refused:?}");
    }
    let _ = match guard(block_private, addrs.into()) {
        Ok(addrs) if addrs.is_empty() => writeln!(out, "   nothing to dial (no address)"),
        Ok(addrs) => writeln!(
            out,
            "   dial {:?} ({})",
            &*addrs,
            route::strategy_name(plan.strategy)
        ),
        Err(e) => writeln!(out, "   nothing to dial ({e:?})"),
    };
}

/// Where a UDP datagram goes, as the server picks it; when nothing is
/// usable, why each candidate address was passed over.
async fn describe_send(live: &Live, plan: &Plan, dual_stack: bool, out: &mut String) {
    if let Some(route) = udp::route_plan(live, plan, dual_stack).await {
        let _ = writeln!(
            out,
            "   send to {} (session timeout {:?})",
            route.addr, route.timeout
        );
        return;
    }
    let block_private = live.config.route.block_private;
    let udp_families = udp::udp_families(plan.strategy, dual_stack);
    let addrs = candidates(live, plan, udp_families, out).await;
    let refused: Vec<_> = addrs
        .iter()
        .filter(|ip| block_private && is_forbidden(**ip))
        .collect();
    let v6: Vec<_> = addrs
        .iter()
        .filter(|ip| !dual_stack && ip.is_ipv6() && !refused.contains(ip))
        .collect();
    if !refused.is_empty() {
        let _ = writeln!(out, "   block_private refuses {refused:?}");
    }
    if !v6.is_empty() {
        let _ = writeln!(out, "   no IPv6 on this host for {v6:?}");
    }
    let _ = writeln!(out, "   nothing to send to (no usable address)");
}

/// The addresses a plan may use: the target's own, those a `resolve` rule
/// found, or those looked up now in `families` order (none: no family is
/// usable), noting each failed lookup.
async fn candidates(
    live: &Live,
    plan: &Plan,
    families: Option<(Family, Option<Family>)>,
    out: &mut String,
) -> Vec<IpAddr> {
    match (&plan.target, &plan.resolved) {
        (Target::Ip(addr), _) => vec![addr.ip()],
        (Target::Domain(..), Some(addrs)) => addrs.to_vec(),
        (Target::Domain(host, _), None) => {
            let mut found = Vec::new();
            let Some((first, second)) = families else {
                let strategy = route::strategy_name(plan.strategy);
                let _ = writeln!(out, "   {strategy}: nothing to look up without IPv6");
                return found;
            };
            for family in [Some(first), second].into_iter().flatten() {
                match live.resolver.lookup(host, family).await {
                    Ok(a) => found.extend(a.iter().copied()),
                    Err(e) => {
                        let name = if family == Family::V4 { "A" } else { "AAAA" };
                        let _ = writeln!(out, "   {name}: {e:?}");
                    }
                }
            }
            found
        }
    }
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
    let mut buf = [0u8; MAX_DOMAIN_LEN];
    let domain = domain
        .map(|d| {
            lowercase(d, &mut buf)
                .map(Box::from)
                .ok_or_else(|| format!("sniff domain {d:?} is too long"))
        })
        .transpose()?;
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
    }

    #[test]
    fn udp_shows_where_datagrams_go() {
        let rules =
            "[[route.rules]]\nport = 4000\naction = \"route-options\"\nudp_timeout = \"1m\"\n";
        assert_eq!(
            traced(Network::Udp, "192.0.2.1:4000", rules),
            "rules[0] route-options udp_timeout=60s\nfinal: direct\n=> direct to 192.0.2.1:4000\n   send to 192.0.2.1:4000 (session timeout 60s)\n"
        );
        assert!(traced(Network::Udp, "10.0.0.1:4000", "").ends_with(
            "   block_private refuses [10.0.0.1]\n   nothing to send to (no usable address)\n"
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
        assert!(
            traced(Network::Tcp, "192.0.2.1:4000", "").ends_with("   dial [192.0.2.1] (as_is)\n")
        );
    }

    fn sent(target: Target, found: &[&str], strategy: Strategy, dual_stack: bool) -> String {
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
        let mut out = String::new();
        tokio::task::LocalSet::new()
            .block_on(&runtime, describe_send(&live, &plan, dual_stack, &mut out));
        out
    }

    #[test]
    fn udp_says_why_nothing_is_sent() {
        let ip = |s: &str| Target::Ip(s.parse().unwrap());
        let domain = || Target::Domain("a.test".into(), 53);
        let none = "   nothing to send to (no usable address)\n";
        assert_eq!(
            sent(ip("10.0.0.1:53"), &[], Strategy::AsIs, true),
            format!("   block_private refuses [10.0.0.1]\n{none}")
        );
        assert_eq!(
            sent(ip("[2001:db8::1]:53"), &[], Strategy::AsIs, false),
            format!("   no IPv6 on this host for [2001:db8::1]\n{none}")
        );
        assert_eq!(
            sent(ip("[fd00::1]:53"), &[], Strategy::AsIs, false),
            format!("   block_private refuses [fd00::1]\n{none}")
        );
        assert_eq!(
            sent(
                domain(),
                &["2001:db8::1", "10.0.0.1"],
                Strategy::AsIs,
                false
            ),
            format!(
                "   block_private refuses [10.0.0.1]\n   no IPv6 on this host for [2001:db8::1]\n{none}"
            )
        );
        assert_eq!(
            sent(domain(), &[], Strategy::Ipv6Only, false),
            format!("   ipv6_only: nothing to look up without IPv6\n{none}")
        );
        // Port 9 refuses the lookups at once; without IPv6 only A is asked.
        assert_eq!(
            sent(domain(), &[], Strategy::AsIs, false),
            format!("   A: Failed\n{none}")
        );
        assert!(
            sent(domain(), &["10.0.0.1", "192.0.2.1"], Strategy::AsIs, false)
                .starts_with("   send to 192.0.2.1:53 (session timeout ")
        );
    }

    #[test]
    fn sniffs_find_only_what_the_rule_and_network_allow() {
        let sniffed = |network, sniff: &str, sniffers: &str| {
            let rules = format!("[[route.rules]]\naction = \"sniff\"\n{sniffers}");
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
                target: "192.0.2.1:443".into(),
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let out = tokio::task::LocalSet::new()
                .block_on(&runtime, trace(config, &args))
                .unwrap();
            out.lines().take(2).collect::<Vec<_>>().join("\n")
        };
        assert_eq!(
            sniffed(Network::Tcp, "tls:a.test", ""),
            "rules[0] sniff\n  sniffed: tls a.test"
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
        assert_eq!(parse_sniff("quic").unwrap(), (Protocol::Quic, None));
        assert!(parse_sniff("ssh").is_err());
    }
}
