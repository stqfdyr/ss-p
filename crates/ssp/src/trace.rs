//! `ssp route trace`: the rules one destination goes through, step by
//! step, as the server would apply them. Nothing is sniffed from real
//! traffic: the protocol and domain a sniff would find are given.

use std::{convert::Infallible, fmt::Write as _, net::SocketAddr, rc::Rc};

use ssp_dns::Family;
use ssp_route::{MAX_DOMAIN_LEN, Network, Protocol, RejectMethod, lowercase};

use crate::{
    config::Config,
    dial::families,
    dns::Resolver,
    route::{self, Sniffed, Verdict, guard, is_forbidden},
    server::{Live, dns_servers},
    target::{Target, unmap},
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
    let block_private = live.config.route.block_private;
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
            let _ = writeln!(out, "=> direct to {}", plan.target);
            let addrs: Vec<std::net::IpAddr> = match (&plan.target, &plan.resolved) {
                (Target::Ip(addr), _) => vec![addr.ip()],
                (Target::Domain(..), Some(addrs)) => addrs.to_vec(),
                (Target::Domain(host, _), None) => {
                    let (first, second) = families(plan.strategy);
                    let mut found = Vec::new();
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
            };
            let refused: Vec<_> = addrs
                .iter()
                .filter(|ip| block_private && is_forbidden(**ip))
                .collect();
            if !refused.is_empty() {
                let _ = writeln!(out, "   block_private refuses {refused:?}");
            }
            match guard(block_private, addrs.into()) {
                Ok(addrs) if addrs.is_empty() => writeln!(out, "   nothing to dial (no address)"),
                Ok(addrs) => writeln!(
                    out,
                    "   dial {:?} ({})",
                    &*addrs,
                    route::strategy_name(plan.strategy)
                ),
                Err(e) => writeln!(out, "   nothing to dial ({e:?})"),
            }
        }
    };
    Ok(out)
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
