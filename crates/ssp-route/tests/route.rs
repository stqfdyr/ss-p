//! Matching semantics end to end: TOML route rules, rule-sets in both formats.

#![allow(clippy::unwrap_used)]

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use serde::Deserialize;
use ssp_route::{
    Action, Destination, Host, Metadata, Network, PlainRuleSet, Protocol, Reject, RejectMethod,
    Router, RuleOptions, RuleSet,
};

#[derive(Deserialize)]
struct Config {
    rules: Vec<RuleOptions>,
}

const OUTBOUNDS: &[&str] = &["direct", "v4"];

fn router(toml_text: &str, sets: &[&str]) -> Router {
    let config: Config = toml::from_str(toml_text).unwrap();
    Router::compile(&config.rules, sets, OUTBOUNDS).unwrap()
}

fn compile_error(toml_text: &str) -> String {
    let config: Result<Config, _> = toml::from_str(toml_text);
    match config {
        Err(e) => e.to_string(),
        Ok(config) => Router::compile(&config.rules, &["set"], OUTBOUNDS)
            .unwrap_err()
            .to_string(),
    }
}

#[derive(Clone, Copy)]
struct Probe<'a> {
    network: Network,
    source: &'a str,
    domain: Option<&'a str>,
    ip: Option<&'a str>,
    port: u16,
    resolved: &'a [IpAddr],
    sniffed_domain: Option<&'a str>,
    protocol: Option<Protocol>,
}

const PROBE: Probe<'static> = Probe {
    network: Network::Tcp,
    source: "203.0.113.9:40000",
    domain: None,
    ip: None,
    port: 443,
    resolved: &[],
    sniffed_domain: None,
    protocol: None,
};

impl<'a> Probe<'a> {
    fn domain(domain: &'a str) -> Self {
        Self {
            domain: Some(domain),
            ..PROBE
        }
    }

    fn ip(ip: &'a str) -> Self {
        Self {
            ip: Some(ip),
            ..PROBE
        }
    }

    fn with<R>(&self, f: impl FnOnce(&Metadata<'_>) -> R) -> R {
        let destination = match (self.domain, self.ip) {
            (Some(d), _) => Destination::Domain(d, self.port),
            (None, Some(ip)) => Destination::Ip(SocketAddr::new(ip.parse().unwrap(), self.port)),
            (None, None) => panic!("probe needs a destination"),
        };
        f(&Metadata {
            network: self.network,
            source: self.source.parse().unwrap(),
            destination,
            sniffed_domain: self.sniffed_domain,
            protocol: self.protocol,
            resolved: self.resolved,
        })
    }
}

fn first(router: &Router, probe: Probe<'_>) -> Option<usize> {
    probe.with(|md| router.first_match(0, md).map(|(i, _)| i))
}

#[test]
fn groups_and_items() {
    let r = router(
        r#"
        [[rules]]
        domain_suffix = "example.com"
        port = [80, 443]
        outbound = "direct"

        [[rules]]
        domain = "only.test"
        ip_cidr = "198.51.100.0/24"
        outbound = "direct"
        "#,
        &[],
    );
    assert_eq!(first(&r, Probe::domain("a.example.com")), Some(0));
    assert_eq!(
        first(
            &r,
            Probe {
                port: 22,
                ..Probe::domain("a.example.com")
            }
        ),
        None
    );
    // domain and ip_cidr share the destination-address group: either one.
    assert_eq!(first(&r, Probe::domain("only.test")), Some(1));
    assert_eq!(first(&r, Probe::ip("198.51.100.1")), Some(1));
    assert_eq!(first(&r, Probe::ip("198.51.101.1")), None);
    // An unresolved domain never matches ip_cidr; resolved addresses do.
    let resolved = ["198.51.100.7".parse().unwrap()];
    assert_eq!(
        first(
            &r,
            Probe {
                resolved: &resolved,
                ..Probe::domain("other.test")
            }
        ),
        Some(1)
    );
}

#[test]
fn invert_and_logical() {
    let r = router(
        r#"
        [[rules]]
        type = "logical"
        mode = "and"
        rules = [{ domain_suffix = "a.test" }, { port = 80, invert = true }]
        outbound = "direct"

        [[rules]]
        network = "udp"
        invert = true
        outbound = "v4"
        "#,
        &[],
    );
    assert_eq!(first(&r, Probe::domain("x.a.test")), Some(0));
    assert_eq!(
        first(
            &r,
            Probe {
                port: 80,
                ..Probe::domain("x.a.test")
            }
        ),
        Some(1)
    );
    assert_eq!(
        first(
            &r,
            Probe {
                network: Network::Udp,
                port: 80,
                ..Probe::domain("x.a.test")
            }
        ),
        None
    );
}

#[test]
fn single_rule_sets_merge_into_outer_groups() {
    let mut r = router(
        r#"
        [[rules]]
        domain = "outer.test"
        rule_set = "ips"
        outbound = "direct"

        [[rules]]
        port = 8080
        rule_set = "two"
        outbound = "v4"
        "#,
        &["ips", "two"],
    );
    let ips: ssp_route::PlainRuleSet =
        serde_json::from_str(r#"{"version":3,"rules":[{"ip_cidr":"192.0.2.0/24"}]}"#).unwrap();
    r.set_rule_set(0, Arc::new(RuleSet::from_rules(&ips.rules).unwrap()));
    let two =
        RuleSet::from_json(br#"{"version":3,"rules":[{"domain":"x.test"},{"domain":"y.test"}]}"#)
            .unwrap();
    r.set_rule_set(1, Arc::new(two));
    // Merged: outer domain OR the set's ip_cidr.
    assert_eq!(first(&r, Probe::domain("outer.test")), Some(0));
    assert_eq!(first(&r, Probe::ip("192.0.2.1")), Some(0));
    // Not mergeable (two rules): outer groups AND any rule of the set.
    assert_eq!(
        first(
            &r,
            Probe {
                port: 8080,
                ..Probe::domain("y.test")
            }
        ),
        Some(1)
    );
    assert_eq!(first(&r, Probe::domain("y.test")), None);
}

#[test]
fn mixed_rule_sets_in_one_rule() {
    let mut r = router(
        r#"
        [[rules]]
        domain = "outer.test"
        rule_set = ["ips", "two"]
        outbound = "direct"
        "#,
        &["ips", "two"],
    );
    let ips =
        RuleSet::from_json(br#"{"version":3,"rules":[{"ip_cidr":"192.0.2.0/24","port":9999}]}"#)
            .unwrap();
    let two = RuleSet::from_json(br#"{"version":3,"rules":[{"domain":"x.test"},{"port":8080}]}"#)
        .unwrap();
    r.set_rule_set(0, Arc::new(ips));
    r.set_rule_set(1, Arc::new(two));
    let at = |port, probe| Probe { port, ..probe };
    // The mergeable set: (outer domain OR its ip_cidr) AND its port.
    assert_eq!(first(&r, at(9999, Probe::domain("outer.test"))), Some(0));
    assert_eq!(first(&r, at(9999, Probe::ip("192.0.2.1"))), Some(0));
    assert_eq!(first(&r, Probe::ip("192.0.2.1")), None);
    let resolved = ["192.0.2.9".parse().unwrap()];
    let resolving = Probe {
        resolved: &resolved,
        ..Probe::domain("other.test")
    };
    assert_eq!(first(&r, at(9999, resolving)), Some(0));
    assert_eq!(first(&r, resolving), None);
    // The other set is tested whole, after the outer domain group.
    assert_eq!(first(&r, Probe::domain("outer.test")), None);
    assert_eq!(first(&r, at(8080, Probe::domain("outer.test"))), Some(0));
    assert_eq!(first(&r, at(8080, Probe::domain("x.test"))), None);
    // Neither the outer domain nor the merged ip_cidr.
    assert_eq!(first(&r, at(9999, Probe::domain("nothing.test"))), None);
    assert_eq!(first(&r, at(9999, Probe::ip("198.51.100.1"))), None);
}

#[test]
fn inverted_single_rule_set_is_not_merged() {
    let mut r = router(
        "[[rules]]\nport = 443\nrule_set = \"inv\"\noutbound = \"direct\"\n",
        &["inv"],
    );
    let inv = RuleSet::from_json(br#"{"version":3,"rules":[{"domain":"a.test","invert":true}]}"#)
        .unwrap();
    r.set_rule_set(0, Arc::new(inv));
    assert_eq!(first(&r, Probe::domain("b.test")), Some(0));
    assert_eq!(first(&r, Probe::domain("a.test")), None);
    assert_eq!(
        first(
            &r,
            Probe {
                port: 80,
                ..Probe::domain("b.test")
            }
        ),
        None
    );
}

#[test]
fn source_address_group() {
    let r = router(
        r#"
        [[rules]]
        source_ip_cidr = "192.0.2.0/24"
        source_ip_is_private = true
        outbound = "direct"
        "#,
        &[],
    );
    let from = |source| Probe {
        source,
        ..Probe::ip("8.8.8.8")
    };
    assert_eq!(first(&r, from("192.0.2.5:1")), Some(0));
    assert_eq!(first(&r, from("10.0.0.1:1")), Some(0));
    assert_eq!(first(&r, from("203.0.113.9:1")), None);
}

#[test]
fn ip_version_tests_an_ip_destination() {
    let r = router(
        r#"
        [[rules]]
        ip_version = 6
        outbound = "direct"

        [[rules]]
        ip_version = 4
        outbound = "v4"
        "#,
        &[],
    );
    assert_eq!(first(&r, Probe::ip("2001:db8::1")), Some(0));
    assert_eq!(first(&r, Probe::ip("192.0.2.1")), Some(1));
    // A domain has no IP version, resolved or not (as in sing-box).
    let resolved = ["2001:db8::1".parse().unwrap()];
    assert_eq!(
        first(
            &r,
            Probe {
                resolved: &resolved,
                ..Probe::domain("a.test")
            }
        ),
        None
    );
}

#[test]
fn icmp_is_a_network_no_connection_has() {
    let r = router(
        r#"
        [[rules]]
        network = "icmp"
        outbound = "direct"

        [[rules]]
        network = ["udp", "icmp"]
        outbound = "v4"
        "#,
        &[],
    );
    assert_eq!(first(&r, Probe::ip("192.0.2.1")), None);
    assert_eq!(
        first(
            &r,
            Probe {
                network: Network::Udp,
                ..Probe::ip("192.0.2.1")
            }
        ),
        Some(1)
    );
}

#[test]
fn sniffed_domain_and_protocol() {
    let r = router(
        r#"
        [[rules]]
        domain = "sni.test"
        outbound = "direct"

        [[rules]]
        protocol = "tls"
        outbound = "v4"
        "#,
        &[],
    );
    let sniffed = |sniffed, protocol, probe| Probe {
        sniffed_domain: sniffed,
        protocol,
        ..probe
    };
    let tls = Some(Protocol::Tls);
    assert_eq!(
        first(&r, sniffed(Some("sni.test"), tls, Probe::ip("192.0.2.1"))),
        Some(0)
    );
    // The sniffed name takes precedence over a domain destination.
    assert_eq!(
        first(
            &r,
            sniffed(Some("sni.test"), tls, Probe::domain("other.test"))
        ),
        Some(0)
    );
    assert_eq!(
        first(
            &r,
            sniffed(Some("other.test"), tls, Probe::domain("sni.test"))
        ),
        Some(1)
    );
    assert_eq!(
        first(
            &r,
            sniffed(None, Some(Protocol::Http), Probe::domain("other.test"))
        ),
        None
    );
    assert_eq!(first(&r, Probe::domain("other.test")), None);
}

#[test]
fn capitals_in_domain_entries_still_match() {
    let mut r = router(
        r#"
        [[rules]]
        domain_suffix = "Ads.Example.COM"
        domain_keyword = "TRACK"
        outbound = "direct"

        [[rules]]
        rule_set = "set"
        outbound = "v4"
        "#,
        &["set"],
    );
    let set = RuleSet::from_json(
        br#"{"version":3,"rules":[{"domain":"Exact.TEST","domain_keyword":"Promo"}]}"#,
    )
    .unwrap();
    r.set_rule_set(0, Arc::new(set));
    assert_eq!(first(&r, Probe::domain("x.ads.example.com")), Some(0));
    assert_eq!(first(&r, Probe::domain("tracker.net")), Some(0));
    assert_eq!(first(&r, Probe::domain("exact.test")), Some(1));
    assert_eq!(first(&r, Probe::domain("promotion.net")), Some(1));
}

#[test]
fn logical_nesting_is_bounded() {
    let nested = |depth: usize| {
        let mut rule = RuleOptions {
            domain: vec!["a.test".into()],
            ..RuleOptions::default()
        };
        for _ in 0..depth {
            rule = RuleOptions {
                kind: Some("logical".into()),
                mode: Some("and".into()),
                rules: vec![rule],
                ..RuleOptions::default()
            };
        }
        rule.outbound = Some("direct".into());
        Router::compile(&[rule], &[], OUTBOUNDS)
    };
    let r = nested(32).unwrap();
    assert_eq!(first(&r, Probe::domain("a.test")), Some(0));
    assert!(
        nested(33)
            .unwrap_err()
            .to_string()
            .contains("nested too deep")
    );
}

#[test]
fn ip_cidr_can_match_the_source() {
    let mut r = router(
        r#"
        [[rules]]
        rule_set = "clients"
        rule_set_ip_cidr_match_source = true
        outbound = "direct"
        "#,
        &["clients"],
    );
    let clients = Arc::new(
        RuleSet::from_json(br#"{"version":1,"rules":[{"ip_cidr":"203.0.113.0/24"}]}"#).unwrap(),
    );
    r.set_rule_set(0, Arc::clone(&clients));
    assert!(Arc::ptr_eq(&r.rule_sets()[0], &clients));
    assert_eq!(first(&r, Probe::ip("8.8.8.8")), Some(0));
    assert_eq!(
        first(
            &r,
            Probe {
                source: "192.0.2.1:1",
                ..Probe::ip("203.0.113.1")
            }
        ),
        None
    );
}

#[test]
fn rule_without_conditions_matches_everything() {
    let r = router("[[rules]]\noutbound = \"v4\"\n", &[]);
    assert_eq!(first(&r, Probe::ip("192.0.2.1")), Some(0));
}

#[test]
fn empty_rule_set_matches_nothing() {
    let r = router(
        "[[rules]]\nrule_set = \"later\"\noutbound = \"direct\"\n",
        &["later"],
    );
    assert_eq!(first(&r, Probe::domain("a.test")), None);
}

#[test]
fn rule_sets_count_their_entries() {
    let set = RuleSet::from_json(
        br#"{"version":3,"rules":[
            {"domain":["a.test","b.test"],"domain_suffix":[".c.test"],"port":[443]},
            {"type":"logical","mode":"or","rules":[{"ip_cidr":["192.0.2.0/24"]}]}
        ]}"#,
    )
    .unwrap();
    assert_eq!((set.len(), set.entries()), (2, 5));
    assert_eq!(RuleSet::empty().entries(), 0);
}

#[test]
fn non_final_actions_continue() {
    let r = router(
        r#"
        [[rules]]
        action = "sniff"

        [[rules]]
        action = "resolve"
        strategy = "prefer_ipv4"

        [[rules]]
        ip_is_private = true
        action = "reject"

        [[rules]]
        action = "route-options"
        udp_timeout = "1m"
        "#,
        &[],
    );
    let resolved = ["10.1.2.3".parse().unwrap()];
    let probe = Probe::domain("intranet.test");
    let steps: Vec<_> = probe.with(|md| {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some((i, action)) = r.first_match(from, md) {
            out.push(i);
            if matches!(action, Action::Route { .. } | Action::Reject(_)) {
                break;
            }
            from = i + 1;
        }
        out
    });
    assert_eq!(steps, [0, 1, 3]);
    let with_resolved = Probe {
        resolved: &resolved,
        ..probe
    };
    let action = with_resolved.with(|md| r.first_match(2, md).map(|(_, a)| a.clone()));
    assert!(matches!(action, Some(Action::Reject(_))));
}

#[test]
fn route_options_values() {
    let action = |options: &str| {
        let r = router(
            &format!("[[rules]]\naction = \"route-options\"\n{options}\n"),
            &[],
        );
        Probe::domain("a.test").with(|md| match r.first_match(0, md) {
            Some((_, Action::RouteOptions(o))) => o.clone(),
            other => panic!("{options}: {other:?}"),
        })
    };
    for (written, host) in [
        ("Example.COM", Host::Domain("example.com".into())),
        ("_svc.Example.", Host::Domain("_svc.example".into())),
        ("192.0.2.1", Host::Ip("192.0.2.1".parse().unwrap())),
        ("2001:db8::1", Host::Ip("2001:db8::1".parse().unwrap())),
    ] {
        let o = action(&format!("override_address = {written:?}"));
        assert_eq!(o.override_address, Some(host), "{written}");
    }
    let longest = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert_eq!(longest.len(), 253);
    assert!(
        action(&format!("override_address = {longest:?}"))
            .override_address
            .is_some()
    );
    // fallback_delay 0: no wait between attempts, as tcp.fallback_delay = "0".
    assert_eq!(
        action("fallback_delay = \"0\"").fallback_delay,
        Some(Duration::ZERO)
    );
    let reject = router("[[rules]]\naction = \"reject\"\nno_drop = false\n", &[]);
    Probe::domain("a.test").with(|md| {
        assert_eq!(
            reject.first_match(0, md).map(|(_, a)| a.clone()),
            Some(Action::Reject(Reject {
                method: RejectMethod::Default,
                no_drop: false
            }))
        );
    });
}

#[test]
fn action_values_sing_box_would_ignore_are_errors() {
    let cases = [
        // 0 is not "unset" as in sing-box: it would never wait, or dial port 0.
        (
            "[[rules]]\naction = \"resolve\"\ntimeout = \"0s\"\n",
            "timeout must be positive",
        ),
        (
            "[[rules]]\naction = \"sniff\"\ntimeout = \"0\"\n",
            "timeout must be positive",
        ),
        (
            "[[rules]]\naction = \"route-options\"\nudp_timeout = \"0ms\"\n",
            "udp_timeout must be positive",
        ),
        (
            "[[rules]]\noutbound = \"direct\"\noverride_port = 0\n",
            "override_port must not be 0",
        ),
        // A field of another action is an error even when false.
        (
            "[[rules]]\noutbound = \"direct\"\nno_drop = false\n",
            "no_drop does not apply",
        ),
        (
            "[[rules]]\naction = \"sniff\"\ndisable_cache = false\n",
            "disable_cache does not apply",
        ),
        (
            "[[rules]]\ntype = \"logical\"\nmode = \"and\"\nrules = [{ domain = \"a\", no_drop = false }]\noutbound = \"direct\"\n",
            "no_drop: sub-rules take no action",
        ),
        (
            "[[rules]]\noutbound = \"direct\"\nport = \"443\"\n",
            "a value or a list of values",
        ),
    ];
    for (text, expected) in cases {
        let error = compile_error(text);
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

#[test]
fn override_address_must_be_a_host() {
    for (address, expected) in [
        ("1.2.3.4:80", "without brackets or a port"),
        ("[::1]", "without brackets or a port"),
        ("192.0.2.1.", "without a final dot"),
        ("127.1", "all-digit label"),
        ("10.0.0.01", "all-digit label"),
        ("fe80::1%eth0", "not an IP address or host name"),
        ("a.test:", "not an IP address or host name"),
        ("", "not an IP address or host name"),
        ("a..b", "not an IP address or host name"),
        ("a b.test", "not an IP address or host name"),
        ("a/b.test", "not an IP address or host name"),
        (".", "not an IP address or host name"),
        (&"a".repeat(64), "not an IP address or host name"),
        (&["a"; 128].join("."), "not an IP address or host name"),
    ] {
        let text =
            format!("[[rules]]\naction = \"route-options\"\noverride_address = {address:?}\n");
        let error = compile_error(&text);
        assert!(error.contains(expected), "{address:?}: {error}");
    }
}

#[test]
fn invalid_rules_are_named() {
    let cases = [
        (
            "[[rules]]\ndomain = \"a\"\noutbund = \"direct\"\n",
            "outbund",
        ),
        (
            "[[rules]]\ndomain = \"a\"\n",
            "route action needs an outbound",
        ),
        (
            "[[rules]]\ndomain = \"a\"\noutbound = \"nope\"\n",
            "outbound \"nope\" not found",
        ),
        (
            "[[rules]]\ndomain = \"a\"\naction = \"reject\"\noutbound = \"direct\"\n",
            "outbound does not apply",
        ),
        (
            "[[rules]]\naction = \"reject\"\nmethod = \"drop\"\nno_drop = true\n",
            "no_drop does not apply",
        ),
        (
            "[[rules]]\ntype = \"logical\"\nrules = [{ domain = \"a\" }]\noutbound = \"direct\"\n",
            "needs a mode",
        ),
        (
            "[[rules]]\ntype = \"logical\"\nmode = \"and\"\nrules = [{ domain = \"a\", outbound = \"direct\" }]\noutbound = \"direct\"\n",
            "rules[0]: rules[0]: outbound: sub-rules take no action",
        ),
        (
            "[[rules]]\nrules = [{ domain = \"a\" }]\noutbound = \"direct\"\n",
            "mode and rules belong",
        ),
        (
            "[[rules]]\nmode = \"or\"\ndomain = \"a\"\noutbound = \"direct\"\n",
            "mode and rules belong",
        ),
        (
            "[[rules]]\nrule_set = \"nope\"\noutbound = \"direct\"\n",
            "rule-set \"nope\" not found",
        ),
        (
            "[[rules]]\nip_cidr = \"10.0.0.0/33\"\noutbound = \"direct\"\n",
            "ip_cidr: 0: invalid prefix",
        ),
        (
            "[[rules]]\ndomain_regex = \"(\"\noutbound = \"direct\"\n",
            "domain_regex",
        ),
        (
            "[[rules]]\ndomain = \"a\"\naction = \"hijack-dns\"\n",
            "not supported",
        ),
        (
            "[[rules]]\ndomain = \"a\"\naction = \"sniff\"\nsniffer = \"ssh\"\n",
            "sniffer \"ssh\"",
        ),
        (
            "[[rules]]\ndomain = \"a\"\naction = \"route-options\"\n",
            "sets nothing",
        ),
        (
            "[[rules]]\nprotocol = \"tls\"\naction = \"resolve\"\ntimeout = \"5\"\n",
            "timeout: invalid duration",
        ),
    ];
    for (text, expected) in cases {
        let error = compile_error(text);
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

/// The same rules as JSON source and as `.srs` compiled by sing-box 1.14.7,
/// versions 1 to 5 (`tests/data`), must agree with each other and with the
/// expected results.
#[test]
#[allow(clippy::too_many_lines)] // one table of probes
fn binary_rule_sets_match_their_sources() {
    let tcp = |domain| Probe::domain(domain);
    let expected: &[(Probe<'_>, bool)] = &[
        (tcp("exact.example"), true),
        (tcp("a.exact.example"), false),
        (tcp("root.example"), true),
        (tcp("x.root.example"), true),
        (tcp("xroot.example"), false),
        (tcp("a.dot.example"), true),
        (tcp("dot.example"), false),
        (tcp("akwdb.test"), true),
        (tcp("re12.example"), true),
        (tcp("re.example"), false),
        (Probe::ip("198.51.100.7"), true),
        (Probe::ip("2001:db8:1::5"), true),
        (Probe::ip("2001:db8:2::5"), false),
        (
            Probe {
                source: "192.0.2.5:1",
                port: 8443,
                ..tcp("z.test")
            },
            true,
        ),
        (
            Probe {
                source: "192.0.2.5:1",
                port: 9005,
                ..tcp("z.test")
            },
            true,
        ),
        (
            Probe {
                source: "192.0.2.5:1",
                port: 9011,
                ..tcp("z.test")
            },
            false,
        ),
        (
            Probe {
                network: Network::Udp,
                source: "198.18.0.1:5353",
                port: 1,
                ..tcp("z.test")
            },
            true,
        ),
        (
            Probe {
                network: Network::Udp,
                source: "198.18.0.1:61000",
                port: 1,
                ..tcp("z.test")
            },
            true,
        ),
        (
            Probe {
                network: Network::Udp,
                source: "198.18.0.1:1234",
                port: 1,
                ..tcp("z.test")
            },
            false,
        ),
        (
            Probe {
                network: Network::Udp,
                port: 2,
                ..tcp("z.test")
            },
            true,
        ),
        (tcp("b.and.example"), true),
        (
            Probe {
                port: 80,
                ..tcp("b.and.example")
            },
            false,
        ),
        (tcp("never.example"), false),
        (tcp("nt.example"), false),
        (tcp("dia.example"), false),
        (tcp("pnr.example"), false),
        (tcp("\u{65e5}\u{672c}.example"), true),
        (tcp("xn--fiqs8s.example"), true),
    ];
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");
    for version in 1..=5 {
        let json = std::fs::read(format!("{dir}/v{version}.json")).unwrap();
        let srs = std::fs::read(format!("{dir}/v{version}.srs")).unwrap();
        let from_json = RuleSet::from_json(&json).unwrap();
        let from_srs = RuleSet::from_binary(&srs).unwrap();
        assert_eq!(from_srs.len(), from_json.len(), "v{version}");
        assert_eq!(
            from_srs.client_only_fields(),
            from_json.client_only_fields(),
            "v{version}"
        );
        let mut r = router(
            "[[rules]]\nrule_set = [\"set\"]\noutbound = \"direct\"\n",
            &["set"],
        );
        let mut r2 = r.clone();
        r.set_rule_set(0, Arc::new(from_json));
        r2.set_rule_set(0, Arc::new(from_srs));
        for (i, (probe, want)) in expected.iter().enumerate() {
            assert_eq!(
                first(&r, *probe).is_some(),
                *want,
                "v{version} json probe {i}"
            );
            assert_eq!(
                first(&r2, *probe).is_some(),
                *want,
                "v{version} srs probe {i}"
            );
        }
    }
}

/// The inflated body of a binary rule-set, with its version byte.
fn srs_body(bytes: &[u8]) -> (u8, Vec<u8>) {
    assert_eq!(&bytes[..3], b"SRS");
    let body = miniz_oxide::inflate::decompress_to_vec_zlib(&bytes[4..]).expect("zlib");
    (bytes[3], body)
}

/// The fixtures' `.srs` and `.decompiled.json` files are sing-box 1.14.7
/// `rule-set compile` and `decompile` output.
#[test]
fn compile_and_decompile_match_sing_box() {
    for name in ["v1", "v2", "v3", "v4", "v5", "items"] {
        let data = |ext: &str| {
            std::fs::read(format!(
                "{}/tests/data/{name}.{ext}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("fixture")
        };
        let source = PlainRuleSet::from_json(&data("json")).expect(name);
        let sing_box = data("srs");
        let compiled = source.to_binary().expect(name);
        assert_eq!(srs_body(&compiled), srs_body(&sing_box), "{name}: compile");
        let decompiled = PlainRuleSet::from_binary(&sing_box).expect(name);
        assert_eq!(
            decompiled.to_json(),
            String::from_utf8(data("decompiled.json")).expect("utf-8"),
            "{name}: decompile"
        );
        let again = decompiled.to_binary().expect(name);
        assert_eq!(srs_body(&again), srs_body(&sing_box), "{name}: round trip");
    }
}

#[test]
fn compile_refuses_what_would_not_load() {
    let compile = |json: &str| {
        PlainRuleSet::from_json(json.as_bytes())
            .and_then(|set| set.to_binary())
            .map_err(|e| e.to_string())
    };
    assert!(compile(r#"{"version":3,"rules":[{"domain_regex":"("}]}"#).is_err());
    assert!(
        compile(r#"{"version":3,"rules":[{"domain":[""]}]}"#)
            .unwrap_err()
            .contains("empty")
    );
    assert!(compile(r#"{"version":6,"rules":[]}"#).is_err());
    let err = compile(r#"{"version":3,"rules":[{"default_interface_address":"10.0.0.0/8"}]}"#);
    assert!(err.unwrap_err().contains("version 4"));
    let err = compile(r#"{"version":3,"rules":[{"query_type":"NOPE"}]}"#);
    assert!(err.unwrap_err().contains("query type"));
    // Version 5 without package_name_regex is written as version 2.
    let set = compile(r#"{"version":5,"rules":[{"domain":"a.com"}]}"#).expect("compiles");
    assert_eq!(set[3], 2);
    // Each version-3 item alone keeps version 3.
    for rule in [
        r#"{"network_is_expensive":true}"#,
        r#"{"network_is_constrained":true}"#,
    ] {
        let set = compile(&format!(r#"{{"version":3,"rules":[{rule}]}}"#)).expect(rule);
        assert_eq!(set[3], 3, "{rule}");
    }
    // Each version-4 item alone keeps version 4; an empty map does not.
    for rule in [
        r#"{"default_interface_address":"10.0.0.0/8"}"#,
        r#"{"network_interface_address":{"wifi":"10.0.0.0/8"}}"#,
    ] {
        let set = compile(&format!(r#"{{"version":4,"rules":[{rule}]}}"#)).expect(rule);
        assert_eq!(set[3], 4, "{rule}");
    }
    let set =
        compile(r#"{"version":4,"rules":[{"network_interface_address":{},"domain":"a.com"}]}"#)
            .expect("compiles");
    assert_eq!(set[3], 2);
    let unversioned = PlainRuleSet {
        version: 0,
        rules: Vec::new(),
    };
    assert!(unversioned.to_binary().is_err());
    assert!(PlainRuleSet::from_json(br#"{"version":0,"rules":[]}"#).is_err());
    // A long entry with a control character is quoted escaped and cut
    // short: remote content must not forge or flood log lines.
    let forged = format!(
        r#"{{"version":3,"rules":[{{"domain":"\nWARN {}"}}]}}"#,
        "a".repeat(300)
    );
    let err = compile(&forged).unwrap_err();
    assert!(
        err.contains(r#""\nWARN aaaaaaaaaa"...: control character"#),
        "{err}"
    );
    // Entries no name can match, or that would corrupt the binary trie.
    for entry in ["a\rb", "a\nb", &"a".repeat(256)] {
        let json = format!(r#"{{"version":3,"rules":[{{"domain_suffix":{entry:?}}}]}}"#);
        assert!(compile(&json).is_err(), "{entry}");
    }
    assert!(
        compile(&format!(
            r#"{{"version":3,"rules":[{{"domain":"{}"}}]}}"#,
            "a".repeat(255)
        ))
        .is_ok()
    );
}

#[test]
fn rule_set_sources_are_budgeted() {
    let regex_rules = |n: usize| {
        let rules = vec![r#"{"domain_regex":"a"}"#; n].join(",");
        format!(r#"{{"version":3,"rules":[{rules}]}}"#)
    };
    assert!(RuleSet::from_json(regex_rules(8).as_bytes()).is_ok());
    let err = RuleSet::from_json(regex_rules(9).as_bytes()).unwrap_err();
    assert!(err.to_string().contains("domain_regex"), "{err}");
    let mut big = br#"{"version":3,"rules":[]}"#.to_vec();
    big.resize(16 << 20, b' ');
    assert!(PlainRuleSet::from_json(&big).is_ok());
    big.push(b' ');
    let err = PlainRuleSet::from_json(&big).unwrap_err();
    assert!(err.to_string().contains("16 MiB"), "{err}");
    // Logical nesting: a leaf 32 levels down loads, 33 does not.
    let nested = |depth: usize| {
        let mut rule = r#"{"domain":"a.test"}"#.to_owned();
        for _ in 0..depth {
            rule = format!(r#"{{"type":"logical","mode":"and","rules":[{rule}]}}"#);
        }
        RuleSet::from_json(format!(r#"{{"version":3,"rules":[{rule}]}}"#).as_bytes())
    };
    assert!(nested(32).is_ok());
    assert!(nested(33).unwrap_err().to_string().contains("too deep"));
}

#[test]
fn rule_set_json_is_counted_before_parsing() {
    let empty_rules = |n: usize| {
        let rules = vec!["{}"; n].join(",");
        PlainRuleSet::from_json(format!(r#"{{"version":3,"rules":[{rules}]}}"#).as_bytes())
    };
    assert!(empty_rules(8192).is_ok());
    let err = empty_rules(8193).unwrap_err().to_string();
    assert!(err.contains("more than 8193 objects"), "{err}");
    // A value follows each `[`, `{` and `,`: n ports and the root's are n + 4.
    let max_values = 1_000_000 + 64 * 4096;
    let ports = |n: usize| {
        let ports = vec!["1"; n].join(",");
        RuleSet::from_json(format!(r#"{{"version":3,"rules":[{{"port":[{ports}]}}]}}"#).as_bytes())
    };
    let err = ports(max_values - 4).unwrap_err().to_string();
    assert!(err.contains("list entries"), "{err}");
    let err = ports(max_values - 3).unwrap_err().to_string();
    assert!(err.contains("objects or"), "{err}");
    // Brackets, braces, commas and escaped quotes inside strings are text.
    let keyword = r#"\"{[,"#.repeat(9000);
    let json = format!(r#"{{"version":3,"rules":[{{"domain_keyword":"{keyword}"}}]}}"#);
    assert!(RuleSet::from_json(json.as_bytes()).is_ok());
}

#[test]
fn errors_quote_remote_text_short() {
    for (rule, quoted) in [
        (
            r#""port_range":"1:LONG""#,
            r#"bad port range "1:aaaaaaaaaaaaaa"..."#,
        ),
        (
            r#""ip_cidr":"LONG""#,
            r#"invalid prefix "aaaaaaaaaaaaaaaa"..."#,
        ),
        (r#""network":"\nLONG""#, r#"network "\naaaaaaaaaaaaaaa"..."#),
        (
            r#""type":"LONG""#,
            r#"unknown rule type "aaaaaaaaaaaaaaaa"..."#,
        ),
        (
            r#""type":"logical","mode":"LONG","rules":[{"domain":"a"}]"#,
            r#"unknown logical mode "aaaaaaaaaaaaaaaa"..."#,
        ),
        (
            r#""domain_regex":["a","(\nLONG"]"#,
            r#"domain_regex[1] "(\naaaaaaaaaaaaaa"...: unclosed group"#,
        ),
        (
            r#""type":"logical","mode":"or","rules":[{"domain":"a"},{"domain_regex":["\\w{2000}","(LONG"]}]"#,
            r#"rules[0]: rules[1]: domain_regex[1] "(aaaaaaaaaaaaaaa"...: unclosed group"#,
        ),
    ] {
        let rule = rule.replace("LONG", &"a".repeat(1000));
        let json = format!(r#"{{"version":3,"rules":[{{{rule}}}]}}"#);
        let err = RuleSet::from_json(json.as_bytes()).unwrap_err().to_string();
        assert!(err.contains(quoted) && err.len() < 100, "{err}");
    }
    // Compiling names a bad JSON value once, quoted, and an array by kind.
    for (rule, expected) in [
        (
            r#"{"network_interface_address":{"wifiX":"10.0.0.0/8"}}"#,
            r#"unknown interface type "wifiX""#,
        ),
        (
            r#"{"query_type":["BOGUS"]}"#,
            r#"unknown DNS query type "BOGUS""#,
        ),
        (
            r#"{"query_type":[["A"]]}"#,
            "unknown DNS query type an array",
        ),
    ] {
        let json = format!(r#"{{"version":4,"rules":[{rule}]}}"#);
        let plain = PlainRuleSet::from_json(json.as_bytes()).unwrap();
        let err = plain.to_binary().unwrap_err().to_string();
        assert!(err.contains(expected), "{err}");
    }
}

#[test]
fn client_only_entries_are_budgeted() {
    let ports = vec!["1"; 999_999].join(",");
    let json =
        format!(r#"{{"version":3,"rules":[{{"port":[{ports}],"process_name":["a","b"]}}]}}"#);
    let err = RuleSet::from_json(json.as_bytes()).unwrap_err().to_string();
    assert!(err.contains("list entries"), "{err}");
}

#[test]
fn regex_bytes_are_budgeted() {
    let set = |len: usize| {
        let pattern = "a".repeat(len / 2);
        let rest = "b".repeat(len - len / 2);
        RuleSet::from_json(
            format!(r#"{{"version":3,"rules":[{{"domain_regex":["{pattern}","{rest}"]}}]}}"#)
                .as_bytes(),
        )
    };
    assert!(set(16 << 10).is_ok());
    let err = set((16 << 10) + 1).unwrap_err().to_string();
    assert!(err.contains("bytes of domain_regex"), "{err}");
}

#[test]
fn compile_refuses_a_legacy_set_over_budget() {
    // Version 1 writes each domain_suffix as two trie keys.
    let suffixes: Vec<String> = (0..500_001).map(|i| format!("s{i}.test")).collect();
    let json = serde_json::json!({ "version": 1, "rules": [{ "domain_suffix": suffixes }] });
    let plain = PlainRuleSet::from_json(json.to_string().as_bytes()).unwrap();
    let err = plain.to_binary().unwrap_err().to_string();
    assert!(err.contains("would not load"), "{err}");
}

/// The fixture with every item type loads, not only decompiles: the two
/// decoders of `.srs` items agree on what exists.
#[test]
fn every_item_type_loads() {
    let srs = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/items.srs")).unwrap();
    let set = RuleSet::from_binary(&srs).unwrap();
    let plain = PlainRuleSet::from_binary(&srs).unwrap();
    assert_eq!(set.len(), plain.rules.len());
    let json = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/items.json"
    ))
    .unwrap();
    let from_json = RuleSet::from_json(&json).unwrap();
    assert_eq!(set.client_only_fields(), from_json.client_only_fields());
    assert!(set.client_only_fields().contains(&"query_type"));
}

/// A trie spanning several bitmap words, with counts over one uvarint byte.
#[test]
fn larger_binary_sets_round_trip() {
    let names: Vec<String> = (0..300).map(|i| format!("n{i}.example")).collect();
    let json = serde_json::json!({ "version": 3, "rules": [{ "domain": names, "domain_keyword": "k".repeat(200) }] });
    let binary = PlainRuleSet::from_json(json.to_string().as_bytes())
        .unwrap()
        .to_binary()
        .unwrap();
    let set = RuleSet::from_binary(&binary).unwrap();
    let md = |name| Metadata {
        network: Network::Tcp,
        source: "192.0.2.1:1".parse().unwrap(),
        destination: Destination::Domain(name, 1),
        sniffed_domain: None,
        protocol: None,
        resolved: &[],
    };
    for name in &names {
        assert_eq!(set.matching_rules(&md(name)), [0], "{name}");
    }
    assert_eq!(set.matching_rules(&md("n300.example")), [0usize; 0]);
    assert_eq!(
        set.matching_rules(&md(&format!("a{}b", "k".repeat(200)))),
        [0]
    );
}

#[test]
fn matching_rules_lists_every_match() {
    let set = RuleSet::from_json(
        br#"{"version":3,"rules":[{"domain_suffix":"example.com"},{"ip_cidr":"10.0.0.0/8"},{"domain_keyword":"exam"}]}"#,
    )
    .expect("set");
    let md = |destination| Metadata {
        network: Network::Tcp,
        source: "0.0.0.0:0".parse().expect("address"),
        destination,
        sniffed_domain: None,
        protocol: None,
        resolved: &[],
    };
    assert_eq!(
        set.matching_rules(&md(Destination::Domain("www.example.com", 0))),
        [0, 2]
    );
    assert_eq!(
        set.matching_rules(&md(Destination::Ip("10.1.2.3:0".parse().expect("address")))),
        [1]
    );
}
