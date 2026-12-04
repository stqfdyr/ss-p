//! Rule-set files may come from a remote URL: both formats must reject
//! anything malformed without panicking, and whatever loads must be matchable.
#![no_main]

use std::{net::SocketAddr, sync::Arc};

use libfuzzer_sys::fuzz_target;
use ssp_route::{Destination, Metadata, Network, Router, RuleOptions, RuleSet};

fuzz_target!(|data: &[u8]| {
    for set in [RuleSet::from_binary(data), RuleSet::from_json(data)] {
        let Ok(set) = set else { continue };
        let rules = [RuleOptions {
            rule_set: vec!["s".into()],
            outbound: Some("d".into()),
            ..RuleOptions::default()
        }];
        let Ok(mut router) = Router::compile(&rules, &["s"], &["d"]) else {
            continue;
        };
        router.set_rule_set(0, Arc::new(set));
        let source: SocketAddr = "192.0.2.1:5353".parse().expect("address");
        for destination in [
            Destination::Domain("www.example.com", 443),
            Destination::Ip("198.51.100.1:53".parse().expect("address")),
            Destination::Ip("[2001:db8::1]:80".parse().expect("address")),
        ] {
            let md = Metadata {
                network: Network::Udp,
                source,
                destination,
                sniffed_domain: None,
                protocol: None,
                resolved: &[],
            };
            let _ = router.first_match(0, &md);
        }
    }
});
