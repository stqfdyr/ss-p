//! The first bytes of a client's stream are sniffed before any rule decides:
//! no input may panic, and a sniffed host is always a short ASCII name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp_route::{MAX_DOMAIN_LEN, Network, sniff};

fuzz_target!(|data: &[u8]| {
    for network in [Network::Tcp, Network::Udp] {
        if let Some((_, Some(host))) = sniff(network, data, &[]) {
            assert!(!host.is_empty() && host.len() <= MAX_DOMAIN_LEN);
            assert!(
                host.bytes()
                    .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
            );
        }
    }
});
