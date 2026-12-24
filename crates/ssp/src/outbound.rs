//! The addresses `outbound.block_private` keeps clients from.

use std::net::{IpAddr, Ipv4Addr};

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(clippy::too_many_lines, reason = "a list of cases")]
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
}
