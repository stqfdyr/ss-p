//! What keeps clients from an address: `outbound.block_private`, or the want of
//! a route.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use crate::stats::Unreached;

/// Why sending or connecting to `addr` failed with `e`. An error that does not
/// tell may have come of the want of a route (`EADDRNOTAVAIL`: IPv6 is turned
/// off, or no local port is left), so that is checked.
pub(crate) fn unreached(e: &io::Error, addr: SocketAddr) -> Unreached {
    match e.into() {
        Unreached::Other if !ssp_net::has_route(addr) => Unreached::NoRoute,
        why => why,
    }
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
        // IETF protocol assignments, benchmarking 2001:2::/48 among them.
        [0x2001, 0..=0x1ff, ..]
        // Documentation, twice.
        | [0x2001, 0xdb8, ..]
        | [0x3fff, 0..=0xfff, ..] => true,
        // All that is not global unicast, 2000::/3 (RFC 4291): unspecified,
        // loopback, IPv4-compatible, local-use NAT64 64:ff9b:1::/48 (RFC 8215;
        // where it embeds the IPv4 address varies by site), discard-only
        // 100::/64, SRv6 5f00::/16, unique, link and site local, multicast,
        // and what is unallocated.
        [first, ..] => !(0x2000..=0x3fff).contains(&first),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn an_error_that_says_little_has_the_route_checked() {
        use Unreached::{NoRoute, Other, Refused};
        let why = |addr: &str| {
            use io::ErrorKind::{AddrNotAvailable, ConnectionRefused, NetworkUnreachable};
            [NetworkUnreachable, ConnectionRefused, AddrNotAvailable]
                .map(|kind| unreached(&kind.into(), addr.parse().unwrap()))
        };
        assert_eq!(why("127.0.0.1:9"), [NoRoute, Refused, Other]);
        // Only a socket set up for broadcasts may send there.
        assert_eq!(why("255.255.255.255:9"), [NoRoute, Refused, NoRoute]);
        // Link-local without its interface, or no IPv6 at all.
        assert_eq!(why("[fe80::1]:9"), [NoRoute, Refused, NoRoute]);
    }

    /// The first and the last address of a block, or the address itself.
    fn ends(block: &str) -> [IpAddr; 2] {
        let Some((first, len)) = block.split_once('/') else {
            return [block.parse().unwrap(); 2];
        };
        let first: IpAddr = first.parse().unwrap();
        let len: u32 = len.parse().unwrap();
        let last = match first {
            IpAddr::V4(ip) => Ipv4Addr::from_bits(ip.to_bits() | u32::MAX >> len).into(),
            IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() | u128::MAX >> len).into(),
        };
        [first, last]
    }

    fn assert_refused(blocks: &[&str]) {
        for block in blocks {
            assert_eq!(ends(block).map(is_forbidden), [true; 2], "{block}");
        }
    }

    fn assert_reached(blocks: &[&str]) {
        for block in blocks {
            assert_eq!(ends(block).map(is_forbidden), [false; 2], "{block}");
        }
    }

    #[test]
    fn ipv4_blocks_end_where_the_registry_says() {
        assert_refused(&[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.0.8",
            "192.0.0.11",
            "192.0.2.0/24",
            "192.88.99.2",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ]);
        // What lies between them, and PCP and TURN anycast.
        assert_reached(&[
            "1.0.0.0/8",
            "9.0.0.0/8",
            "11.0.0.0/8",
            "100.0.0.0/10",
            "100.128.0.0/9",
            "126.0.0.0/8",
            "128.0.0.0/8",
            "169.253.0.0/16",
            "169.255.0.0/16",
            "172.0.0.0/12",
            "172.32.0.0/11",
            "192.0.0.9",
            "192.0.0.10",
            "192.0.1.0/24",
            "192.0.3.0/24",
            "192.88.99.0/31",
            "192.88.99.3",
            "192.167.0.0/16",
            "192.169.0.0/16",
            "198.16.0.0/15",
            "198.20.0.0/14",
            "198.51.99.0/24",
            "198.51.101.0/24",
            "203.0.112.0/24",
            "203.0.114.0/24",
            "223.0.0.0/8",
        ]);
    }

    #[test]
    fn ipv6_blocks_end_where_the_registry_says() {
        assert_refused(&[
            "::",
            "::1",
            "64:ff9b:1::/48",
            "100::/64",
            "100:0:0:1::/64",
            "2001:1::",
            "2001:1::4",
            "2001:2::/48",
            "2001:4:111::/48",
            "2001:4:113::/48",
            "2001:10::/28",
            "2001:40::/26",
            "2001:100::/24",
            "2001:db8::/32",
            "3fff::/20",
            "5f00::/16",
            "fc00::/7",
            "fe80::/10",
            // Site local, multicast, the rest outside 2000::/3.
            "fec0::/10",
            "ff00::/8",
            "1::/16",
            "100:0:0:2::/64",
            "200::/7",
            "1000::/4",
            "4000::/2",
            "e000::/4",
        ]);
        // What lies between them, and the exceptions in 2001::/23.
        assert_reached(&[
            "2000::/16",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::/32",
            "2001:4:112::/48",
            "2001:20::/28",
            "2001:30::/28",
            "2001:200::/23",
            "2001:db7::/32",
            "2001:db9::/32",
            "2606:4700::/32",
            "3ffe::/16",
            "3fff:1000::/20",
            "3fff:8000::/17",
        ]);
    }

    #[test]
    fn an_embedded_ipv4_address_decides() {
        assert_refused(&[
            // IPv4-mapped, IPv4-compatible and NAT64.
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.0/104",
            "::127.0.0.1",
            "::8.8.8.8",
            "64:ff9b::10.0.0.0/104",
            // 6to4 around 10.0.0.1 and 192.168.1.1.
            "2002:a00:1::/48",
            "2002:c0a8:101::/48",
            // Teredo: server 10.0.0.1; client 192.168.1.1 (inverted).
            "2001:0:a00:1::3f57:fefe",
            "2001:0:4136:e378:8000:63bf:3f57:fefe",
            // Teredo client 192.0.0.1: both halves inverted, not one.
            "2001:0:4136:e378:8000:63bf:3fff:fffe",
        ]);
        assert_reached(&[
            "::ffff:8.8.8.8",
            "64:ff9b::8.8.8.8",
            "2002:808:808::/48",
            // Teredo between two public addresses.
            "2001:0:4136:e378:8000:63bf:f7f7:f7f7",
        ]);
    }
}
