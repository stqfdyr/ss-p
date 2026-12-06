//! IP sets as sorted, merged ranges; lookups are a binary search.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{Error, Result, error::quoted};

/// Inclusive address ranges.
pub(crate) type Range4 = (u32, u32);
pub(crate) type Range6 = (u128, u128);

/// A set of IPv4 and IPv6 addresses. IPv4-mapped IPv6 addresses are IPv6
/// here: callers unmap before asking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct IpSet {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl IpSet {
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => in_ranges(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => in_ranges(&self.v6, u128::from(ip)),
        }
    }

    /// The merged ranges, IPv4 then IPv6, each sorted.
    pub(crate) fn ranges(&self) -> (&[Range4], &[Range6]) {
        (&self.v4, &self.v6)
    }

    #[cfg(test)]
    pub(crate) fn range_count(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

fn in_ranges<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> bool {
    let after = ranges.partition_point(|&(start, _)| start <= x);
    after > 0 && ranges[after - 1].1 >= x
}

#[derive(Debug, Default)]
pub(crate) struct IpSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSetBuilder {
    pub(crate) fn add_prefix(&mut self, ip: IpAddr, bits: u8) -> Result<()> {
        match ip {
            IpAddr::V4(ip) => {
                if bits > 32 {
                    return Err(Error::new(format!("prefix length {bits} over 32")));
                }
                let host = u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
                let start = u32::from(ip) & !host;
                self.v4.push((start, start | host));
            }
            IpAddr::V6(ip) => {
                if bits > 128 {
                    return Err(Error::new(format!("prefix length {bits} over 128")));
                }
                let host = u128::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
                let start = u128::from(ip) & !host;
                self.v6.push((start, start | host));
            }
        }
        Ok(())
    }

    /// Adds `from..=to`; an inverted range adds nothing.
    pub(crate) fn add_range4(&mut self, from: u32, to: u32) {
        if from <= to {
            self.v4.push((from, to));
        }
    }

    pub(crate) fn add_range6(&mut self, from: u128, to: u128) {
        if from <= to {
            self.v6.push((from, to));
        }
    }

    pub(crate) fn build(self) -> IpSet {
        IpSet {
            v4: merge(self.v4).into_boxed_slice(),
            v6: merge(self.v6).into_boxed_slice(),
        }
    }
}

trait Successor: Copy + Ord {
    fn next(self) -> Option<Self>;
}

impl Successor for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Successor for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

/// Sorts and joins overlapping or adjacent ranges.
fn merge<T: Successor>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = out.last_mut()
            && last.1.next().is_none_or(|after| start <= after)
        {
            last.1 = last.1.max(end);
            continue;
        }
        out.push((start, end));
    }
    out.shrink_to_fit();
    out
}

/// The fewest CIDR prefixes covering the set, IPv4 first, in address order
/// (go4.org/netipx `IPRange.Prefixes`).
pub(crate) fn prefixes(set: &IpSet) -> Vec<String> {
    let mut out = Vec::new();
    for &(from, to) in &*set.v4 {
        split(u128::from(from), u128::from(to), 32, &mut |start, bits| {
            let start = u32::try_from(start).expect("IPv4 ranges split into IPv4 prefixes");
            out.push(format!("{}/{bits}", Ipv4Addr::from(start)));
        });
    }
    for &(from, to) in &*set.v6 {
        split(from, to, 128, &mut |start, bits| {
            out.push(format!("{}/{bits}", Ipv6Addr::from(start)));
        });
    }
    out
}

/// How many prefixes [`prefixes`] yields, and how many ranges they come from.
pub(crate) fn prefix_count(set: &IpSet) -> (usize, usize) {
    let mut count = 0;
    for &(from, to) in &*set.v4 {
        split(u128::from(from), u128::from(to), 32, &mut |_, _| count += 1);
    }
    for &(from, to) in &*set.v6 {
        split(from, to, 128, &mut |_, _| count += 1);
    }
    (count, set.v4.len() + set.v6.len())
}

/// Cuts `from..=to` (in a `width`-bit space) into aligned blocks, largest first.
fn split(mut from: u128, to: u128, width: u32, emit: &mut dyn FnMut(u128, u32)) {
    loop {
        // Host bits: bounded by the alignment of `from` and by what is left.
        let align = from.trailing_zeros().min(width);
        let span = to - from;
        let fit = if span == u128::MAX {
            128
        } else {
            (span + 1).ilog2()
        };
        let host = align.min(fit);
        emit(from, width - host);
        if host == 128 {
            return;
        }
        let last = from + ((1u128 << host) - 1);
        if last >= to {
            return;
        }
        from = last + 1;
    }
}

/// Parses `192.0.2.0/24`, `2001:db8::/32`, or a bare address (a full-length prefix).
/// Host bits under the prefix are ignored.
pub(crate) fn parse_prefix(text: &str) -> Result<(IpAddr, u8)> {
    let bad = || Error::new(format!("invalid prefix {}", quoted(text)));
    let (addr, bits) = match text.split_once('/') {
        Some((addr, bits)) => (addr, Some(bits)),
        None => (text, None),
    };
    let ip: IpAddr = addr.parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(bits) => {
            if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            bits.parse::<u8>().map_err(|_| bad())?
        }
        None => max,
    };
    if bits > max {
        return Err(bad());
    }
    Ok((ip, bits))
}

/// sing-box `N.IsPublicAddr` (Go `netip` classes): not private, loopback,
/// multicast, link-local unicast, interface-local multicast or unspecified.
/// CGNAT, documentation and reserved ranges count as public, as in sing-box.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !is_private_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            // Go's netip unmaps for every class except unspecified.
            Some(v4) => !is_private_v4(v4) || v4.is_unspecified(),
            None => !is_private_v6(ip),
        },
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_link_local()
        || ip.is_unspecified()
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    (first & 0xfe00) == 0xfc00 // unique local
        || ip.is_loopback()
        || ip.is_multicast()
        || (first & 0xffc0) == 0xfe80 // link-local unicast
        || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(prefixes: &[&str]) -> IpSet {
        let mut builder = IpSetBuilder::default();
        for prefix in prefixes {
            let (ip, bits) = parse_prefix(prefix).unwrap();
            builder.add_prefix(ip, bits).unwrap();
        }
        builder.build()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn prefixes_match_their_ranges() {
        let s = set(&[
            "10.0.0.0/8",
            "192.0.2.77/24",
            "2001:db8::/32",
            "203.0.113.5",
        ]);
        assert!(s.contains(ip("10.255.255.255")));
        assert!(!s.contains(ip("11.0.0.0")));
        assert!(s.contains(ip("192.0.2.0")));
        assert!(!s.contains(ip("192.0.3.0")));
        assert!(s.contains(ip("203.0.113.5")));
        assert!(!s.contains(ip("203.0.113.6")));
        assert!(s.contains(ip("2001:db8:ffff::1")));
        assert!(!s.contains(ip("2001:db9::")));
        assert!(!s.contains(ip("::ffff:10.0.0.1")));
    }

    #[test]
    fn overlapping_and_adjacent_ranges_merge() {
        let s = set(&[
            "10.0.0.0/9",
            "10.128.0.0/9",
            "10.1.0.0/16",
            "0.0.0.0/0",
            "::/0",
        ]);
        assert_eq!(s.range_count(), 2);
        assert!(s.contains(ip("255.255.255.255")));
        assert!(s.contains(ip("ffff::")));
    }

    #[test]
    fn ranges_split_into_the_fewest_prefixes() {
        let mut builder = IpSetBuilder::default();
        builder.add_range4(
            u32::from(Ipv4Addr::new(10, 0, 0, 1)),
            u32::from(Ipv4Addr::new(10, 0, 0, 6)),
        );
        builder.add_range4(0xffff_ff00, u32::MAX);
        builder.add_range6(0, u128::MAX);
        assert_eq!(
            prefixes(&builder.build()),
            [
                "10.0.0.1/32",
                "10.0.0.2/31",
                "10.0.0.4/31",
                "10.0.0.6/32",
                "255.255.255.0/24",
                "::/0"
            ]
        );
        assert_eq!(prefixes(&set(&["0.0.0.0/0"])), ["0.0.0.0/0"]);
    }

    #[test]
    fn prefix_syntax() {
        assert_eq!(parse_prefix("1.2.3.4/0").unwrap().1, 0);
        for bad in [
            "1.2.3.4/33",
            "::/129",
            "1.2.3/8",
            "1.2.3.4/",
            "1.2.3.4/+8",
            "fe80::1%eth0/64",
        ] {
            assert!(parse_prefix(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn public_matches_go_netip() {
        for private in [
            "10.1.1.1",
            "172.31.0.1",
            "192.168.0.1",
            "127.0.0.2",
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "fd00::1",
            "::1",
            "fe80::1",
            "ff02::1",
            "::",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip(private)), "{private}");
        }
        for public in [
            "8.8.8.8",
            "100.64.0.1",
            "0.1.2.3",
            "255.255.255.255",
            "2001:db8::1",
            "64:ff9b::a00:1",
            "::ffff:8.8.8.8",
            // Go's IsUnspecified does not unmap.
            "::ffff:0.0.0.0",
        ] {
            assert!(is_public(ip(public)), "{public}");
        }
    }
}
