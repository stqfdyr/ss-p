//! The `nameserver` lines of resolv.conf(5).

use std::net::{IpAddr, Ipv6Addr};

/// The C library uses the first three name servers listed (resolv.conf(5)).
const MAXNS: usize = 3;

/// Name servers listed in resolv.conf text, in order, without duplicates
/// (an IPv4-mapped address counts as its IPv4 address): those of the first
/// [`MAXNS`] valid `nameserver` lines, duplicates counting, as in the C
/// library. Leading whitespace is allowed, as in Go.
#[must_use]
pub fn nameservers(text: &str) -> Nameservers<'_> {
    let mut out = Nameservers::default();
    let mut slots = 0;
    for line in text.lines() {
        if slots == MAXNS {
            break;
        }
        let mut words = line.split_ascii_whitespace();
        let (Some("nameserver"), Some(value)) = (words.next(), words.next()) else {
            continue;
        };
        if is_out_of_reach(value) {
            out.skipped.push(value);
        } else if let Ok(ip) = value.parse::<IpAddr>() {
            slots += 1;
            let ip = ip.to_canonical();
            if !out.servers.contains(&ip) {
                out.servers.push(ip);
            }
        }
    }
    out
}

/// Whether this is an IPv6 address with a scope, or a link-local one without.
fn is_out_of_reach(value: &str) -> bool {
    let (ip, scoped) = match value.split_once('%') {
        Some((ip, _)) => (ip, true),
        None => (value, false),
    };
    ip.parse::<Ipv6Addr>()
        .is_ok_and(|ip| scoped || ip.is_unicast_link_local())
}

/// What [`nameservers`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Nameservers<'a> {
    pub servers: Vec<IpAddr>,
    /// IPv6 servers with a scope (`fe80::1%eth0`), whose interface this
    /// parser cannot resolve, and link-local ones without, which cannot be
    /// reached. Each line is skipped and takes no slot: the C library would
    /// spend a slot on it, and the next line stands in.
    pub skipped: Vec<&'a str>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_three_count() {
        let text = "nameserver 192.0.2.1\nnameserver bogus\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n";
        assert_eq!(
            nameservers(text).servers,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse().unwrap()
            ]
        );
    }

    #[test]
    fn scoped_servers_leave_room_for_usable_ones() {
        let text = "nameserver fe80::1%eth0\nnameserver fe80::2%eth0\nnameserver fe80::3%eth0\nnameserver 192.0.2.1\n";
        assert_eq!(
            nameservers(text).servers,
            ["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn a_scope_on_ipv4_is_invalid_too() {
        let text = "nameserver 192.0.2.9%eth0\nnameserver 192.0.2.1\n";
        assert_eq!(
            nameservers(text).servers,
            ["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn servers_out_of_reach_are_skipped_and_named() {
        let text = "nameserver fe80::1\nnameserver fe80::2%eth0\nnameserver 192.0.2.9%eth0\nnameserver 169.254.0.1\nnameserver 2001:db8::3%eth0\n";
        let found = nameservers(text);
        assert_eq!(found.servers, ["169.254.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            found.skipped,
            ["fe80::1", "fe80::2%eth0", "2001:db8::3%eth0"]
        );
    }

    #[test]
    fn skipped_lines_past_the_last_slot_are_not_named() {
        let text = "nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver fe80::1\n";
        let found = nameservers(text);
        assert_eq!(found.servers.len(), 3);
        assert_eq!(found.skipped, [] as [&str; 0]);
    }

    #[test]
    fn mapped_addresses_are_their_ipv4_address() {
        let text = "nameserver ::ffff:192.0.2.1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n";
        assert_eq!(
            nameservers(text).servers,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse().unwrap()
            ]
        );
    }

    #[test]
    fn parses_nameserver_lines() {
        let text = "# generated\nsearch example\nnameserver 127.0.0.53\n nameserver ::1\nnameserver fe80::1%eth0\n;nameserver 9.9.9.9\nnameserver 127.0.0.53\nnameserver\noptions edns0\n";
        assert_eq!(
            nameservers(text).servers,
            [
                "127.0.0.53".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
    }
}
