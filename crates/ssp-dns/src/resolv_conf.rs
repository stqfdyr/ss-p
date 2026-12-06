//! The `nameserver` lines of resolv.conf(5).

use std::net::{IpAddr, Ipv6Addr};

/// The C library uses the first three name servers listed (resolv.conf(5)).
const MAXNS: usize = 3;

/// Name servers listed in resolv.conf text, in order, without duplicates:
/// of the first [`MAXNS`] valid `nameserver` lines, as the C library reads
/// them. Link-local scopes (`fe80::1%eth0`) are dropped with their address:
/// a scope needs an interface index this parser cannot resolve.
#[must_use]
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let listed = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            let value = (words.next() == Some("nameserver")).then(|| words.next())??;
            // Only an IPv6 address takes a scope, as in glibc and musl.
            Some(match value.split_once('%') {
                Some((addr, _)) => (IpAddr::V6(addr.parse::<Ipv6Addr>().ok()?), true),
                None => (value.parse::<IpAddr>().ok()?, false),
            })
        })
        .take(MAXNS);
    for (ip, scoped) in listed {
        if !scoped && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_three_count() {
        let text = "nameserver fe80::1%eth0\nnameserver 192.0.2.1\nnameserver bogus\nnameserver 192.0.2.1\nnameserver 192.0.2.2\n";
        assert_eq!(nameservers(text), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn only_ipv6_takes_a_scope() {
        let text = "nameserver 192.0.2.9%eth0
nameserver 192.0.2.1
nameserver 192.0.2.2
nameserver 192.0.2.3
";
        assert_eq!(nameservers(text).len(), 3);
    }

    #[test]
    fn parses_nameserver_lines() {
        let text = "# generated\nsearch example\nnameserver 127.0.0.53\n nameserver ::1\nnameserver fe80::1%eth0\n;nameserver 9.9.9.9\nnameserver 127.0.0.53\nnameserver\noptions edns0\n";
        assert_eq!(
            nameservers(text),
            [
                "127.0.0.53".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
    }
}
