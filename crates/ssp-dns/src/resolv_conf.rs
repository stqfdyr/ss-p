//! The `nameserver` lines of resolv.conf(5).

use std::net::IpAddr;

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
            let (addr, scoped) = value
                .split_once('%')
                .map_or((value, false), |(a, _)| (a, true));
            let ip = addr.parse::<IpAddr>().ok()?;
            Some((ip, scoped))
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
