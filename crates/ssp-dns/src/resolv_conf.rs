//! The `nameserver` lines of resolv.conf(5).

use std::net::IpAddr;

/// The C library uses the first three name servers listed (resolv.conf(5)).
const MAXNS: usize = 3;

/// Name servers listed in resolv.conf text, in order, without duplicates:
/// those of the first [`MAXNS`] valid `nameserver` lines, duplicates
/// counting, as in the C library. A scoped address (`fe80::1%eth0`) needs an
/// interface index this parser cannot resolve, so its line is skipped and
/// takes no slot: the C library would use that server, and the next line
/// stands in for it. Leading whitespace is allowed, as in Go.
#[must_use]
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    let listed = text
        .lines()
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            let value = (words.next() == Some("nameserver")).then(|| words.next())??;
            value.parse::<IpAddr>().ok()
        })
        .take(MAXNS);
    for ip in listed {
        if !out.contains(&ip) {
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
        let text = "nameserver 192.0.2.1\nnameserver bogus\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n";
        assert_eq!(
            nameservers(text),
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse().unwrap()
            ]
        );
    }

    #[test]
    fn scoped_servers_leave_room_for_usable_ones() {
        let text = "nameserver fe80::1%eth0\nnameserver fe80::2%eth0\nnameserver fe80::3%eth0\nnameserver 192.0.2.1\n";
        assert_eq!(nameservers(text), ["192.0.2.1".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn a_scope_on_ipv4_is_invalid_too() {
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
