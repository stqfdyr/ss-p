//! The `nameserver` lines of resolv.conf(5).

use std::net::IpAddr;

/// Name servers listed in resolv.conf text, in order, without duplicates.
/// Link-local scopes (`fe80::1%eth0`) are dropped with their address: a
/// scope needs an interface index this parser cannot resolve.
#[must_use]
pub fn nameservers(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some("nameserver") {
            continue;
        }
        let Some(Ok(ip)) = words.next().map(str::parse::<IpAddr>) else {
            continue;
        };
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
