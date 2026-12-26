//! The `nameserver` lines of resolv.conf(5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// The C library uses the first three name servers listed (resolv.conf(5)).
const MAXNS: usize = 3;
const PORT: u16 = 53;

/// Name servers listed in resolv.conf text, in order, without duplicates
/// (an IPv4-mapped address counts as its IPv4 address): those of the first
/// [`MAXNS`] usable `nameserver` lines, duplicates counting, as in the C
/// library. The keyword must start its line. `interface` finds the index of
/// the interface a link-local server is on, by its name or number.
#[must_use]
pub fn nameservers(text: &str, interface: impl Fn(&str) -> Option<u32>) -> Nameservers<'_> {
    let mut out = Nameservers::default();
    let mut slots = 0;
    for line in text.lines() {
        if slots == MAXNS {
            break;
        }
        let Some(value) = line
            .strip_prefix("nameserver")
            .filter(|rest| rest.starts_with([' ', '\t']))
            .and_then(|rest| rest.split_ascii_whitespace().next())
        else {
            continue;
        };
        match parse(value, &interface) {
            Some(Ok(server)) => {
                slots += 1;
                if !out.servers.contains(&server) {
                    out.servers.push(server);
                }
            }
            Some(Err(why)) => out.skipped.push((value, why)),
            None => {}
        }
    }
    out
}

/// Reads an address, an IPv6 one with or without a scope; `None` if it is
/// not one.
fn parse(
    value: &str,
    interface: impl Fn(&str) -> Option<u32>,
) -> Option<Result<SocketAddr, Unusable>> {
    let (ip, scope) = match value.split_once('%') {
        Some((ip, scope)) => (ip.parse::<Ipv6Addr>().map(IpAddr::V6), Some(scope)),
        None => (value.parse(), None),
    };
    Some(match ip.ok()?.to_canonical() {
        ip if ip.is_multicast() || ip == Ipv4Addr::BROADCAST => Err(Unusable::NotOneHost),
        IpAddr::V6(ip) if ip.is_unicast_link_local() => scope
            .and_then(interface)
            .map(|index| SocketAddrV6::new(ip, PORT, 0, index).into())
            .ok_or(Unusable::NoInterface),
        // Elsewhere a scope says nothing.
        ip => Ok(SocketAddr::new(ip, PORT)),
    })
}

/// What [`nameservers`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Nameservers<'a> {
    pub servers: Vec<SocketAddr>,
    /// Servers that can never answer. Each line is skipped and takes no slot:
    /// the C library would spend a slot on it, and the next line stands in.
    pub skipped: Vec<(&'a str, Unusable)>,
}

/// Why a listed server can never answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unusable {
    /// Its interface is not named, or not there.
    #[error("a link-local server needs the interface it is on, as in fe80::1%eth0")]
    NoInterface,
    /// Multicast or broadcast: an answer would come from another address.
    #[error("not one host's address")]
    NotOneHost,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// eth0 is interface 2; by number, any interface is there.
    fn found(text: &str) -> Nameservers<'_> {
        nameservers(text, |name| match name {
            "eth0" => Some(2),
            _ => name.parse().ok(),
        })
    }

    fn servers(text: &str) -> Vec<String> {
        found(text)
            .servers
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn only_the_first_three_count() {
        let text = "nameserver 192.0.2.1\nnameserver bogus\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n";
        assert_eq!(servers(text), ["192.0.2.1:53", "192.0.2.2:53"]);
    }

    #[test]
    fn link_local_servers_are_on_the_interface_named() {
        let text = "nameserver fe80::1%eth0\nnameserver fe80::1%3\nnameserver 2001:db8::3%eth0\n";
        assert_eq!(
            servers(text),
            ["[fe80::1%2]:53", "[fe80::1%3]:53", "[2001:db8::3]:53"]
        );
    }

    #[test]
    fn servers_out_of_reach_leave_room_for_usable_ones_and_are_named() {
        let text = "nameserver fe80::1\nnameserver fe80::2%gone0\nnameserver fe80::3%\nnameserver 192.0.2.9%eth0\nnameserver 224.0.0.251\nnameserver ff02::fb%eth0\nnameserver ::ffff:255.255.255.255\nnameserver 169.254.0.1\n";
        assert_eq!(servers(text), ["169.254.0.1:53"]);
        assert_eq!(
            found(text).skipped,
            [
                ("fe80::1", Unusable::NoInterface),
                ("fe80::2%gone0", Unusable::NoInterface),
                ("fe80::3%", Unusable::NoInterface),
                ("224.0.0.251", Unusable::NotOneHost),
                ("ff02::fb%eth0", Unusable::NotOneHost),
                ("::ffff:255.255.255.255", Unusable::NotOneHost),
            ]
        );
    }

    #[test]
    fn skipped_lines_past_the_last_slot_are_not_named() {
        let text = "nameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\nnameserver fe80::1\n";
        assert_eq!(servers(text).len(), 3);
        assert_eq!(found(text).skipped, []);
    }

    #[test]
    fn mapped_addresses_are_their_ipv4_address() {
        let text = "nameserver ::ffff:192.0.2.1\nnameserver 192.0.2.1\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n";
        assert_eq!(servers(text), ["192.0.2.1:53", "192.0.2.2:53"]);
    }

    #[test]
    fn parses_nameserver_lines() {
        let text = "# generated\nsearch example\nnameserver 127.0.0.53\n nameserver 9.9.9.8\n;nameserver 9.9.9.9\nnameserver 127.0.0.53\nnameserver\nnameservers 9.9.9.7\nnameserver\t::1 \noptions edns0\n";
        assert_eq!(servers(text), ["127.0.0.53:53", "[::1]:53"]);
    }
}
