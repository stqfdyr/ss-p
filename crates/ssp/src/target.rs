//! Owned destination addresses and IPv4-mapped address handling.

use std::{
    fmt,
    net::{SocketAddr, SocketAddrV4, SocketAddrV6},
};

use ss2022::Address;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    Ip(SocketAddr),
    Domain(Box<str>, u16),
}

impl From<&Address<'_>> for Target {
    fn from(address: &Address<'_>) -> Self {
        match *address {
            Address::Ip(addr) => Self::Ip(unmap(addr)),
            Address::Domain(host, port) => Self::Domain(host.into(), port),
        }
    }
}

impl Target {
    pub(crate) fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub(crate) fn set_port(&mut self, new: u16) {
        match self {
            Self::Ip(addr) => addr.set_port(new),
            Self::Domain(_, port) => *port = new,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// `[::ffff:a.b.c.d]:p` becomes `a.b.c.d:p`; other addresses are unchanged.
pub(crate) fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// The form of `addr` a socket of the given family can send to.
pub(crate) fn for_socket(addr: SocketAddr, dual_stack: bool) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if dual_stack => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_addresses_round_trip() {
        let v4: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let mapped = for_socket(v4, true);
        assert_eq!(mapped.to_string(), "[::ffff:192.0.2.1]:53");
        assert_eq!(unmap(mapped), v4);
        let v6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
        assert_eq!(unmap(v6), v6);
        assert_eq!(for_socket(v4, false), v4);
    }
}
