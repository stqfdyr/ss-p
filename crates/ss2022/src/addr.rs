//! Target addresses in SOCKS5 form (RFC 1928 section 5).

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use crate::ProtocolError;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// Longest encoding: ATYP, length byte, 255-byte domain, port.
pub const MAX_ENCODED_LEN: usize = 1 + 1 + 255 + 2;

/// A target address. Domains borrow the decrypted buffer they were parsed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Address<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

impl<'a> Address<'a> {
    /// Parses one address from the start of `buf`; returns it and the bytes consumed.
    ///
    /// Domains must be 1 to 255 bytes of UTF-8. No other validation happens here:
    /// what a domain may contain is a routing decision.
    ///
    /// # Errors
    /// [`ProtocolError::Address`] for an unknown type, a truncated field, an empty
    /// domain or one that is not UTF-8.
    pub fn parse(buf: &'a [u8]) -> Result<(Self, usize), ProtocolError> {
        let (&atyp, rest) = buf.split_first().ok_or(ProtocolError::Address)?;
        let address = match atyp {
            ATYP_IPV4 => {
                let (&ip, rest) = rest.split_first_chunk().ok_or(ProtocolError::Address)?;
                let addr = SocketAddrV4::new(Ipv4Addr::from(ip), port(rest)?);
                Self::Ip(SocketAddr::V4(addr))
            }
            ATYP_IPV6 => {
                let (&ip, rest) = rest.split_first_chunk().ok_or(ProtocolError::Address)?;
                let addr = SocketAddrV6::new(Ipv6Addr::from(ip), port(rest)?, 0, 0);
                Self::Ip(SocketAddr::V6(addr))
            }
            ATYP_DOMAIN => {
                let (&len, rest) = rest.split_first().ok_or(ProtocolError::Address)?;
                if len == 0 {
                    return Err(ProtocolError::Address);
                }
                let (domain, rest) = rest
                    .split_at_checked(usize::from(len))
                    .ok_or(ProtocolError::Address)?;
                let domain = std::str::from_utf8(domain).map_err(|_| ProtocolError::Address)?;
                Self::Domain(domain, port(rest)?)
            }
            _ => return Err(ProtocolError::Address),
        };
        Ok((address, address.encoded_len()))
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    /// Length of the SOCKS5 encoding.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Ip(SocketAddr::V4(_)) => 7,
            Self::Ip(SocketAddr::V6(_)) => 19,
            Self::Domain(domain, _) => 2 + domain.len() + 2,
        }
    }

    /// Writes the SOCKS5 encoding to the start of `out`; returns its length.
    ///
    /// # Panics
    /// `out` is shorter than [`Self::encoded_len`], or a domain is empty or
    /// longer than 255 bytes. Both are caller bugs: domains written by this
    /// crate's users come from [`Self::parse`] or from configuration that was
    /// validated with [`Self::is_encodable`].
    pub fn write(&self, out: &mut [u8]) -> usize {
        let len = self.encoded_len();
        let out = &mut out[..len];
        match self {
            Self::Ip(SocketAddr::V4(addr)) => {
                out[0] = ATYP_IPV4;
                out[1..5].copy_from_slice(&addr.ip().octets());
                out[5..7].copy_from_slice(&addr.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(addr)) => {
                out[0] = ATYP_IPV6;
                out[1..17].copy_from_slice(&addr.ip().octets());
                out[17..19].copy_from_slice(&addr.port().to_be_bytes());
            }
            Self::Domain(domain, port) => {
                let domain_len = u8::try_from(domain.len())
                    .ok()
                    .filter(|&n| n > 0)
                    .expect("domain length must be 1..=255");
                out[0] = ATYP_DOMAIN;
                out[1] = domain_len;
                out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
                out[2 + domain.len()..].copy_from_slice(&port.to_be_bytes());
            }
        }
        len
    }

    /// Whether [`Self::write`] accepts this address.
    #[must_use]
    pub const fn is_encodable(&self) -> bool {
        match self {
            Self::Ip(_) => true,
            Self::Domain(domain, _) => !domain.is_empty() && domain.len() <= 255,
        }
    }
}

/// The big-endian port at the start of `buf`.
fn port(buf: &[u8]) -> Result<u16, ProtocolError> {
    buf.first_chunk()
        .map(|&port| u16::from_be_bytes(port))
        .ok_or(ProtocolError::Address)
}

impl fmt::Display for Address<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::Domain(domain, port) => write!(f, "{domain}:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(addr: Address<'_>) {
        let mut buf = [0u8; MAX_ENCODED_LEN + 4];
        let n = addr.write(&mut buf);
        assert_eq!(n, addr.encoded_len());
        let (parsed, used) = Address::parse(&buf[..n + 3]).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(used, n);
    }

    #[test]
    fn encodings_round_trip() {
        round_trip(Address::Ip("192.0.2.1:443".parse().unwrap()));
        round_trip(Address::Ip("[2001:db8::1]:53".parse().unwrap()));
        round_trip(Address::Domain("example.com", 80));
        let longest = "a".repeat(255);
        round_trip(Address::Domain(&longest, 65535));
        assert_eq!(Address::Domain(&longest, 0).encoded_len(), MAX_ENCODED_LEN);
    }

    #[test]
    fn port_of_each_kind() {
        assert_eq!(Address::Ip("192.0.2.1:443".parse().unwrap()).port(), 443);
        assert_eq!(Address::Ip("[2001:db8::1]:53".parse().unwrap()).port(), 53);
        assert_eq!(Address::Domain("example.com", 8080).port(), 8080);
    }

    #[test]
    fn wire_format_matches_socks5() {
        let mut buf = [0u8; 32];
        let n = Address::Domain("ab", 0x1234).write(&mut buf);
        assert_eq!(&buf[..n], &[3, 2, b'a', b'b', 0x12, 0x34]);
        let n = Address::Ip("1.2.3.4:5".parse().unwrap()).write(&mut buf);
        assert_eq!(&buf[..n], &[1, 1, 2, 3, 4, 0, 5]);
    }

    #[test]
    fn rejects_malformed() {
        let bad: &[&[u8]] = &[
            &[],
            &[2, 0, 0],
            &[1, 1, 2, 3, 4, 0],
            &[4; 18],
            &[3, 0, 0, 80],
            &[3, 5, b'a', b'b', 0, 80],
            &[3, 2, 0xff, 0xfe, 0, 80],
        ];
        for input in bad {
            assert_eq!(
                Address::parse(input),
                Err(ProtocolError::Address),
                "{input:?}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "domain length")]
    fn refuses_to_write_empty_domain() {
        Address::Domain("", 1).write(&mut [0u8; 8]);
    }

    #[test]
    #[should_panic(expected = "domain length")]
    fn refuses_to_write_a_domain_over_255_bytes() {
        Address::Domain(&"a".repeat(256), 1).write(&mut [0u8; 300]);
    }
}
