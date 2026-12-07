//! Routing engine with sing-box rule semantics.
//!
//! Rules are compiled once into matcher structures; matching allocates nothing.
//! Sans-IO: rule-set bytes are handed in by the caller, and actions that need
//! IO (resolve, sniff) are returned to the caller to carry out before it asks
//! for the next match.
#![forbid(unsafe_code)]

mod action;
mod domain;
mod duration;
mod error;
mod ip;
mod options;
mod port;
mod quic;
mod router;
mod rule;
mod ruleset;
mod sniff;
mod srs;
mod srs_write;

pub use action::{
    Action, Host, Reject, RejectMethod, Resolve, RouteOptions, Sniff, Sniffer, Strategy,
};
pub use domain::{MAX_DOMAIN_LEN, dns_name, normalize_domain};
pub use duration::parse_duration;
pub use error::{Error, Result};
pub use options::{HeadlessRuleOptions, InterfaceAddresses, PlainRuleSet, RuleOptions};
pub use quic::{MAX_HELLO, QuicProgress, QuicSniffer};
pub use router::Router;
pub use ruleset::{MAX_BODY, RuleSet};
pub use sniff::{MAX_STREAM_SNIFF, StreamProgress, server_speaks_first, sniff_stream};

use std::net::{IpAddr, SocketAddr};

/// Transport of the connection being routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub(crate) const fn bit(self) -> u8 {
        match self {
            Self::Tcp => 1,
            Self::Udp => 2,
        }
    }
}

/// Declares [`Protocol`] from one list, so a name cannot parse to one
/// variant and print as another.
macro_rules! protocols {
    ($($variant:ident => $name:literal,)+) => {
        /// Application protocol found by sniffing; names as in sing-box.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Protocol {
            $($variant,)+
        }

        impl Protocol {
            #[must_use]
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)+
                    _ => None,
                }
            }

            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }

            #[cfg(test)]
            const ALL: [Self; [$($name),+].len()] = [$(Self::$variant),+];
        }
    };
}

protocols! {
    Tls => "tls",
    Http => "http",
    Quic => "quic",
    Dns => "dns",
    Stun => "stun",
    Bittorrent => "bittorrent",
    Dtls => "dtls",
    Ssh => "ssh",
    Rdp => "rdp",
    Ntp => "ntp",
}

/// Where the client asked to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination<'a> {
    /// IPv4-mapped IPv6 addresses must already be unmapped.
    Ip(SocketAddr),
    /// Normalized (see [`normalize_domain`]).
    Domain(&'a str, u16),
}

impl Destination<'_> {
    #[must_use]
    pub const fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

/// Everything a rule can look at.
#[derive(Debug, Clone, Copy)]
pub struct Metadata<'a> {
    pub network: Network,
    /// The client's address, IPv4-mapped addresses unmapped.
    pub source: SocketAddr,
    pub destination: Destination<'a>,
    /// Normalized domain found by sniffing (see [`normalize_domain`]); takes
    /// precedence over a domain destination.
    pub sniffed_domain: Option<&'a str>,
    pub protocol: Option<Protocol>,
    /// Addresses a `resolve` action found for a domain destination.
    pub resolved: &'a [IpAddr],
}

impl Metadata<'_> {
    pub(crate) fn domain(&self) -> Option<&str> {
        self.sniffed_domain.or(match self.destination {
            Destination::Domain(domain, _) => Some(domain),
            Destination::Ip(_) => None,
        })
    }

    pub(crate) const fn destination_ip(&self) -> Option<IpAddr> {
        match self.destination {
            Destination::Ip(addr) => Some(addr.ip()),
            Destination::Domain(..) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_names_round_trip() {
        for protocol in Protocol::ALL {
            assert_eq!(Protocol::from_name(protocol.name()), Some(protocol));
        }
        assert_eq!(Protocol::from_name("TLS"), None);
        assert_eq!(Protocol::from_name(""), None);
    }
}
