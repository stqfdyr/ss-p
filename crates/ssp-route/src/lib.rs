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
pub use domain::{MAX_DOMAIN_LEN, lowercase};
pub use duration::parse_duration;
pub use error::{Error, Result};
pub use ip::is_public;
pub use options::{HeadlessRuleOptions, InterfaceAddresses, PlainRuleSet, RuleOptions};
pub use quic::{MAX_HELLO, QuicProgress, QuicSniffer};
pub use router::Router;
pub use ruleset::RuleSet;
pub use sniff::sniff;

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

/// Application protocol found by sniffing; names as in sing-box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tls,
    Http,
    Quic,
    Dns,
    Stun,
    Bittorrent,
    Dtls,
    Ssh,
    Rdp,
    Ntp,
}

impl Protocol {
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "tls" => Self::Tls,
            "http" => Self::Http,
            "quic" => Self::Quic,
            "dns" => Self::Dns,
            "stun" => Self::Stun,
            "bittorrent" => Self::Bittorrent,
            "dtls" => Self::Dtls,
            "ssh" => Self::Ssh,
            "rdp" => Self::Rdp,
            "ntp" => Self::Ntp,
            _ => return None,
        })
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Http => "http",
            Self::Quic => "quic",
            Self::Dns => "dns",
            Self::Stun => "stun",
            Self::Bittorrent => "bittorrent",
            Self::Dtls => "dtls",
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Ntp => "ntp",
        }
    }
}

/// Where the client asked to go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination<'a> {
    /// IPv4-mapped IPv6 addresses must already be unmapped.
    Ip(SocketAddr),
    /// Lowercase (see [`lowercase`]).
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
    /// Lowercase domain found by sniffing; takes precedence over a domain destination.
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
