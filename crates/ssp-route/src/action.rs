//! Rule actions (sing-box `option/rule_action.go`), restricted to what a
//! server with direct outbounds needs.

use std::{net::IpAddr, time::Duration};

use crate::{Error, Result, RuleOptions, duration::parse_duration};

/// What a matched rule does. `Route` and `Reject` end matching; the others
/// are carried out by the caller, which then asks for the next match after
/// this rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Connect through an outbound, given as its index in the tag list the
    /// router was compiled with.
    Route {
        outbound: usize,
        options: RouteOptions,
    },
    RouteOptions(RouteOptions),
    Reject(Reject),
    /// Resolve a domain destination so later rules can match its addresses,
    /// and dial those addresses without resolving again.
    Resolve(Resolve),
    Sniff(Sniff),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Ip(IpAddr),
    Domain(Box<str>),
}

/// Per-connection settings; later matches override earlier ones field by field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteOptions {
    pub override_address: Option<Host>,
    pub override_port: Option<u16>,
    /// Happy Eyeballs delay before the second address family.
    pub fallback_delay: Option<Duration>,
    pub udp_timeout: Option<Duration>,
}

impl RouteOptions {
    /// Applies the fields `later` sets.
    pub fn merge(&mut self, later: &Self) {
        if later.override_address.is_some() {
            self.override_address.clone_from(&later.override_address);
        }
        self.override_port = later.override_port.or(self.override_port);
        self.fallback_delay = later.fallback_delay.or(self.fallback_delay);
        self.udp_timeout = later.udp_timeout.or(self.udp_timeout);
    }

    const fn is_empty(&self) -> bool {
        self.override_address.is_none()
            && self.override_port.is_none()
            && self.fallback_delay.is_none()
            && self.udp_timeout.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectMethod {
    /// TCP reset; UDP packets dropped.
    Default,
    /// Close without a reset, or drop silently.
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reject {
    pub method: RejectMethod,
    /// Never fall back to dropping under a flood of rejections.
    pub no_drop: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strategy {
    /// Both families, IPv6 first (RFC 8305).
    #[default]
    AsIs,
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

impl Strategy {
    /// sing-box names; empty means the default.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "" | "as_is" => Self::AsIs,
            "prefer_ipv4" => Self::PreferIpv4,
            "prefer_ipv6" => Self::PreferIpv6,
            "ipv4_only" => Self::Ipv4Only,
            "ipv6_only" => Self::Ipv6Only,
            _ => return None,
        })
    }

    /// The sing-box name, as `from_name` takes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::AsIs => "as_is",
            Self::PreferIpv4 => "prefer_ipv4",
            Self::PreferIpv6 => "prefer_ipv6",
            Self::Ipv4Only => "ipv4_only",
            Self::Ipv6Only => "ipv6_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Resolve {
    pub strategy: Strategy,
    pub timeout: Option<Duration>,
    pub disable_cache: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniffer {
    Tls,
    Http,
    Quic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniff {
    /// Empty: every sniffer that applies to the network.
    pub sniffers: Box<[Sniffer]>,
    pub timeout: Option<Duration>,
}

/// Action fields of a rule, and which actions accept each.
const FIELDS: [(&str, &[&str]); 11] = [
    ("outbound", &["route"]),
    ("override_address", &["route", "route-options"]),
    ("override_port", &["route", "route-options"]),
    ("fallback_delay", &["route", "route-options"]),
    ("udp_timeout", &["route", "route-options"]),
    ("method", &["reject"]),
    ("no_drop", &["reject"]),
    ("strategy", &["resolve"]),
    ("disable_cache", &["resolve"]),
    ("timeout", &["resolve", "sniff"]),
    ("sniffer", &["sniff"]),
];

fn present_fields(o: &RuleOptions) -> [bool; FIELDS.len()] {
    [
        o.outbound.is_some(),
        o.override_address.is_some(),
        o.override_port.is_some(),
        o.fallback_delay.is_some(),
        o.udp_timeout.is_some(),
        o.method.is_some(),
        o.no_drop.is_some(),
        o.strategy.is_some(),
        o.disable_cache.is_some(),
        o.timeout.is_some(),
        !o.sniffer.is_empty(),
    ]
}

/// Sub-rules of a logical rule carry no action.
pub(crate) fn check_no_action(o: &RuleOptions) -> Result<()> {
    if o.action.is_some() {
        return Err(Error::new("sub-rules take no action"));
    }
    match FIELDS
        .iter()
        .zip(present_fields(o))
        .find(|(_, present)| *present)
    {
        Some(((name, _), _)) => Err(Error::new(format!("{name}: sub-rules take no action"))),
        None => Ok(()),
    }
}

pub(crate) fn compile(o: &RuleOptions, outbounds: &[&str]) -> Result<Action> {
    let name = o.action.as_deref().unwrap_or("route");
    if !matches!(
        name,
        "route" | "route-options" | "reject" | "resolve" | "sniff"
    ) {
        return Err(Error::new(match name {
            "bypass" | "hijack-dns" => format!("action {name:?} is not supported by this server"),
            _ => format!("unknown action {name:?}"),
        }));
    }
    for ((field, actions), present) in FIELDS.iter().zip(present_fields(o)) {
        if present && !actions.contains(&name) {
            return Err(Error::new(format!(
                "{field} does not apply to action {name:?}"
            )));
        }
    }
    // sing-box reads 0 in these fields as unset; here 0 would mean "never
    // wait" or "port 0", so it is an error. fallback_delay 0 is meaningful:
    // start every attempt at once, as `tcp.fallback_delay = "0"` does.
    let duration = |field: &str, value: &Option<String>| -> Result<Option<Duration>> {
        value
            .as_deref()
            .map(parse_duration)
            .transpose()
            .map_err(|e| e.at(field))
    };
    let positive = |field: &str, value: &Option<String>| -> Result<Option<Duration>> {
        match duration(field, value)? {
            Some(Duration::ZERO) => Err(Error::new(format!(
                "{field} must be positive; leave it out for the default"
            ))),
            other => Ok(other),
        }
    };
    let options = || -> Result<RouteOptions> {
        if o.override_port == Some(0) {
            return Err(Error::new("override_port must not be 0"));
        }
        Ok(RouteOptions {
            override_address: o.override_address.as_deref().map(parse_host).transpose()?,
            override_port: o.override_port,
            fallback_delay: duration("fallback_delay", &o.fallback_delay)?,
            udp_timeout: positive("udp_timeout", &o.udp_timeout)?,
        })
    };
    Ok(match name {
        "route" => {
            let tag = o
                .outbound
                .as_deref()
                .ok_or_else(|| Error::new("route action needs an outbound"))?;
            let outbound = outbounds
                .iter()
                .position(|t| *t == tag)
                .ok_or_else(|| Error::new(format!("outbound {tag:?} not found")))?;
            Action::Route {
                outbound,
                options: options()?,
            }
        }
        "route-options" => {
            let options = options()?;
            if options.is_empty() {
                return Err(Error::new("route-options action sets nothing"));
            }
            Action::RouteOptions(options)
        }
        "reject" => Action::Reject(reject(o)?),
        "resolve" => {
            let strategy = o.strategy.as_deref().unwrap_or("");
            Action::Resolve(Resolve {
                strategy: Strategy::from_name(strategy)
                    .ok_or_else(|| Error::new(format!("unknown strategy {strategy:?}")))?,
                timeout: positive("timeout", &o.timeout)?,
                disable_cache: o.disable_cache.unwrap_or(false),
            })
        }
        _ => {
            let sniffers = o
                .sniffer
                .iter()
                .map(|s| sniffer(s))
                .collect::<Result<_>>()?;
            Action::Sniff(Sniff {
                sniffers,
                timeout: positive("timeout", &o.timeout)?,
            })
        }
    })
}

fn reject(o: &RuleOptions) -> Result<Reject> {
    let method = match o.method.as_deref() {
        None | Some("default") => RejectMethod::Default,
        Some("drop") => RejectMethod::Drop,
        Some("reply") => {
            return Err(Error::new(
                "reject method \"reply\" is not supported by this server",
            ));
        }
        Some(other) => return Err(Error::new(format!("unknown reject method {other:?}"))),
    };
    let no_drop = o.no_drop.unwrap_or(false);
    if method == RejectMethod::Drop && no_drop {
        return Err(Error::new("no_drop does not apply to method \"drop\""));
    }
    Ok(Reject { method, no_drop })
}

fn sniffer(name: &str) -> Result<Sniffer> {
    match name {
        "tls" => Ok(Sniffer::Tls),
        "http" => Ok(Sniffer::Http),
        "quic" => Ok(Sniffer::Quic),
        other => Err(Error::new(format!(
            "sniffer {other:?}: this server sniffs tls, http and quic"
        ))),
    }
}

/// An IP address, or a host name the resolver can look up: labels of 1 to
/// 63 letters, digits, `-` or `_`, at most 253 bytes, an optional final
/// dot (RFC 1035 2.3.4; `_` as in service names), and a last label that is
/// not all digits (RFC 3696 2: such names read as IPv4 addresses). The name
/// is kept lowercase and without the final dot, as later rules match it.
fn parse_host(text: &str) -> Result<Host> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(Host::Ip(ip));
    }
    let bad = |why: &str| Error::new(format!("override_address {text:?}: {why}"));
    let with_port = text.starts_with('[')
        || text
            .split_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    if with_port {
        return Err(bad(
            "write the address alone, without brackets or a port (override_port sets the port)",
        ));
    }
    let name = text.strip_suffix('.').unwrap_or(text);
    if name
        .rsplit('.')
        .next()
        .is_some_and(|last| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad(
            "a host name cannot end in an all-digit label; write an IPv4 address as a.b.c.d, without a final dot",
        ));
    }
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(bad("not an IP address or host name"));
    }
    Ok(Host::Domain(name.to_ascii_lowercase().into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(toml: &str) -> RuleOptions {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn later_route_options_override_field_by_field() {
        let ms = Duration::from_millis;
        let mut options = RouteOptions {
            override_address: Some(Host::Domain("a.test".into())),
            override_port: Some(1),
            fallback_delay: Some(ms(1)),
            udp_timeout: Some(ms(2)),
        };
        options.merge(&RouteOptions {
            override_port: Some(2),
            udp_timeout: Some(ms(3)),
            ..RouteOptions::default()
        });
        assert_eq!(
            options,
            RouteOptions {
                override_address: Some(Host::Domain("a.test".into())),
                override_port: Some(2),
                fallback_delay: Some(ms(1)),
                udp_timeout: Some(ms(3)),
            }
        );
        options.merge(&RouteOptions {
            override_address: Some(Host::Ip([192, 0, 2, 1].into())),
            fallback_delay: Some(ms(4)),
            ..RouteOptions::default()
        });
        assert_eq!(
            options.override_address,
            Some(Host::Ip([192, 0, 2, 1].into()))
        );
        assert_eq!(options.fallback_delay, Some(ms(4)));
    }

    #[test]
    fn resolve_and_strategies() {
        for (name, strategy) in [
            ("", Strategy::AsIs),
            ("as_is", Strategy::AsIs),
            ("prefer_ipv4", Strategy::PreferIpv4),
            ("prefer_ipv6", Strategy::PreferIpv6),
            ("ipv4_only", Strategy::Ipv4Only),
            ("ipv6_only", Strategy::Ipv6Only),
        ] {
            assert_eq!(Strategy::from_name(name), Some(strategy), "{name}");
        }
        assert_eq!(Strategy::from_name("ipv4"), None);
        let o = rule(
            "action = \"resolve\"\nstrategy = \"ipv6_only\"\ntimeout = \"2s\"\ndisable_cache = true\n",
        );
        assert_eq!(
            compile(&o, &[]).unwrap(),
            Action::Resolve(Resolve {
                strategy: Strategy::Ipv6Only,
                timeout: Some(Duration::from_secs(2)),
                disable_cache: true,
            })
        );
    }

    #[test]
    fn reject_no_drop_only_with_the_default_method() {
        let o = rule("action = \"reject\"\nno_drop = true\n");
        assert_eq!(
            compile(&o, &[]).unwrap(),
            Action::Reject(Reject {
                method: RejectMethod::Default,
                no_drop: true,
            })
        );
        let o = rule("action = \"reject\"\nmethod = \"drop\"\nno_drop = false\n");
        assert_eq!(
            compile(&o, &[]).unwrap(),
            Action::Reject(Reject {
                method: RejectMethod::Drop,
                no_drop: false,
            })
        );
    }
}
