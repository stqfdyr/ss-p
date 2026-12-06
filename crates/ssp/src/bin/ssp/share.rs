//! `ssp share`: the SIP002 link clients import.

use std::{fmt::Write as _, net::IpAddr};

use base64::Engine as _;
use serde::Serialize;
use ssp::keys;

use crate::{
    cli::ShareArgs,
    out::{Failure, Out},
};

/// `ssp share`: `ss://method:psk@host:port#tag`. For 2022 methods SIP002
/// requires the user info percent-encoded, not base64. Without `reveal` the
/// PSK is shown masked, and the link is for reading, not importing.
pub(crate) fn share(out: Out, options: ShareArgs) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Shared {
        url: String,
        method: &'static str,
        host: String,
        port: u16,
        tag: Option<String>,
        /// The link holds the real PSK.
        revealed: bool,
    }
    let config = crate::load(&options.config.config)?;
    // Loopback and link-local listeners are out of clients' reach. A
    // wildcard is not an address to hand them, but a given --host may name
    // the machine behind it, so its port is the one to use.
    let local = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unicast_link_local(),
    };
    let reachable = config
        .listen
        .iter()
        .find(|a| !local(a.ip()) && !a.ip().to_canonical().is_unspecified());
    let first = config
        .listen
        .first()
        .ok_or_else(|| Failure::Failed("no listen address".to_owned()))?;
    let (host, listen) = match (options.host, reachable) {
        (Some(host), _) => (
            host,
            *config
                .listen
                .iter()
                .find(|a| !local(a.ip()))
                .unwrap_or(first),
        ),
        (None, Some(listen)) => (listen.ip().to_canonical().to_string(), *listen),
        (None, None) => {
            return Err(Failure::Usage(
                "no listen address is one clients reach: give --host".to_owned(),
            ));
        }
    };
    let port = options.port.unwrap_or(listen.port());
    if port == 0 {
        return Err(Failure::Usage(format!(
            "listen {listen} has no fixed port: give --port"
        )));
    }
    let method = config.psk.method().name();
    let psk = base64::engine::general_purpose::STANDARD.encode(config.psk.as_bytes());
    let secret = if options.reveal {
        percent_encode(&psk)
    } else {
        keys::mask_psk(&psk)
    };
    let (host, in_url) = url_host(&host).map_err(Failure::Usage)?;
    let mut url = format!("ss://{}:{secret}@{in_url}:{port}", percent_encode(method));
    if let Some(tag) = &options.tag {
        url.push('#');
        url.push_str(&percent_encode(tag));
    }
    let shared = Shared {
        url,
        method,
        host,
        port,
        tag: options.tag,
        revealed: options.reveal,
    };
    out.emit(&shared, |s| {
        if s.revealed {
            format!("{}\n", s.url)
        } else {
            format!(
                "{}\nthe PSK is hidden: --reveal prints a link clients can import\n",
                s.url
            )
        }
    })
}

/// `text` as given, brackets dropped, and as the URL's host: an IP
/// address (IPv6 in brackets) or a DNS name, nothing a URL would read as
/// something else.
fn url_host(text: &str) -> Result<(String, String), String> {
    let bare = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(text);
    if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        return Ok((ip.to_string(), format!("[{ip}]")));
    }
    let name = text.strip_suffix('.').unwrap_or(text);
    // A last label that is a number, decimal or 0x hex, makes the whole an
    // IPv4 address to a WHATWG URL parser.
    let numeric = |l: &str| {
        let hex = l.strip_prefix("0x").or_else(|| l.strip_prefix("0X"));
        match hex {
            Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
            None => !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()),
        }
    };
    if name.rsplit('.').next().is_some_and(numeric) {
        return text
            .parse::<std::net::Ipv4Addr>()
            .map(|ip| (ip.to_string(), ip.to_string()))
            .map_err(|_| format!("--host {text:?} is not a valid IPv4 address"));
    }
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() <= 253 && name.split('.').all(label) {
        Ok((text.to_owned(), text.to_owned()))
    } else {
        Err(format!(
            "--host {text:?} is neither an IP address nor a DNS name"
        ))
    }
}

/// RFC 3986: everything but unreserved characters as `%XX`.
fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_encoding_keeps_only_unreserved_characters() {
        // SIP002's own example.
        assert_eq!(
            percent_encode("YctPZ6U7xPPcU+gp3u+0tx/tRizJN9K8y+uKlW2qjlI="),
            "YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D"
        );
        assert_eq!(
            percent_encode("2022-blake3-aes-256-gcm"),
            "2022-blake3-aes-256-gcm"
        );
        assert_eq!(percent_encode("a b~é"), "a%20b~%C3%A9");
    }

    #[test]
    fn hosts_are_addresses_or_dns_names() {
        let host = |text| url_host(text).map(|(_, in_url)| in_url);
        assert_eq!(host("203.0.113.5").unwrap(), "203.0.113.5");
        assert_eq!(host("a1.example.123a").unwrap(), "a1.example.123a");
        assert_eq!(host("a.0xg").unwrap(), "a.0xg");
        assert_eq!(host("2001:db8::1").unwrap(), "[2001:db8::1]");
        assert_eq!(host("[2001:db8::1]").unwrap(), "[2001:db8::1]");
        assert_eq!(url_host("[2001:db8::1]").unwrap().0, "2001:db8::1");
        assert_eq!(host("ss.example.com.").unwrap(), "ss.example.com.");
        assert_eq!(host("xn--fsq.example").unwrap(), "xn--fsq.example");
        for bad in [
            "",
            "fe80::1%eth0",
            "[203.0.113.5]",
            "a@b",
            "a/b",
            "a#b",
            "a b",
            "a..b",
            "-a.com",
            "[::1",
            "256.1.1.1",
            "203.0.113",
            "01.2.3.4",
            "203.0.113.5.",
            "node.0x1f",
            "node.0X",
            &"a".repeat(64),
        ] {
            assert!(host(bad).is_err(), "{bad:?}");
        }
    }
}
