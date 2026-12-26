//! `ssp share`: the SIP002 link clients import.

use std::{
    fmt::Write as _,
    io::Write as _,
    net::{IpAddr, SocketAddr},
};

use base64::Engine as _;
use serde::Serialize;
use ssp::{logging, mask};

use crate::{
    cli::ShareArgs,
    out::{Failure, Out},
};

#[derive(Serialize)]
struct Shared {
    url: String,
    method: &'static str,
    host: String,
    port: u16,
    tag: Option<String>,
    /// The link holds the real PSK.
    revealed: bool,
    warnings: Vec<String>,
}

/// `ssp share`: `ss://method:psk@host:port#tag`. For 2022 methods SIP002
/// requires the user info percent-encoded, not base64. Without `reveal` the
/// PSK is shown masked, and the link is for reading, not importing.
pub(crate) fn share(out: Out, options: ShareArgs) -> Result<(), Failure> {
    let config = crate::config::load(&options.config.config)?;
    // The address clients use is not knowable from here (NAT, DNS names,
    // several listeners), so it is always given.
    let (host, in_url) = url_host(&options.host).map_err(Failure::usage)?;
    let port = options
        .port
        .or_else(|| common_port(&config.listen))
        .ok_or_else(|| {
            Failure::usage("the listen addresses do not share one fixed port: give --port")
        })?;
    let method = config.psk.method().name();
    let psk = base64::engine::general_purpose::STANDARD.encode(config.psk.as_bytes());
    let secret = if options.reveal {
        percent_encode(&psk)
    } else {
        mask::psk(&psk)
    };
    let mut url = format!("ss://{}:{secret}@{in_url}:{port}", percent_encode(method));
    if let Some(tag) = &options.tag {
        url.push('#');
        url.push_str(&percent_encode(tag));
    }
    let mut warnings = Vec::new();
    if !config.listen.iter().any(|l| takes(l, &host, port)) {
        warnings.push(format!(
            "no listen address takes connections to {in_url}:{port}: clients get through only if something forwards them"
        ));
    }
    let shared = Shared {
        url,
        method,
        host,
        port,
        tag: options.tag,
        revealed: options.reveal,
        warnings,
    };
    // Not on stdout: what reads the link there takes all of it.
    if !out.json {
        let mut stderr = std::io::stderr();
        let prefix = logging::warning_prefix(&stderr);
        for warning in &shared.warnings {
            let _ = writeln!(stderr, "{prefix}warning: {warning}");
        }
    }
    out.emit(&shared, |s, text| {
        writeln!(text, "{}", s.url)?;
        if !s.revealed {
            writeln!(
                text,
                "the PSK is hidden: --reveal prints a link clients can import"
            )?;
        }
        Ok(())
    })
}

/// The port every listen address has: with several to choose from, only the
/// operator knows which one clients of the host reach.
fn common_port(listen: &[SocketAddr]) -> Option<u16> {
    let port = listen.first()?.port();
    (port != 0 && listen.iter().all(|l| l.port() == port)).then_some(port)
}

/// Whether `listen` takes connections to `host` at `port`, as far as can be told
/// from here: behind NAT `host` is not an address of this host, and what a name
/// resolves to is not looked up.
fn takes(listen: &SocketAddr, host: &str, port: u16) -> bool {
    let at = listen.ip();
    let reached = match host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        // An IPv6 listener takes no IPv4 connections.
        Ok(ip) if at.is_ipv4() != ip.is_ipv4() => false,
        Ok(ip) => at.is_unspecified() || at == ip || !(at.is_loopback() || ip.is_loopback()),
        Err(_) => !at.is_loopback() || is_localhost(host),
    };
    // Port 0 is one picked at start.
    reached && [port, 0].contains(&listen.port())
}

/// RFC 6761: names under `localhost` are loopback addresses.
fn is_localhost(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or(name);
    last.eq_ignore_ascii_case("localhost")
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
    fn the_port_defaults_to_the_one_all_listeners_have() {
        let port = |listen: &[&str]| {
            let listen: Vec<SocketAddr> = listen.iter().map(|l| l.parse().unwrap()).collect();
            common_port(&listen)
        };
        assert_eq!(port(&["[::]:8388"]), Some(8388));
        assert_eq!(port(&["[::]:8388", "0.0.0.0:8388"]), Some(8388));
        assert_eq!(port(&["[::]:8388", "0.0.0.0:8389"]), None);
        assert_eq!(port(&["[::]:0"]), None);
        assert_eq!(port(&["[::]:0", "0.0.0.0:0"]), None);
    }

    #[test]
    fn listeners_take_their_family_and_port() {
        for (listen, host, taken) in [
            ("0.0.0.0:1", "203.0.113.5", true),
            ("0.0.0.0:1", "127.0.0.1", true),
            ("0.0.0.0:1", "::ffff:203.0.113.5", true),
            ("0.0.0.0:1", "2001:db8::1", false),
            ("[::]:1", "2001:db8::1", true),
            ("[::]:1", "203.0.113.5", false),
            ("[::]:1", "::ffff:203.0.113.5", false),
            // Behind NAT.
            ("192.0.2.7:1", "203.0.113.5", true),
            ("192.0.2.7:1", "127.0.0.1", false),
            ("127.0.0.1:1", "203.0.113.5", false),
            ("127.0.0.1:1", "127.0.0.1", true),
            ("127.0.0.2:1", "127.0.0.1", false),
            ("192.0.2.7:1", "vpn.example", true),
            ("127.0.0.1:1", "vpn.example", false),
            ("127.0.0.1:1", "localhost", true),
            ("[::1]:1", "a.LocalHost.", true),
            ("127.0.0.1:1", "localhost.example", false),
            ("0.0.0.0:2", "203.0.113.5", false),
            ("0.0.0.0:0", "203.0.113.5", true),
        ] {
            assert_eq!(
                takes(&listen.parse().unwrap(), host, 1),
                taken,
                "{listen} {host}"
            );
        }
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
