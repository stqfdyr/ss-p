//! `ssp share`: the SIP002 link clients import.

use std::fmt::Write as _;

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
    let listen = *config
        .listen
        .first()
        .ok_or_else(|| Failure::Failed("no listen address".to_owned()))?;
    let host = match options.host {
        Some(host) => host,
        None if listen.ip().is_unspecified() || listen.ip().is_loopback() => {
            return Err(Failure::Usage(format!(
                "listen {listen} is not an address clients reach: give --host"
            )));
        }
        None => listen.ip().to_string(),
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
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let mut url = format!(
        "ss://{}:{secret}@{bracketed}:{port}",
        percent_encode(method)
    );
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
}
