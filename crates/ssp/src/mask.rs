//! Showing a configuration without its PSK, wherever in it the PSK was put.

use std::{
    fmt::Write as _,
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
};

use base64::Engine as _;
use ss2022::{Method, Psk};

use crate::config;

/// A PSK as it is shown: the first 32 bits of the SHA-256 of its text,
/// enough to tell two keys apart and nothing more.
#[must_use]
pub fn psk(psk: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, psk.trim().as_bytes());
    digest.as_ref()[..4]
        .iter()
        .fold("<hidden sha256:".to_owned(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
        + ">"
}

/// `key` as [`psk`] shows its text.
#[must_use]
pub fn key(key: &Psk) -> String {
    psk(&base64::engine::general_purpose::STANDARD.encode(key.as_bytes()))
}

/// The least characters of a key that are hidden. The shortest key has 22 before
/// its padding, and the 6 missing from 16 are guessed in 2^32 tries. Much that
/// is no key has fewer.
const SHORTEST: usize = 16;

/// `text`, the whole of a value, a name or an argument, shown as by [`psk`]
/// if it [may hold one](may_hold_key).
#[must_use]
pub fn value(text: &str) -> String {
    if may_hold_key(text) {
        psk(text)
    } else {
        text.to_owned()
    }
}

/// Whether `text`, put where something else belongs, may hold a PSK in any
/// form: cut short, percent-encoded or in an `ss://` link, say. All mix small
/// letters and capitals (but for one 16-byte key in 50,000) without a dot
/// between, and little that belongs in a configuration does: addresses, names
/// in the wrong case, and paths, which are told by their start. One key in 64
/// starts as a path does, and is then told from one by its padding alone.
#[must_use]
pub fn may_hold_key(text: &str) -> bool {
    let path = ["/", "./", "../"]
        .iter()
        .any(|start| text.starts_with(start));
    let address = text.parse::<SocketAddr>().is_ok() || text.parse::<IpAddr>().is_ok();
    let mixed = |part: &str| {
        part.bytes().any(|b| b.is_ascii_lowercase()) && part.bytes().any(|b| b.is_ascii_uppercase())
    };
    let padded = Method::ALL
        .into_iter()
        .any(|method| find(text, method).is_some());
    let cut = || {
        text.split('.')
            .any(|part| part.len() >= SHORTEST && mixed(part) && !is_name(part))
    };
    padded || (!path && !address && cut())
}

/// Whether `text` is a key, a section or a method, in any case and with any
/// separators: `keepaliveInterval`.
fn is_name(text: &str) -> bool {
    let bare = |name: &str| {
        let kept = name.chars().filter(|c| !matches!(c, '_' | '-'));
        kept.map(|c| c.to_ascii_lowercase()).collect::<String>()
    };
    let text = bare(text);
    let sections = config::defaults().unwrap_or_default();
    let keys = sections.values().filter_map(toml::Value::as_table);
    keys.flat_map(toml::Table::keys)
        .chain(sections.keys())
        .map(String::as_str)
        .chain(Method::ALL.map(Method::name))
        .any(|name| bare(name) == text)
}

/// Whether `text` is the path of a file, a relative one from `base`, and so no
/// PSK by mistake. One behind a directory this process may not enter counts, but
/// if that is `base`, nothing is known of `text`.
#[must_use]
pub fn is_file(text: &str, base: &Path) -> bool {
    match std::fs::metadata(base.join(text)) {
        Ok(_) => true,
        Err(e) => {
            e.kind() == io::ErrorKind::PermissionDenied && std::fs::metadata(base.join(".")).is_ok()
        }
    }
}

/// `text`, a message that may repeat a PSK, with every one in it shown as by
/// [`psk`]: as generated, or without the padding at its end.
#[must_use]
pub fn within(text: &str) -> String {
    let mut shown = text.to_owned();
    for method in Method::ALL {
        while let Some(found) = find(&shown, method).or_else(|| find_unpadded(&shown, method)) {
            shown = shown.replace(&found, &psk(&found));
        }
    }
    shown
}

/// The first PSK for `method` in `text`.
fn find(text: &str, method: Method) -> Option<String> {
    let len = method.key_len().div_ceil(3) * 4;
    text.as_bytes()
        .windows(len)
        // Both key lengths need padding, which most text has none of.
        .filter(|window| window.ends_with(b"="))
        .filter_map(|window| std::str::from_utf8(window).ok())
        .find(|window| Psk::from_base64(method, window).is_ok())
        .map(str::to_owned)
}

/// The first PSK for `method` in `text` that lacks its padding, as a copy
/// that missed the end does, with nothing else of base64 next to it. One that
/// starts with `/` or has no capitals is taken for a path.
fn find_unpadded(text: &str, method: Method) -> Option<String> {
    let len = (method.key_len() * 4).div_ceil(3);
    let padding = "=".repeat(len.next_multiple_of(4) - len);
    text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '/'))
        .filter(|run| run.len() == len && !run.starts_with('/'))
        .filter(|run| run.bytes().any(|b| b.is_ascii_uppercase()))
        .find(|run| Psk::from_base64(method, &format!("{run}{padding}")).is_ok())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK16: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
    const PSK32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    #[test]
    fn a_psk_is_shown_by_its_hash() {
        assert!(psk("x").starts_with("<hidden sha256:") && psk("x").len() == 24);
        assert_ne!(psk("x"), psk("y"));
        assert_eq!(psk(" x\n"), psk("x"), "as the key is read: trimmed");
    }

    #[test]
    fn a_psk_is_found_anywhere_in_a_text() {
        for key in [PSK16, PSK32] {
            let bare = key.trim_end_matches('=');
            assert_eq!(within(key), psk(key));
            assert_eq!(within(bare), psk(bare));
            assert_eq!(
                within(&format!("read /é/{key}: \"{key}\" {bare}")),
                format!("read /é/{0}: \"{0}\" {1}", psk(key), psk(bare))
            );
        }
        for plain in [
            "",
            "=",
            "a = b",
            "/etc/ssp/psk",
            "[::]:8388",
            &PSK16[1..],
            &PSK16[1..22],
            // As long as a key without its padding, and decodes as one.
            "/etc/shadowsocks/sspsg",
            "/home/Alice/config/shadowsocks/server1/psk0",
            "etc/shadowsocks/sspsgg",
            "/etc/shadowsocks/config/psk",
            // Longer than a key, on either side.
            &format!("x{}", &PSK16[..22]),
            &format!("{}x", &PSK16[..22]),
            "bm8ga2V5Cg==",
        ] {
            assert_eq!(within(plain), plain);
        }
    }

    /// Whole: a `/` in a key does not leave a part of it that is as long as a
    /// shorter key.
    #[test]
    fn a_psk_is_hidden_in_any_form() {
        let base64 = base64::engine::general_purpose::STANDARD;
        for (n, method) in (0..2000_u32).flat_map(|n| Method::ALL.map(|method| (n, method))) {
            let bytes = ring::digest::digest(&ring::digest::SHA256, &n.to_le_bytes());
            let key = base64.encode(&bytes.as_ref()[..method.key_len()]);
            let bare = key.trim_end_matches('=');
            assert_eq!(within(&key), psk(&key));
            if !bare.starts_with('/') {
                assert_eq!(within(bare), psk(bare));
            }
            let encoded = key.replace('+', "%2B").replace('/', "%2F");
            let encoded = encoded.replace('=', "%3D");
            let user = format!("{}:{key}", method.name());
            for form in [
                &key[1..],
                &bare[..bare.len() - 1],
                &encoded,
                &format!("ss://{}:{encoded}@192.0.2.1:8388", method.name()),
                &format!("ss://{}@192.0.2.1:8388", base64.encode(&user)),
                &base64.encode(&user),
            ] {
                let small = form.bytes().all(|b| !b.is_ascii_uppercase());
                assert!(
                    may_hold_key(form) || form.starts_with('/') || small,
                    "{form}"
                );
            }
        }
    }

    #[test]
    fn a_file_is_told_from_a_key_by_being_there() {
        let base = Path::new("/proc/self");
        assert!(is_file("status", base) && is_file("fd/..", base));
        assert!(is_file("/proc/self/status", Path::new("/nonexistent")));
        for none in [PSK16, "status/x", "a\0b", &"x".repeat(300)] {
            assert!(!is_file(none, base), "{none}");
        }
    }

    #[test]
    fn what_belongs_in_a_configuration_is_shown() {
        for plain in [
            "",
            "2022-blake3-chacha20-poly1305",
            "2022-BLAKE3-AES-128-GCM",
            "keepalive_interval",
            "keepaliveInterval",
            "Keepalive_Interval",
            "TCP.KeepaliveInterval",
            "2022-Blake3-AES-128-GCM",
            "ServerKey.txt",
            "keys/ServerKey.txt",
            "keys/server-one.key",
            "/home/User/ServerKey.txt",
            // Read as base64, as long as a key without its padding.
            "/home/Alice/config/shadowsocks/server1/psk0",
            "/srv/my_ConfigDirectoryForSspA",
            "./keys/ServerKey.txt",
            "../keys/ServerKey.txt",
            "[2001:Db8::ABCD]:8388",
            "2001:Db8:0:0:1::ABCD",
        ] {
            assert_eq!(value(plain), plain);
        }
        for hidden in ["keys/ServerKeyOne.txt", &PSK32[..16], "KeepaliveIntervals"] {
            assert_eq!(value(hidden), psk(hidden));
            let path = format!("tcp.{hidden}");
            assert_eq!(value(&path), psk(&path));
        }
        assert!(may_hold_key(&format!("/etc/ssp/{PSK16}")));
    }
}
