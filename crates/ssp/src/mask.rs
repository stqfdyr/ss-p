//! Showing a configuration without its PSK, wherever in it the PSK was put.

use std::{
    fmt::Write as _,
    net::{IpAddr, SocketAddr},
};

use base64::Engine as _;
use ss2022::{Method, Psk};
use zeroize::Zeroizing;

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
    psk(&Zeroizing::new(
        base64::engine::general_purpose::STANDARD.encode(key.as_bytes()),
    ))
}

/// The least characters of a key worth hiding; the shortest key has 22 before
/// its padding. No name in the configuration is as long in the wrong case
/// (`keepaliveInterval`), so a misspelled one is shown.
const SHORTEST: usize = 18;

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
/// letters and capitals (but for one 16-byte key in 50,000), and little that
/// belongs in a configuration does: addresses, and paths, which are told by
/// their start. One key in 64 starts as a path does, and is then told from one
/// by its padding alone.
#[must_use]
pub fn may_hold_key(text: &str) -> bool {
    let path = ["/", "./", "../"]
        .iter()
        .any(|start| text.starts_with(start));
    let address = text.parse::<SocketAddr>().is_ok() || text.parse::<IpAddr>().is_ok();
    let mixed = text.bytes().any(|b| b.is_ascii_lowercase())
        && text.bytes().any(|b| b.is_ascii_uppercase());
    let padded = Method::ALL
        .into_iter()
        .any(|method| find(text, method).is_some());
    padded || (mixed && text.len() >= SHORTEST && !path && !address)
}

/// `text`, a message that may repeat a PSK, with every one in it shown as by
/// [`psk`]: as generated, or without the padding at its end.
#[must_use]
pub fn within(text: &str) -> String {
    let mut shown = text.to_owned();
    for method in Method::ALL {
        while let Some(found) = find(&shown, method).or_else(|| find_unpadded(&shown, method)) {
            shown = shown.replace(found, &psk(found));
        }
    }
    shown
}

/// Whether `text` is a PSK as generated, and nothing else.
pub(crate) fn is_key(text: &str) -> bool {
    Method::ALL
        .into_iter()
        .any(|method| Psk::from_base64(method, text).is_ok())
}

/// `text` with as many asterisks for every PSK in it, as generated: to look for
/// what is wrong with a configuration where no copy of a key is left behind.
pub(crate) fn blanked(text: &str) -> Zeroizing<String> {
    let mut blanked = Zeroizing::new(text.to_owned());
    for (at, key) in Method::ALL.into_iter().flat_map(|m| keys(text, m)) {
        // Not where a longer run ends in one: that may be a TOML escape.
        let before = text.as_bytes()[..at].last();
        if !before.is_some_and(|b| b.is_ascii_alphanumeric() || b"+/\\".contains(b)) {
            blanked.replace_range(at..at + key.len(), &"*".repeat(key.len()));
        }
    }
    blanked
}

/// The first PSK for `method` in `text`.
fn find(text: &str, method: Method) -> Option<&str> {
    keys(text, method).next().map(|(_, key)| key)
}

/// Every PSK for `method` in `text`, and where it starts.
fn keys(text: &str, method: Method) -> impl Iterator<Item = (usize, &str)> {
    let len = method.key_len().div_ceil(3) * 4;
    text.as_bytes()
        .windows(len)
        .enumerate()
        // Both key lengths need padding, which most text has none of.
        .filter(|(_, window)| window.ends_with(b"="))
        .filter_map(|(at, window)| Some((at, std::str::from_utf8(window).ok()?)))
        .filter(move |(_, window)| Psk::from_base64(method, window).is_ok())
}

/// The first PSK for `method` in `text` that lacks its padding, as a copy
/// that missed the end does, with nothing else of base64 next to it. One that
/// starts with `/` or has no capitals is taken for a path.
fn find_unpadded(text: &str, method: Method) -> Option<&str> {
    let len = (method.key_len() * 4).div_ceil(3);
    let padding = "=".repeat(len.next_multiple_of(4) - len);
    text.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '/'))
        .filter(|run| run.len() == len && !run.starts_with('/'))
        .filter(|run| run.bytes().any(|b| b.is_ascii_uppercase()))
        .find(|run| Psk::from_base64(method, &format!("{run}{padding}")).is_ok())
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
    fn a_blanked_text_has_no_key_and_everything_else_in_place() {
        for key in [PSK16, PSK32] {
            let blank = "*".repeat(key.len());
            for (before, after) in [
                ("", ""),
                ("psk = \"", "\"\n[tcp]\n"),
                ("psk=", " # é"),
                ("ss://m:", "@192.0.2.1:1"),
            ] {
                let text = format!("{before}{key}{after}{before}{key}");
                let expected = format!("{before}{blank}{after}{before}{blank}");
                assert_eq!(*blanked(&text), expected);
            }
            // The end of a longer run, or of an escape.
            for text in [
                format!("x{key}"),
                format!("\"\\u004{}\"", &format!("d{}", &key[1..])),
            ] {
                assert_eq!(*blanked(&text), text);
            }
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
            "ServerKey.txt",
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
        assert_eq!(value("keys/ServerKey.txt"), psk("keys/ServerKey.txt"));
        assert_eq!(value(&PSK32[..18]), psk(&PSK32[..18]));
        assert!(may_hold_key(&format!("/etc/ssp/{PSK16}")));
    }
}
