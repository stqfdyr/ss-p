//! Showing a configuration without its PSK, wherever in it the PSK was put.

use std::{
    fmt::Write as _,
    iter::repeat,
    net::{IpAddr, SocketAddr},
};

use base64::Engine as _;
use ss2022::{Method, Psk, leaving_no_copies};
use zeroize::Zeroizing;

/// A PSK as it is shown: the first 32 bits of the SHA-256 of its text,
/// enough to tell two keys apart and nothing more.
#[must_use]
pub fn psk(psk: &str) -> String {
    format!("<hidden sha256:{}>", hash(psk))
}

fn hash(psk: &str) -> String {
    let digest =
        leaving_no_copies(|| ring::digest::digest(&ring::digest::SHA256, psk.trim().as_bytes()));
    digest.as_ref()[..4]
        .iter()
        .fold(String::new(), |mut text, b| {
            let _ = write!(text, "{b:02x}");
            text
        })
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
    let padded = Method::ALL
        .into_iter()
        .any(|method| find(text, method).is_some());
    padded || (is_mixed(text) && text.len() >= SHORTEST && !path && !address)
}

/// Whether `text` has both small letters and capitals.
fn is_mixed(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_lowercase()) && text.bytes().any(|b| b.is_ascii_uppercase())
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

/// Whether `text` is a PSK, with its padding or without, and nothing else.
pub(crate) fn is_key(text: &str) -> bool {
    Method::ALL.into_iter().any(|method| {
        Psk::from_base64(method, text).is_ok() || find_unpadded(text, method) == Some(text)
    })
}

/// `text` with other letters and digits in whatever may be a PSK: to look for what
/// is wrong with a configuration where no copy of a key is left behind. Nothing
/// moves, what differs goes on differing, and the first eight are of the hash that
/// [`psk`] shows.
pub(crate) fn blanked(text: &str) -> Zeroizing<String> {
    // Also what a key in a link or a path has, or one with escapes.
    let of_key = |c: char| c.is_ascii_alphanumeric() || "+/-_%\\".contains(c);
    let mut blanked = Zeroizing::new(String::with_capacity(text.len()));
    let mut rest = text;
    while !rest.is_empty() {
        let (run, after) = rest.split_at(rest.find(|c| !of_key(c)).unwrap_or(rest.len()));
        let padding = after.len() - after.trim_start_matches('=').len();
        let padded = &rest[..run.len() + padding];
        // Escapes are of either case.
        let mixed = is_mixed(run) || run.contains('\\');
        if (run.len() >= SHORTEST && mixed) || has_key(padded) {
            blank(run, &hash(padded), &mut blanked);
        } else {
            blanked.push_str(run);
        }
        let (between, next) = after.split_at(after.find(of_key).unwrap_or(after.len()));
        blanked.push_str(between);
        rest = next;
    }
    blanked
}

/// Adds `run` to `blanked`, its letters and digits replaced by `hash` and then
/// underscores.
fn blank(run: &str, hash: &str, blanked: &mut String) {
    let mut other = hash.chars().chain(repeat('_'));
    for (at, part) in run.split_inclusive('\\').enumerate() {
        // An escape stays one.
        let escape = match part.as_bytes()[0] {
            _ if at == 0 => 0,
            b'x' => 3,
            b'u' => 5,
            b'U' => 9,
            _ => 1,
        };
        let (escape, part) = part.split_at(escape.min(part.len()));
        let code = escape.get(1..).unwrap_or("").trim_start_matches('0');
        if code.len() == 2 && code.bytes().all(|b| b.is_ascii_hexdigit()) {
            // For what may be a character of a key: for an underscore instead.
            blanked.push_str(&escape[..escape.len() - 2]);
            blanked.push_str("5f");
        } else {
            blanked.push_str(escape);
        }
        blanked.extend(part.chars().map(|c| {
            let of_name = c.is_ascii_alphanumeric();
            if of_name {
                other.next().unwrap_or(c)
            } else {
                c
            }
        }));
    }
}

/// Whether there is a PSK in `text`, with its padding or without.
fn has_key(text: &str) -> bool {
    Method::ALL
        .into_iter()
        .any(|method| find(text, method).is_some() || find_unpadded(text, method).is_some())
}

/// The first PSK for `method` in `text`.
fn find(text: &str, method: Method) -> Option<&str> {
    let len = method.key_len().div_ceil(3) * 4;
    text.as_bytes()
        .windows(len)
        // Both key lengths need padding, which most text has none of.
        .filter(|window| window.ends_with(b"="))
        .filter_map(|window| std::str::from_utf8(window).ok())
        .find(|window| Psk::from_base64(method, window).is_ok())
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
        .find(|run| {
            let padded = Zeroizing::new([run, padding.as_str()].concat());
            Psk::from_base64(method, &padded).is_ok()
        })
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
        let one_case = "A".repeat(22) + "==";
        for key in [PSK16, PSK32, &one_case] {
            for key in [key, key.trim_end_matches('=')] {
                let run = key.trim_end_matches('=').len();
                let blank = hash(key) + &"_".repeat(run - 8) + &key[run..];
                for (before, after) in [
                    ("", ""),
                    ("psk = \"", "\"\n[tcp]"),
                    ("psk=", " # é"),
                    ("ss://m:", "@192.0.2.1:1"),
                ] {
                    let text = format!("{before}{key}{after}\n{before}{key}");
                    let expected = format!("{before}{blank}{after}\n{before}{blank}");
                    assert_eq!(*blanked(&text), expected);
                }
            }
        }
        // What is no letter or digit stays, and so do escapes: TOML may care.
        for (text, expected) in [
            ("/etc/MDEyMzQ1+Njc4%3D", "/###/#####___+____%__"),
            ("MDEyMzQ1-jc4OWFiY2_lZg", "########-_____________"),
            (
                r"Ab\/DEyMzQ1Njc4OWFiY2RlZg==",
                r"##\/######_______________==",
            ),
            (r"MDEy\u004dzQ1Njc4OWFi", r"####\u005f####_______"),
            (r"MDEyMzQ1Njc4OWFi\U0000", r"########________\U0000"),
            (r"MDEyMzQ1Njc4OWFi\x4dY2", r"########________\x5f__"),
            (r"\u004d\x44\U00000045", r"\u005f\x5f\U0000005f"),
            // Not one of a key's characters, or cut short.
            (r"MDEyMzQ1Njc4OWFi\ud800\u4", r"########________\ud800\u4"),
            (r"MDEyMzQ1Njc4OWFiY2\", r"########__________\"),
        ] {
            let hash = hash(text);
            let mut hash = hash.chars();
            let filled = expected.chars().map(|c| match c {
                '#' => hash.next().unwrap(),
                _ => c,
            });
            assert_eq!(*blanked(text), filled.collect::<String>());
        }
        // Two of a length are still two.
        assert_ne!(*blanked(PSK16), *blanked("MDEyMzQ1Njc4OWFiY2RlZw=="));
        for text in [
            "",
            "keepaliveInterval = 1",
            "2022-blake3-aes-128-gcm",
            "123456789012345678901234567890",
        ] {
            assert_eq!(*blanked(text), text);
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
