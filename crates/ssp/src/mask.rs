//! Showing a configuration without its PSK, wherever in it the PSK was put.

use std::fmt::Write as _;

use ss2022::{Method, Psk};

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

/// `text` with whatever would do as a PSK in it shown as by [`psk`]; the rest
/// is then percent-decoded, as the PSK in an `ss://` link has to be to be found.
#[must_use]
pub fn within(text: &str) -> String {
    let decoded = percent_decoded(text);
    let shown = hidden(&decoded);
    if shown == decoded {
        // Decoding may have cut into one: `%` and two of its characters.
        hidden(text)
    } else {
        shown
    }
}

fn hidden(text: &str) -> String {
    let mut shown = text.to_owned();
    for method in Method::ALL {
        while let Some(found) = find(&shown, method).or_else(|| find_unpadded(&shown, method)) {
            shown = shown.replace(&found, &psk(&found));
        }
    }
    shown
}

fn percent_decoded(text: &str) -> String {
    let digit = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escaped = digit(bytes.get(at + 1))
            .zip(digit(bytes.get(at + 2)))
            .filter(|_| byte == b'%')
            .and_then(|(high, low)| u8::try_from(high * 16 + low).ok());
        decoded.push(escaped.unwrap_or(byte));
        at += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&decoded).into_owned()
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
/// that missed the end does: on its own, or as a part of a path. A part of a
/// path that is just as long may pass for one, and is hidden too.
fn find_unpadded(text: &str, method: Method) -> Option<String> {
    let padding = &"=="[..method.key_len().next_multiple_of(3) - method.key_len()];
    let len = method.key_len().div_ceil(3) * 4 - padding.len();
    let bytes = text.as_bytes();
    let base64 = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/');
    let ends = |at: Option<usize>| {
        let next = at.and_then(|at| bytes.get(at));
        next.is_none_or(|b| *b == b'/' || !base64(b))
    };
    bytes
        .windows(len)
        .enumerate()
        .filter(|(at, window)| {
            window.iter().all(base64) && ends(at.checked_sub(1)) && ends(Some(at + len))
        })
        .filter_map(|(_, window)| std::str::from_utf8(window).ok())
        .find(|key| Psk::from_base64(method, &format!("{key}{padding}")).is_ok())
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
        let unpadded = [PSK16, PSK32].map(|key| key.trim_end_matches('='));
        for key in [PSK16, PSK32].into_iter().chain(unpadded) {
            assert_eq!(within(key), psk(key));
            assert_eq!(
                within(&format!("read /é/{key}: \"{key}\"")),
                format!("read /é/{0}: \"{0}\"", psk(key))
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
            "/etc/shadowsocks/sspsk",
            // Longer than a key, on either side.
            &format!("x{}", &PSK16[..22]),
            &format!("{}x", &PSK16[..22]),
            "bm8ga2V5Cg==",
            // Nothing to hide: shown as written.
            "ss://m:a%3D%3D@[fe80::1%2]:1#a%20b",
        ] {
            assert_eq!(within(plain), plain);
        }
    }

    #[test]
    fn a_psk_is_found_percent_encoded() {
        // The characters `ssp share` escapes, and others may leave.
        let key = "+/A+zQ1Njc4OWFiY2RlZ/A==";
        assert_eq!(within(key), psk(key));
        for (link, shown) in [
            (
                "ss://m:%2B%2FA%2BzQ1Njc4OWFiY2RlZ%2FA%3D%3D@h:1#a%20b%",
                format!("ss://m:{}@h:1#a b%", psk(key)),
            ),
            (
                "ss://m%3a%2b%2fA+zQ1Njc4OWFiY2RlZ/A%3d%3d@h:1",
                format!("ss://m:{}@h:1", psk(key)),
            ),
            (
                "%2B%2FA%2BzQ1Njc4OWFiY2RlZ%2FA",
                psk(key.trim_end_matches('=')),
            ),
        ] {
            assert_eq!(within(link), shown);
        }
        // Not percent-encoded, though it looks it.
        let key = "ABEyMzQ1Njc4OWFiY2RlZg==";
        assert_eq!(within(&format!("%{key}")), format!("%{}", psk(key)));
    }

    #[test]
    fn a_psk_is_found_in_each_form_at_once() {
        let key = "+/A+zQ1Njc4OWFiY2RlZ/A==";
        let both = within(&format!("{PSK32} %2B%2FA%2BzQ1Njc4OWFiY2RlZ%2FA%3D%3D"));
        assert_eq!(both, format!("{} {}", psk(PSK32), psk(key)));
    }
}
