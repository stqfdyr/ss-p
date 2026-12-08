//! Recognizing a protocol, and the host it names, from the first bytes a
//! client sends on a stream: the TLS `ClientHello` SNI and the HTTP/1
//! request's host. A hello or request head may arrive over several reads, so
//! [`sniff_stream`] says when it needs more. QUIC datagrams go to
//! [`crate::QuicSniffer`].

use std::borrow::Cow;

use crate::{MAX_HELLO, Protocol, Sniffer, dns_name};

/// Outcome of sniffing what a client has sent so far.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamProgress {
    /// No sniffer recognizes these bytes, and more would not change that.
    Unknown,
    /// More bytes could settle it. The protocol whose message has begun, if
    /// any, is the answer should no more arrive (without a name).
    NeedMore(Option<Protocol>),
    /// A protocol, with the lowercase host it names if that is a usable name.
    Done(Protocol, Option<Box<str>>),
}

/// How much of a stream is sniffed: the largest hello in one record. Bytes
/// past it are not looked at, even when already received, so the answer
/// does not depend on how the stream was split into reads. A hello or
/// request line seen but not ended within it is the protocol without a
/// name; anything else unfinished is `Unknown`.
pub const MAX_STREAM_SNIFF: usize = RECORD_HEADER + MAX_HELLO;

/// Sniffs the start of a client's stream with `sniffers` (every stream
/// sniffer when empty). On `NeedMore` the caller appends what the client
/// sends next and asks again, until its deadline. Only the first
/// [`MAX_STREAM_SNIFF`] bytes count, and once there are that many the
/// answer is never `NeedMore`.
#[must_use]
pub fn sniff_stream(payload: &[u8], sniffers: &[Sniffer]) -> StreamProgress {
    let payload = &payload[..payload.len().min(MAX_STREAM_SNIFF)];
    let mut need_more = false;
    let mut seen = None;
    for (sniffer, protocol, sniff) in STREAM_SNIFFERS {
        if !sniffers.is_empty() && !sniffers.contains(&sniffer) {
            continue;
        }
        match sniff(payload) {
            Found::No => {}
            Found::More { begun } => {
                need_more = true;
                if begun {
                    seen = seen.or(Some(protocol));
                }
            }
            Found::Yes(host) => return StreamProgress::Done(protocol, host),
        }
    }
    match seen {
        _ if need_more && payload.len() < MAX_STREAM_SNIFF => StreamProgress::NeedMore(seen),
        Some(protocol) => StreamProgress::Done(protocol, None),
        None => StreamProgress::Unknown,
    }
}

/// A stream sniffer: what it makes of the bytes so far.
type StreamSniffer = fn(&[u8]) -> Found;

/// In the order tried.
const STREAM_SNIFFERS: [(Sniffer, Protocol, StreamSniffer); 2] = [
    (Sniffer::Tls, Protocol::Tls, tls),
    (Sniffer::Http, Protocol::Http, http),
];

/// Protocols where the server speaks first, or where waiting for client bytes
/// would stall a banner exchange that can never be TLS or HTTP, by well-known
/// port: FTP, SSH, SMTP and submission, POP3, IMAP, `MySQL`.
/// (sing-box also skips the implicit-TLS mail ports 465, 993 and 995, where
/// the client does speak first with a `ClientHello`.)
#[must_use]
pub const fn server_speaks_first(port: u16) -> bool {
    matches!(port, 21 | 22 | 25 | 110 | 143 | 587 | 3306)
}

/// What one sniffer makes of the bytes so far.
enum Found {
    No,
    /// Not settled yet; `begun` once the bytes are this protocol's message
    /// (a `ClientHello`, a request line) rather than a prefix of one.
    More {
        begun: bool,
    },
    /// Recognized; the lowercase host, if usable.
    Yes(Option<Box<str>>),
}

/// A recognized protocol, with or without a usable host name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Seen<'a> {
    Named(&'a str),
    Unnamed,
}

impl<'a> Seen<'a> {
    fn from_host(bytes: &'a [u8]) -> Self {
        valid_host(bytes).map_or(Self::Unnamed, Self::Named)
    }

    pub(crate) fn host(self) -> Option<&'a str> {
        match self {
            Self::Named(host) => Some(host),
            Self::Unnamed => None,
        }
    }
}

pub(crate) fn host_name(host: &str) -> Box<str> {
    host.to_ascii_lowercase().into_boxed_str()
}

/// A name a domain rule can match ([`dns_name`]), without a final dot. An
/// IPv4 literal is not one (SNI must not be one, RFC 6066 3; an HTTP host
/// that is one names no domain); IPv6 literals fail the character test.
fn valid_host(bytes: &[u8]) -> Option<&str> {
    dns_name(std::str::from_utf8(bytes).ok()?)
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }
}

/// TLS record header: content type, version, length.
const RECORD_HEADER: usize = 5;
/// TLS record content type of handshake messages.
const HANDSHAKE: u8 = 22;
/// Handshake message type of `ClientHello`.
const CLIENT_HELLO: u8 = 1;
/// Longest record fragment (RFC 8446 5.1).
const MAX_FRAGMENT: usize = 1 << 14;

/// The `ClientHello` opening a TLS stream, reassembled from as many
/// handshake records as it spans (RFC 8446 5.1 lets a message span records).
fn tls(payload: &[u8]) -> Found {
    let mut records = payload;
    let mut message: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    loop {
        if let Some(&kind) = message.first()
            && kind != CLIENT_HELLO
        {
            return Found::No;
        }
        if let Some(header) = message.get(..4) {
            let len = 4
                + (usize::from(header[1]) << 16
                    | usize::from(header[2]) << 8
                    | usize::from(header[3]));
            if len > MAX_HELLO {
                return Found::Yes(None);
            }
            if let Some(hello) = message.get(..len) {
                return client_hello(hello)
                    .map_or(Found::No, |seen| Found::Yes(seen.host().map(host_name)));
            }
        }
        let Some((header, body)) = records.split_first_chunk::<RECORD_HEADER>() else {
            // A record header cut short must still read as a handshake record.
            let fits = records.first().is_none_or(|&b| b == HANDSHAKE)
                && records.get(1).is_none_or(|&b| b == 3);
            // Begun once the hello's header and legacy_version (3.x) are in:
            // a lone type byte is too little to call a stream TLS.
            return if fits {
                Found::More {
                    begun: message.get(4) == Some(&3),
                }
            } else {
                Found::No
            };
        };
        // Any 3.x record version: hellos are sent as 3.1 for compatibility.
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if header[0] != HANDSHAKE || header[1] != 3 || len == 0 || len > MAX_FRAGMENT {
            return Found::No;
        }
        let (fragment, rest) = body.split_at(len.min(body.len()));
        records = rest;
        message = if message.is_empty() {
            Cow::Borrowed(fragment)
        } else {
            let mut joined = message.into_owned();
            joined.extend_from_slice(fragment);
            Cow::Owned(joined)
        };
    }
}

/// The SNI of a complete handshake message: `None` if `message` is not a
/// well-formed `ClientHello` up to its extensions.
pub(crate) fn client_hello(message: &[u8]) -> Option<Seen<'_>> {
    let mut c = Cursor(message);
    let handshake = c.take(4)?;
    if handshake[0] != CLIENT_HELLO {
        return None;
    }
    c.take(2 + 32)?; // legacy_version, random
    c.vec8()?; // legacy_session_id
    c.vec16()?; // cipher_suites
    c.vec8()?; // legacy_compression_methods
    let Some(extensions) = c.vec16() else {
        // A hello with no extensions at all (old clients) ends here.
        return c.0.is_empty().then_some(Seen::Unnamed);
    };
    let mut c = Cursor(extensions);
    while !c.0.is_empty() {
        let kind = c.u16()?;
        let body = c.vec16()?;
        if kind != 0 {
            continue;
        }
        let mut list = Cursor(Cursor(body).vec16()?);
        while !list.0.is_empty() {
            let name_type = list.u8()?;
            let name = list.vec16()?;
            if name_type == 0 {
                return Some(Seen::from_host(name));
            }
        }
        return Some(Seen::Unnamed);
    }
    Some(Seen::Unnamed)
}

/// An HTTP/1 request head (RFC 9112 3): the host its target names
/// (absolute-form or, for CONNECT, authority-form), else its first Host
/// header. `More` until the request line and either a Host header or the
/// end of the head have arrived.
fn http(payload: &[u8]) -> Found {
    let mut lines = Lines(payload);
    let Some(line) = lines.next() else {
        return if could_be_request_line(payload) {
            Found::More { begun: false }
        } else {
            Found::No
        };
    };
    let Some((method, target)) = request_line(line) else {
        return Found::No;
    };
    if let Some(authority) = authority(method, target) {
        return Found::Yes(host_of(authority));
    }
    for line in lines {
        if line.is_empty() {
            return Found::Yes(None);
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(b"host") {
            return Found::Yes(host_of(line[colon + 1..].trim_ascii()));
        }
    }
    Found::More { begun: true }
}

/// Complete lines, without their LF or CRLF (RFC 9112 2.2 lets a recipient
/// accept a bare LF).
struct Lines<'a>(&'a [u8]);

impl<'a> Iterator for Lines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let end = self.0.iter().position(|&b| b == b'\n')?;
        let line = &self.0[..end];
        self.0 = &self.0[end + 1..];
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }
}

/// RFC 9110 5.6.2 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `method SP request-target SP HTTP/1.x`: the method and the target.
fn request_line(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = line.split(|&b| b == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    let ok = parts.next().is_none()
        && !method.is_empty()
        && method.iter().all(|&b| is_tchar(b))
        && !target.is_empty()
        && !target.iter().any(u8::is_ascii_control)
        && version.len() == 8
        && version.starts_with(b"HTTP/1.")
        && version[7].is_ascii_digit();
    ok.then_some((method, target))
}

/// Whether an unfinished first line can still become a request line.
fn could_be_request_line(partial: &[u8]) -> bool {
    let partial = partial.strip_suffix(b"\r").unwrap_or(partial);
    let mut parts = partial.split(|&b| b == b' ');
    let method = parts.next().unwrap_or_default();
    if !method.iter().all(|&b| is_tchar(b)) {
        return false;
    }
    let Some(target) = parts.next() else {
        return true;
    };
    if method.is_empty() || target.iter().any(u8::is_ascii_control) {
        return false;
    }
    let Some(version) = parts.next() else {
        return true;
    };
    let pattern = b"HTTP/1.";
    !target.is_empty()
        && parts.next().is_none()
        && version.len() <= pattern.len() + 1
        && version.iter().zip(pattern).all(|(a, b)| a == b)
        && version.get(pattern.len()).is_none_or(u8::is_ascii_digit)
}

/// The authority of an absolute-form target (RFC 9112 3.2.2, which takes
/// precedence over Host) or of CONNECT's authority-form target (3.2.3).
fn authority<'a>(method: &[u8], target: &'a [u8]) -> Option<&'a [u8]> {
    if method == b"CONNECT" {
        return Some(target);
    }
    let scheme_end = target.windows(3).position(|w| w == b"://")?;
    let scheme = &target[..scheme_end];
    if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
        return None;
    }
    let rest = &target[scheme_end + 3..];
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    // Userinfo is deprecated (RFC 9110 4.2.4) but still parsed past.
    Some(
        authority
            .iter()
            .rposition(|&b| b == b'@')
            .map_or(authority, |at| &authority[at + 1..]),
    )
}

/// The lowercase name in `host[:port]`, if usable; a bracketed IPv6
/// literal is not a name.
fn host_of(value: &[u8]) -> Option<Box<str>> {
    let host = match value.iter().rposition(|&b| b == b':') {
        Some(i) if value[i + 1..].iter().all(u8::is_ascii_digit) => &value[..i],
        _ => value,
    };
    valid_host(host).map(host_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `ClientHello` carrying `sni`, as one handshake message.
    fn hello_message(sni: Option<&str>) -> Vec<u8> {
        padded_hello(sni, None)
    }

    /// A `ClientHello` carrying `sni`, with a padding extension when `pad`
    /// is given.
    fn padded_hello(sni: Option<&str>, pad: Option<usize>) -> Vec<u8> {
        let mut ext = Vec::new();
        if let Some(pad) = pad {
            ext.extend_from_slice(&[0, 21]);
            ext.extend_from_slice(&u16::try_from(pad).unwrap().to_be_bytes());
            ext.resize(ext.len() + pad, 0);
        }
        ext.extend_from_slice(&[0x00, 0x0b, 0, 2, 1, 0]); // ec_point_formats, before SNI
        if let Some(name) = sni {
            let n = u16::try_from(name.len()).unwrap();
            ext.extend_from_slice(&[0, 0]);
            ext.extend_from_slice(&(n + 5).to_be_bytes());
            ext.extend_from_slice(&(n + 3).to_be_bytes());
            ext.push(0);
            ext.extend_from_slice(&n.to_be_bytes());
            ext.extend_from_slice(name.as_bytes());
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[32]);
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![CLIENT_HELLO, 0];
        hs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend_from_slice(&body);
        hs
    }

    /// `message` in handshake records of at most `fragment` bytes each.
    fn records(message: &[u8], fragment: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in message.chunks(fragment) {
            out.extend_from_slice(&[HANDSHAKE, 3, 1]);
            out.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn done(protocol: Protocol, host: Option<&str>) -> StreamProgress {
        StreamProgress::Done(protocol, host.map(Box::from))
    }

    #[test]
    fn tls_sni() {
        let hello = records(&hello_message(Some("WWW.Example.com")), MAX_FRAGMENT);
        assert_eq!(
            sniff_stream(&hello, &[]),
            done(Protocol::Tls, Some("www.example.com"))
        );
        let no_sni = records(&hello_message(None), MAX_FRAGMENT);
        assert_eq!(sniff_stream(&no_sni, &[]), done(Protocol::Tls, None));
        assert_eq!(
            sniff_stream(&hello, &[Sniffer::Http]),
            StreamProgress::Unknown
        );
        for name in ["bad name", "192.0.2.1"] {
            let hello = records(&hello_message(Some(name)), MAX_FRAGMENT);
            assert_eq!(
                sniff_stream(&hello, &[]),
                done(Protocol::Tls, None),
                "{name}"
            );
        }
    }

    #[test]
    fn tls_hello_over_several_reads_and_records() {
        let message = hello_message(Some("split.example"));
        let expect = done(Protocol::Tls, Some("split.example"));
        for fragment in [1, 7, 40, MAX_FRAGMENT] {
            let stream = records(&message, fragment);
            assert_eq!(sniff_stream(&stream, &[]), expect, "fragment {fragment}");
            // Every cut short of the end asks for more; TLS once the hello's
            // header and version are in.
            let at =
                |k: usize| k / fragment * (fragment + RECORD_HEADER) + RECORD_HEADER + k % fragment;
            for cut in 0..stream.len() {
                let seen = (cut > at(4)).then_some(Protocol::Tls);
                assert_eq!(
                    sniff_stream(&stream[..cut], &[]),
                    StreamProgress::NeedMore(seen),
                    "fragment {fragment}, cut {cut}"
                );
            }
        }
    }

    #[test]
    fn tls_hello_size_limits() {
        // Padding extension header: 4 bytes.
        let base = padded_hello(Some("cap.test"), Some(0)).len();
        let sized = |len: usize| padded_hello(Some("cap.test"), Some(len - base));
        // A whole 16 KiB hello fits one record of the largest fragment.
        let mut full = records(&sized(MAX_HELLO), MAX_FRAGMENT);
        assert_eq!(full.len(), MAX_STREAM_SNIFF);
        full.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
        assert_eq!(
            sniff_stream(&full, &[]),
            done(Protocol::Tls, Some("cap.test"))
        );
        // In two records it ends past the bytes sniffed: TLS, no name.
        let split = records(&sized(MAX_HELLO), MAX_FRAGMENT / 2);
        assert_eq!(
            sniff_stream(&split[..MAX_STREAM_SNIFF - 1], &[]),
            StreamProgress::NeedMore(Some(Protocol::Tls))
        );
        for end in [MAX_STREAM_SNIFF, split.len()] {
            assert_eq!(
                sniff_stream(&split[..end], &[]),
                done(Protocol::Tls, None),
                "{end}"
            );
        }
        let over = records(&sized(MAX_HELLO + 1), MAX_FRAGMENT);
        assert_eq!(sniff_stream(&over, &[]), done(Protocol::Tls, None));
        // The length's top byte counts: a hello past 64 KiB is not cut short.
        let mut huge = hello_message(Some("x.test"));
        huge[1] = 1;
        assert_eq!(
            sniff_stream(&records(&huge, MAX_FRAGMENT), &[]),
            done(Protocol::Tls, None)
        );
    }

    #[test]
    fn http_head_past_the_sniffed_bytes() {
        let mut head = b"GET / HTTP/1.1\r\n".to_vec();
        while head.len() < MAX_STREAM_SNIFF {
            head.extend_from_slice(b"X-Pad: 0123456789\r\n");
        }
        head.extend_from_slice(b"Host: late.test\r\n\r\n");
        assert_eq!(
            sniff_stream(&head[..MAX_STREAM_SNIFF - 1], &[]),
            StreamProgress::NeedMore(Some(Protocol::Http))
        );
        assert_eq!(sniff_stream(&head, &[]), done(Protocol::Http, None));
        // A first line that never ends is not a request line.
        let long_line = vec![b'a'; MAX_STREAM_SNIFF];
        assert_eq!(sniff_stream(&long_line, &[]), StreamProgress::Unknown);
    }

    #[test]
    fn tls_rejects() {
        let message = hello_message(Some("a.example"));
        let good = records(&message, MAX_FRAGMENT);
        let mut alert = good.clone();
        alert[0] = 21;
        let mut version = good.clone();
        version[1] = 2;
        let mut server_hello = good.clone();
        server_hello[5] = 2;
        let mut empty_record = vec![HANDSHAKE, 3, 1, 0, 0];
        empty_record.extend_from_slice(&good);
        let mut oversized = good.clone();
        oversized[3..5].copy_from_slice(&u16::try_from(MAX_FRAGMENT + 1).unwrap().to_be_bytes());
        // A record of another type in the middle of the hello.
        let mut interleaved = records(&message[..10], 10);
        interleaved.extend_from_slice(&[23, 3, 3, 0, 1, 0]);
        for (name, bytes) in [
            ("alert", &alert[..]),
            ("version", &version),
            ("server hello", &server_hello),
            ("empty record", &empty_record),
            ("oversized record", &oversized),
            ("interleaved", &interleaved),
            ("short alert", &[21, 3][..]),
        ] {
            assert_eq!(
                sniff_stream(bytes, &[Sniffer::Tls]),
                StreamProgress::Unknown,
                "{name}"
            );
        }
        // A hello longer than MAX_HELLO is TLS, never named.
        let mut huge = vec![HANDSHAKE, 3, 1, 0, 4, CLIENT_HELLO];
        huge.extend_from_slice(&u32::try_from(MAX_HELLO).unwrap().to_be_bytes()[1..]);
        assert_eq!(sniff_stream(&huge, &[]), done(Protocol::Tls, None));
        // A complete message that is not a well-formed hello.
        let truncated_body = records(&[CLIENT_HELLO, 0, 0, 3, 3, 3, 7], MAX_FRAGMENT);
        assert_eq!(sniff_stream(&truncated_body, &[]), StreamProgress::Unknown);
    }

    #[test]
    fn http_host_header() {
        for (req, host) in [
            (
                &b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHOST: Example.COM:8080\r\n\r\n"[..],
                Some("example.com"),
            ),
            (
                b"POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\nHost: late.test\r\n",
                None,
            ),
            (b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: h.test:http\r\n\r\n", None),
            // Names by DNS label structure; a final dot is dropped.
            (b"GET / HTTP/1.1\r\nHost: a..b\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: 127.1\r\n\r\n", None),
            (
                b"GET / HTTP/1.1\r\nHost: foo-.blogspot.test\r\n\r\n",
                Some("foo-.blogspot.test"),
            ),
            (b"GET / HTTP/1.1\r\nHost: .\r\n\r\n", None),
            (
                b"GET / HTTP/1.1\r\nHost: Dot.Test.:80\r\n\r\n",
                Some("dot.test"),
            ),
            (
                b"GET / HTTP/1.1\nHost: bare-lf.test\n\n",
                Some("bare-lf.test"),
            ),
            (
                b"PROPFIND /d HTTP/1.1\r\nHost: dav.test\r\n\r\n",
                Some("dav.test"),
            ),
            (
                b"OPTIONS * HTTP/1.1\r\nHost: star.test\r\n\r\n",
                Some("star.test"),
            ),
            // The target's authority wins over Host (RFC 9112 3.2.2, 3.2.3).
            (
                b"GET HTTP://User@Abs.test:80/p?q HTTP/1.1\r\nHost: other.test\r\n\r\n",
                Some("abs.test"),
            ),
            (b"GET http://abs.test HTTP/1.1\r\n", Some("abs.test")),
            (b"CONNECT tunnel.test:443 HTTP/1.1\r\n", Some("tunnel.test")),
            (
                b"GET ftp://x.test/ HTTP/1.1\r\nHost: h.test\r\n",
                Some("h.test"),
            ),
        ] {
            assert_eq!(
                sniff_stream(req, &[]),
                done(Protocol::Http, host),
                "{}",
                String::from_utf8_lossy(req)
            );
        }
    }

    #[test]
    fn http_head_over_several_reads() {
        let req = b"GET /index.html HTTP/1.1\r\nAccept: */*\r\nHost: slow.test\r\n\r\n";
        let host_end = req.len() - 2;
        let line_end = req.iter().position(|&b| b == b'\n').unwrap() + 1;
        for cut in 0..host_end {
            let seen = (cut >= line_end).then_some(Protocol::Http);
            assert_eq!(
                sniff_stream(&req[..cut], &[]),
                StreamProgress::NeedMore(seen),
                "cut {cut}"
            );
        }
        for cut in host_end..=req.len() {
            assert_eq!(
                sniff_stream(&req[..cut], &[]),
                done(Protocol::Http, Some("slow.test"))
            );
        }
    }

    #[test]
    fn not_http() {
        for bytes in [
            &b"GET / HTTP/2\r\n"[..],
            b"GET / HTTP/1.1 x\r\n",
            b"GET  / HTTP/1.1\r\n",
            b"G(T / HTTP/1.1\r\n",
            b"GET / HTTP/1.10\r\n",
            b"SSH-2.0-OpenSSH\r\n",
            b"GET / FTP",
            b"GET / HTTP/1.1x",
            b"GET /\x01",
            b"\x00",
            b" GET",
        ] {
            assert_eq!(
                sniff_stream(bytes, &[Sniffer::Http]),
                StreamProgress::Unknown,
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
        for partial in [
            &b""[..],
            b"G",
            b"GET",
            b"GET ",
            b"GET /x",
            b"GET /x HTTP/1",
            b"GET /x HTTP/1.1\r",
        ] {
            assert_eq!(
                sniff_stream(partial, &[Sniffer::Http]),
                StreamProgress::NeedMore(None)
            );
        }
    }

    #[test]
    fn sniffers_filter_and_combine() {
        let hello = records(&hello_message(Some("a.example")), MAX_FRAGMENT);
        assert_eq!(
            sniff_stream(&hello, &[Sniffer::Quic]),
            StreamProgress::Unknown
        );
        assert_eq!(
            sniff_stream(&hello, &[Sniffer::Quic, Sniffer::Tls]),
            done(Protocol::Tls, Some("a.example"))
        );
        // Only the TLS sniffer still waits on a partial record header.
        assert_eq!(
            sniff_stream(&[HANDSHAKE], &[]),
            StreamProgress::NeedMore(None)
        );
        assert_eq!(
            sniff_stream(&[HANDSHAKE], &[Sniffer::Http]),
            StreamProgress::Unknown
        );
        assert_eq!(
            sniff_stream(b"GE", &[Sniffer::Tls]),
            StreamProgress::Unknown
        );
    }

    #[test]
    fn server_first_ports() {
        for port in [21, 22, 25, 110, 143, 587, 3306] {
            assert!(server_speaks_first(port), "{port}");
        }
        for port in [80, 443, 465, 993, 995, 5432] {
            assert!(!server_speaks_first(port), "{port}");
        }
    }
}
