//! Recognizing a protocol, and the host it names, from the first bytes a
//! client sends: the TLS `ClientHello` SNI, the HTTP/1 Host header, and the
//! SNI in a QUIC Initial (see [`crate::QuicSniffer`]).

use crate::{MAX_DOMAIN_LEN, Network, Protocol, QuicProgress, QuicSniffer, Sniffer};

/// The protocol and lowercase host found in `payload`, trying `sniffers`
/// in order. For UDP this looks at one datagram only: a QUIC `ClientHello`
/// spread over several comes back as QUIC without a host; feed all of them
/// to a [`QuicSniffer`] instead.
#[must_use]
pub fn sniff(
    network: Network,
    payload: &[u8],
    sniffers: &[Sniffer],
) -> Option<(Protocol, Option<Box<str>>)> {
    let all = sniffers.is_empty();
    let wants = |s: Sniffer| all || sniffers.contains(&s);
    if network == Network::Tcp {
        if wants(Sniffer::Tls)
            && let Some(host) = tls_server_name(payload)
        {
            return Some((Protocol::Tls, host.host().map(host_name)));
        }
        if wants(Sniffer::Http)
            && let Some(host) = http_host(payload)
        {
            return Some((Protocol::Http, host.host().map(host_name)));
        }
    }
    if network == Network::Udp && wants(Sniffer::Quic) {
        return match QuicSniffer::new().push(payload) {
            QuicProgress::NotQuic => None,
            QuicProgress::NeedMore => Some((Protocol::Quic, None)),
            QuicProgress::Done(host) => Some((Protocol::Quic, host)),
        };
    }
    None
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

fn valid_host(bytes: &[u8]) -> Option<&str> {
    let host = std::str::from_utf8(bytes).ok()?;
    let ok = !host.is_empty()
        && host.len() <= MAX_DOMAIN_LEN
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    ok.then_some(host)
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

/// `Some(Seen::Unnamed)`: a `ClientHello` without SNI. `None`: not a `ClientHello`, or
/// cut off before the extensions (a hello split over several records or
/// chunks is not reassembled).
fn tls_server_name(payload: &[u8]) -> Option<Seen<'_>> {
    let mut c = Cursor(payload);
    let header = c.take(5)?;
    if header[0] != 0x16 || header[1] != 3 {
        return None;
    }
    let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    client_hello(&c.0[..record_len.min(c.0.len())])
}

/// The SNI of a handshake message, the same way: `None` if `message` is not
/// a `ClientHello` or ends before its extensions.
pub(crate) fn client_hello(message: &[u8]) -> Option<Seen<'_>> {
    let mut c = Cursor(message);
    let handshake = c.take(4)?;
    if handshake[0] != 1 {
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

const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

/// `Some(Seen::Unnamed)`: an HTTP/1 request without a usable Host header.
fn http_host(payload: &[u8]) -> Option<Seen<'_>> {
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let mut lines = payload.split(|&b| b == b'\n');
    let request_line = lines.next()?.strip_suffix(b"\r")?;
    if !request_line.windows(7).any(|w| w == b" HTTP/1") {
        return None;
    }
    for line in lines {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if !line[..colon].eq_ignore_ascii_case(b"host") {
            continue;
        }
        let value = line[colon + 1..].trim_ascii();
        // Strip a port; a bracketed IPv6 literal is not a domain.
        let host = match value.iter().rposition(|&b| b == b':') {
            Some(i) if value[i + 1..].iter().all(u8::is_ascii_digit) => &value[..i],
            _ => value,
        };
        return Some(Seen::from_host(host));
    }
    Some(Seen::Unnamed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `ClientHello` carrying `sni`, as one record.
    pub(crate) fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0x00, 0x0b, 0, 2, 1, 0]); // ec_point_formats, before SNI
        if let Some(name) = sni {
            let n = name.len() as u16;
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
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1, 0];
        hs.extend_from_slice(&(body.len() as u16).to_be_bytes());
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_sni() {
        let hello = client_hello(Some("WWW.Example.com"));
        assert_eq!(
            sniff(Network::Tcp, &hello, &[]),
            Some((Protocol::Tls, Some("www.example.com".into())))
        );
        assert_eq!(
            sniff(Network::Tcp, &client_hello(None), &[]),
            Some((Protocol::Tls, None))
        );
        assert_eq!(sniff(Network::Tcp, &hello, &[Sniffer::Http]), None);
        assert_eq!(sniff(Network::Udp, &hello, &[]), None);
        for cut in [3, 10, 50, hello.len() - 3] {
            assert_eq!(tls_server_name(&hello[..cut]), None, "cut at {cut}");
        }
        assert_eq!(
            tls_server_name(&client_hello(Some("bad name"))),
            Some(Seen::Unnamed)
        );
    }

    #[test]
    fn http_host_header() {
        let req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHOST: Example.COM:8080\r\n\r\n";
        assert_eq!(
            sniff(Network::Tcp, req, &[]),
            Some((Protocol::Http, Some("example.com".into())))
        );
        let no_host = b"POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\nHost: late.test\r\n";
        assert_eq!(
            sniff(Network::Tcp, no_host, &[]),
            Some((Protocol::Http, None))
        );
        assert_eq!(sniff(Network::Tcp, b"GET / HTTP/2\r\n", &[]), None);
        assert_eq!(sniff(Network::Tcp, b"SSH-2.0-OpenSSH\r\n", &[]), None);
        let v6 = b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n";
        assert_eq!(sniff(Network::Tcp, v6, &[]), Some((Protocol::Http, None)));
    }
}
