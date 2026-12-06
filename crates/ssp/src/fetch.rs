//! HTTP(S) GET for remote rule-sets: one request per connection
//! (`Connection: close`), `If-None-Match` revalidation, a size cap and a few
//! redirects. URL handling and the response parser are IO-free so they can
//! be fuzzed.

use std::{borrow::Cow, io, net::Ipv6Addr, sync::Arc, time::Duration};

use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{dial, server::Live};

/// The system CA bundle on Debian and Alpine; kept current by the distribution.
pub const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Largest body accepted: what a rule-set may hold, plus room for the zlib
/// framing and header around a binary one at that size.
pub const MAX_BODY: usize = ssp_route::MAX_BODY + (64 << 10);
const MAX_HEAD: usize = 64 << 10;
/// Most bytes read for one response: the head, the body, and chunk framing
/// up to the size of the body, as chunks of 5 bytes and more take without
/// extensions or padded sizes.
const MAX_READ: usize = MAX_HEAD + 2 * MAX_BODY;
const MAX_REDIRECTS: usize = 3;
/// Whole fetch, redirects included.
pub(crate) const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// An `http` or `https` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    /// A lowercase DNS name, an IPv4 address, or an IPv6 address unbracketed.
    pub host: Box<str>,
    pub port: u16,
    /// Path and query, starting with `/`, as sent in the request line.
    pub path: Box<str>,
}

impl Url {
    /// Parses an absolute URL. The scheme is matched without regard to case;
    /// spaces, non-ASCII and the other bytes a request target may not hold
    /// are percent-encoded (see `encode_target`); the fragment is dropped.
    ///
    /// # Errors
    /// Not http or https; credentials, control characters or a malformed
    /// percent escape; a host that is neither a DNS name, an IPv4 address
    /// nor a bracketed IPv6 address; a port outside 1–65535.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("url {text:?}: {why}");
        if text.contains(char::is_control) {
            return Err(bad("control characters are not allowed"));
        }
        let (https, rest) = match text.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (true, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (false, rest),
            _ => return Err(bad("use http:// or https://")),
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let (authority, target) = rest
            .find(['/', '?'])
            .map_or((rest, ""), |i| rest.split_at(i));
        if authority.contains('@') {
            return Err(bad("credentials are not supported"));
        }
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (addr, after) = bracketed.split_once(']').ok_or_else(|| bad("unclosed ["))?;
            let addr: Ipv6Addr = addr
                .parse()
                .map_err(|_| bad("brackets must hold an IPv6 address"))?;
            let port = match after {
                "" => None,
                _ => Some(after.strip_prefix(':').ok_or_else(|| bad("bad port"))?),
            };
            (addr.to_string(), port)
        } else {
            let (host, port) = authority
                .split_once(':')
                .map_or((authority, None), |(host, port)| (host, Some(port)));
            let name = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_');
            if host.is_empty() || !host.bytes().all(name) {
                return Err(bad(
                    "the host must be a DNS name (xn-- form for IDN) or an IP address",
                ));
            }
            (host.to_ascii_lowercase(), port)
        };
        let default_port = if https { 443 } else { 80 };
        let port = match port {
            None | Some("") => default_port,
            Some(port) => number(port.as_bytes(), 10)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p != 0)
                .ok_or_else(|| bad("bad port"))?,
        };
        let target = if target.starts_with('/') {
            Cow::Borrowed(target)
        } else {
            Cow::Owned(format!("/{target}"))
        };
        Ok(Self {
            https,
            host: host.into(),
            port,
            path: encode_target(&target).map_err(bad)?.into(),
        })
    }

    /// Resolves a `Location` value, a URI reference (RFC 9110 section
    /// 10.2.2), against this URL as RFC 3986 section 5.2 does. The fragment
    /// is dropped and the result checked and encoded as in [`Url::parse`].
    ///
    /// # Errors
    /// The reference names another scheme or is malformed.
    pub fn join(&self, location: &str) -> Result<Self, String> {
        let bad = |why: &str| format!("redirect {location:?}: {why}");
        if location.contains(char::is_control) {
            return Err(bad("control characters are not allowed"));
        }
        let reference = location.split('#').next().unwrap_or_default();
        let absolute = if has_scheme(reference) {
            Some(Cow::Borrowed(reference))
        } else if reference.starts_with("//") {
            let scheme = if self.https { "https:" } else { "http:" };
            Some(Cow::Owned(format!("{scheme}{reference}")))
        } else {
            None
        };
        if let Some(absolute) = absolute {
            // Section 5.2.2 removes dot segments from these paths as well.
            let mut url = Self::parse(&absolute)?;
            let (path, query) = split_query(&url.path);
            url.path = with_query(remove_dot_segments(path), query).into();
            return Ok(url);
        }
        let (base_path, base_query) = split_query(&self.path);
        let (path, query) = split_query(reference);
        let (path, query) = if path.is_empty() {
            (base_path.to_owned(), query.or(base_query))
        } else if path.starts_with('/') {
            (remove_dot_segments(path), query)
        } else {
            let dir = base_path.rfind('/').map_or("/", |i| &base_path[..=i]);
            (remove_dot_segments(&format!("{dir}{path}")), query)
        };
        let path = encode_target(&with_query(path, query)).map_err(bad)?;
        Ok(Self {
            path: path.into(),
            ..self.clone()
        })
    }

    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.to_string()
        };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        write!(f, "{scheme}://{}{}", self.host_header(), self.path)
    }
}

fn split_query(target: &str) -> (&str, Option<&str>) {
    target
        .split_once('?')
        .map_or((target, None), |(path, query)| (path, Some(query)))
}

fn with_query(path: String, query: Option<&str>) -> String {
    match query {
        Some(query) => format!("{path}?{query}"),
        None => path,
    }
}

/// Whether a URI reference starts with a scheme (RFC 3986 section 3.1).
fn has_scheme(reference: &str) -> bool {
    reference.split_once(':').is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    })
}

/// RFC 3986 section 5.2.4, for a path that starts with `/`.
fn remove_dot_segments(path: &str) -> String {
    let mut kept = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        if segment == ".." {
            kept.pop();
        }
        if !matches!(segment, "." | "..") {
            kept.push(segment);
        } else if segments.peek().is_none() {
            // A trailing dot segment names the directory: "/a/b/.." is "/a/".
            kept.push("");
        }
    }
    if kept.is_empty() {
        return "/".to_owned();
    }
    kept.iter().flat_map(|segment| ["/", segment]).collect()
}

/// Percent-encodes the bytes RFC 3986 section 2 does not allow in a path or
/// query, except `[` and `]`, which browsers also send as they are, and
/// keeps existing escapes. Callers drop the fragment first, so no `#` comes.
fn encode_target(target: &str) -> Result<String, &'static str> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = target.as_bytes();
    let mut out = String::with_capacity(target.len());
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'%' if bytes
                .get(i + 1..i + 3)
                .is_none_or(|hex| !hex.iter().all(u8::is_ascii_hexdigit)) =>
            {
                return Err("malformed percent escape");
            }
            b'!'..=b'~' if !b"\"<>\\^`{|}".contains(&b) => out.push(char::from(b)),
            _ => {
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
    }
    Ok(out)
}

/// A parsed response.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub etag: Option<String>,
    pub location: Option<String>,
    pub body: Vec<u8>,
    /// The body ran to the end of the connection, where only a clean close
    /// tells a whole body from a cut-short one.
    pub until_close: bool,
}

/// Parses a complete response read until the server closed the connection
/// (RFC 9112), skipping interim 1xx responses before it. The body is bounded
/// by `Content-Length`, decoded from chunked encoding, or runs to the end;
/// anything over `limit` is an error.
///
/// # Errors
/// Malformed, incomplete, or too large.
pub fn parse_response(mut raw: &[u8], limit: usize) -> Result<Response, String> {
    loop {
        let end = raw
            .windows(4)
            .take(MAX_HEAD)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("response head missing or too long")?;
        let head = Head::parse(&raw[..end])?;
        raw = &raw[end + 4..];
        match head.status {
            101 => return Err("unexpected protocol switch".into()),
            // Interim responses have no body (RFC 9110 section 15.2).
            100..=199 => {}
            _ => return head.into_response(raw, limit),
        }
    }
}

/// The parts of a response head a download uses.
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
    etag: Option<String>,
    location: Option<String>,
}

impl Head {
    fn parse(head: &[u8]) -> Result<Self, String> {
        let mut lines = crlf_lines(head);
        let (http10, status) = lines
            .next()
            .and_then(status_line)
            .ok_or("bad status line")?;
        let mut fields: Vec<(&[u8], Cow<'_, [u8]>)> = Vec::new();
        for line in lines {
            let value = trim_ows(line);
            // RFC 9110 section 5.5. Rejected rather than replaced: an ETag
            // goes back out in the next request.
            if value.iter().any(|&b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err("header value holds CR, LF or NUL".into());
            }
            if let [b' ' | b'\t', ..] = line {
                // Obsolete line folding continues the previous field; a user
                // agent replaces it with a space (RFC 9112 section 5.2).
                let (_, previous) = fields.last_mut().ok_or("bad header line")?;
                // Empty pieces add nothing, so the value stays trimmed.
                let previous = previous.to_mut();
                if !value.is_empty() {
                    if !previous.is_empty() {
                        previous.push(b' ');
                    }
                    previous.extend_from_slice(value);
                }
                continue;
            }
            let colon = line
                .iter()
                .position(|&b| b == b':')
                .ok_or("bad header line")?;
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
                return Err("bad header name".into());
            }
            fields.push((name, Cow::Borrowed(trim_ows(&line[colon + 1..]))));
        }
        let mut head = Self {
            status,
            length: None,
            chunked: false,
            etag: None,
            location: None,
        };
        for (name, value) in fields {
            if name.eq_ignore_ascii_case(b"content-length") {
                let n = number(&value, 10).ok_or("bad content-length")?;
                if head.length.is_some_and(|m| m != n) {
                    return Err("conflicting content-length".into());
                }
                head.length = Some(n);
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if http10 {
                    // Faulty framing (RFC 9112 section 6.1).
                    return Err("transfer-encoding in an HTTP/1.0 response".into());
                }
                if head.chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    let value = String::from_utf8_lossy(&value);
                    return Err(format!("unsupported transfer-encoding {value:?}"));
                }
                head.chunked = true;
            } else if name.eq_ignore_ascii_case(b"etag") {
                // One that is not UTF-8 is dropped: the next download is in
                // full rather than revalidated.
                head.etag = String::from_utf8(value.into_owned()).ok();
            } else if name.eq_ignore_ascii_case(b"location") {
                head.location = String::from_utf8(value.into_owned()).ok();
            }
        }
        Ok(head)
    }

    fn into_response(self, rest: &[u8], limit: usize) -> Result<Response, String> {
        let (body, until_close) = if matches!(self.status, 204 | 304) {
            (Vec::new(), false)
        } else if self.chunked {
            (dechunk(rest, limit)?, false)
        } else if let Some(n) = self.length {
            if n > limit {
                return Err("body too large".into());
            }
            (rest.get(..n).ok_or("body cut short")?.to_vec(), false)
        } else {
            if rest.len() > limit {
                return Err("body too large".into());
            }
            (rest.to_vec(), true)
        };
        Ok(Response {
            status: self.status,
            etag: self.etag,
            location: self.location,
            body,
            until_close,
        })
    }
}

/// `HTTP/1.x SP 3DIGIT [SP reason]`: whether it is HTTP/1.0, and the code.
fn status_line(line: &[u8]) -> Option<(bool, u16)> {
    let [minor, b' ', rest @ ..] = line.strip_prefix(b"HTTP/1.")? else {
        return None;
    };
    let (code, reason) = rest.split_at_checked(3)?;
    let reason_ok = reason.is_empty()
        || (reason[0] == b' ' && !reason.iter().any(|&b| b.is_ascii_control() && b != b'\t'));
    if !minor.is_ascii_digit() || !reason_ok {
        return None;
    }
    let code = u16::try_from(number(code, 10)?).ok()?;
    Some((*minor == b'0', code))
}

/// The CRLF-terminated lines of a head. A bare CR or LF stays in its line,
/// where the checks on names and values reject it.
fn crlf_lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(head);
    std::iter::from_fn(move || {
        let text = rest?;
        if let Some(i) = text.windows(2).position(|w| w == b"\r\n") {
            rest = Some(&text[i + 2..]);
            Some(&text[..i])
        } else {
            rest = None;
            Some(text)
        }
    })
}

/// A token character (RFC 9110 section 5.6.2).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// Strips optional whitespace (spaces and tabs) from both ends.
fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    trim_ows_end(bytes)
}

fn trim_ows_end(mut bytes: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

/// `1*DIGIT` or `1*HEXDIG`; Rust's own parsers also take a sign.
fn number(text: &[u8], radix: u32) -> Option<usize> {
    if text.is_empty() || !text.iter().all(|&b| char::from(b).is_digit(radix)) {
        return None;
    }
    usize::from_str_radix(std::str::from_utf8(text).ok()?, radix).ok()
}

fn dechunk(mut data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("chunk size missing")?;
        // chunk-size [BWS ";" chunk-ext]
        let size = data[..line_end]
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default();
        let size = number(trim_ows_end(size), 16).ok_or("bad chunk size")?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if size > limit - out.len() {
            return Err("body too large".into());
        }
        let chunk = data.get(..size).ok_or("chunk cut short")?;
        out.extend_from_slice(chunk);
        data = data
            .get(size..)
            .and_then(|d| d.strip_prefix(b"\r\n"))
            .ok_or("chunk not terminated")?;
    }
}

/// TLS settings with the system's root certificates.
///
/// # Errors
/// The bundle cannot be read or holds no certificate.
pub fn tls_connector(bundle: &str) -> Result<TlsConnector, String> {
    let mut roots = RootCertStore::empty();
    let certs = CertificateDer::pem_file_iter(bundle).map_err(|e| format!("{bundle}: {e}"))?;
    for cert in certs {
        let cert = cert.map_err(|e| format!("{bundle}: {e}"))?;
        // Odd certificates in a distribution bundle are skipped, not fatal.
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(format!("{bundle}: no certificates"));
    }
    // ring stays: aws-lc-rs, the post-quantum alternative, adds a C build.
    #[expect(
        deprecated,
        reason = "post-quantum key exchange buys nothing for public rule-sets"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// What a fetch found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fetched {
    NotModified,
    Body { body: Vec<u8>, etag: Option<String> },
}

/// Where one response leads.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Done(Fetched),
    Follow(Url),
}

/// GETs `url`, revalidating against `etag`.
pub(crate) async fn fetch(
    live: &Live,
    tls: Option<&TlsConnector>,
    url: &Url,
    etag: Option<&str>,
) -> io::Result<Fetched> {
    timeout(FETCH_TIMEOUT, fetch_following(live, tls, url, etag))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "download timed out"))?
}

async fn fetch_following(
    live: &Live,
    tls: Option<&TlsConnector>,
    url: &Url,
    etag: Option<&str>,
) -> io::Result<Fetched> {
    let mut url = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        let (raw, closed_cleanly) = get(live, tls, &url, etag).await?;
        let response = parse_response(&raw, MAX_BODY).map_err(io::Error::other)?;
        match step(&url, etag.is_some(), response, closed_cleanly).map_err(io::Error::other)? {
            Step::Done(fetched) => return Ok(fetched),
            Step::Follow(next) => url = next,
        }
    }
    Err(io::Error::other("too many redirects"))
}

/// Decides on the response to a GET of `url`.
fn step(
    url: &Url,
    revalidating: bool,
    response: Response,
    closed_cleanly: bool,
) -> Result<Step, String> {
    match response.status {
        200 if response.until_close && !closed_cleanly => {
            Err("connection closed without TLS close_notify; the body may be cut short".into())
        }
        200 => Ok(Step::Done(Fetched::Body {
            body: response.body,
            etag: response.etag,
        })),
        304 if revalidating => Ok(Step::Done(Fetched::NotModified)),
        301 | 302 | 303 | 307 | 308 => {
            let location = response
                .location
                .ok_or("redirect without a usable location")?;
            let next = url.join(&location)?;
            if url.https && !next.https {
                return Err("refusing a redirect from https to http".into());
            }
            if next == *url {
                // An empty or fragment-only Location: following it repeats
                // the same request until the redirect limit.
                return Err(format!("redirect {location:?} leads back to the same url"));
            }
            Ok(Step::Follow(next))
        }
        status => Err(format!("http status {status}")),
    }
}

/// One request; returns the raw response read to the end, and whether the
/// connection closed cleanly (always so without TLS, which cannot tell).
async fn get(
    live: &Live,
    tls: Option<&TlsConnector>,
    url: &Url,
    etag: Option<&str>,
) -> io::Result<(Vec<u8>, bool)> {
    let tcp = &live.config.tcp;
    // The URL comes from the operator's config: private addresses are fine.
    let stream = dial::dial_name(
        &live.resolver,
        &url.host,
        url.port,
        live.config.dns.strategy.0,
        tcp.fallback_delay.get(),
        tcp.connect_timeout.get(),
        false,
    )
    .await?;
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ssp/{}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        url.path,
        url.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    if let Some(etag) = etag {
        request = request + "If-None-Match: " + etag + "\r\n";
    }
    request.push_str("\r\n");
    if url.https {
        let tls = tls.ok_or_else(|| io::Error::other("TLS is not set up"))?;
        let name = ServerName::try_from(url.host.to_string()).map_err(io::Error::other)?;
        let mut stream = tls.connect(name, stream).await?;
        stream.write_all(request.as_bytes()).await?;
        read_all(&mut stream).await
    } else {
        let mut stream = stream;
        stream.write_all(request.as_bytes()).await?;
        read_all(&mut stream).await
    }
}

/// Reads to the end, up to the size cap, and tells whether the end was
/// clean: a TLS peer that closes without `close_notify` ends the read with
/// `UnexpectedEof`, which `step` accepts only where the framing shows the
/// body whole.
async fn read_all(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return Ok((out, true)),
            Ok(n) => {
                if out.len() + n > MAX_READ {
                    return Err(io::Error::other("response too large"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok((out, false));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::ReadBuf;

    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    #[test]
    fn urls() {
        let u = url("https://Raw.Example.com/a/b.srs?x=1#frag");
        assert_eq!(
            (u.https, &*u.host, u.port, &*u.path),
            (true, "raw.example.com", 443, "/a/b.srs?x=1")
        );
        let u = url("http://[::1]:8080");
        assert_eq!((&*u.host, u.port, &*u.path), ("::1", 8080, "/"));
        assert_eq!(u.to_string(), "http://[::1]:8080/");
        assert_eq!(url("http://[0:0::1]/").host.as_ref(), "::1");
        assert_eq!(url("HTTPS://h?q").to_string(), "https://h/?q");
        assert_eq!(url("http://h:/a").port, 80);
        assert_eq!(url("http://h:0080/").port, 80);
        assert_eq!(url("http://192.0.2.1:65535/").port, 65535);
        for bad in [
            "ftp://x/",
            "https://",
            "https:/h/",
            "https://u:p@h/",
            "http://h:x/",
            "http://h:+80/",
            "http://h:0/",
            "http://h:65536/",
            "http://[::1/",
            "http://[::1]x/",
            "http://[h]/",
            "http://::1/",
            "http://例子.com/",
            "http://h h/",
            "http://h/a\r\nX: y",
            "http://h/a\tb",
            "http://h/%zz",
            "http://h/%4",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn targets_are_percent_encoded() {
        assert_eq!(&*url("https://h/a b.srs").path, "/a%20b.srs");
        assert_eq!(&*url("https://h/规则.srs").path, "/%E8%A7%84%E5%88%99.srs");
        assert_eq!(
            &*url("https://h/a\"<>\\^`{|}").path,
            "/a%22%3C%3E%5C%5E%60%7B%7C%7D"
        );
        assert_eq!(&*url("https://h/a?q=1 2").path, "/a?q=1%202");
        // Existing escapes and the characters RFC 3986 allows stay as they are.
        let kept = "/a%2Fb/!$&'()*+,;=:@-._~?x=[y]";
        assert_eq!(&*url(&format!("https://h{kept}")).path, kept);
        // Encoding is idempotent, so a URL survives its own display.
        for text in ["https://h/a b?c d", "http://[::1]:8/%41/é"] {
            let u = url(text);
            assert_eq!(url(&u.to_string()), u);
        }
    }

    #[test]
    fn references_resolve_as_in_rfc_3986() {
        // Section 5.4; "g:h" and "http:g" name no host and are refused.
        let base = url("http://a/b/c/d;p?q");
        for (reference, target) in [
            ("//g", "http://g/"),
            ("g", "http://a/b/c/g"),
            ("./g", "http://a/b/c/g"),
            ("g/", "http://a/b/c/g/"),
            ("/g", "http://a/g"),
            ("?y", "http://a/b/c/d;p?y"),
            ("g?y", "http://a/b/c/g?y"),
            ("#s", "http://a/b/c/d;p?q"),
            ("g#s", "http://a/b/c/g"),
            ("g?y#s", "http://a/b/c/g?y"),
            (";x", "http://a/b/c/;x"),
            ("g;x", "http://a/b/c/g;x"),
            ("", "http://a/b/c/d;p?q"),
            (".", "http://a/b/c/"),
            ("./", "http://a/b/c/"),
            ("..", "http://a/b/"),
            ("../", "http://a/b/"),
            ("../g", "http://a/b/g"),
            ("../..", "http://a/"),
            ("../../", "http://a/"),
            ("../../g", "http://a/g"),
            ("../../../g", "http://a/g"),
            ("../../../../g", "http://a/g"),
            ("/./g", "http://a/g"),
            ("/../g", "http://a/g"),
            ("g.", "http://a/b/c/g."),
            (".g", "http://a/b/c/.g"),
            ("g..", "http://a/b/c/g.."),
            ("..g", "http://a/b/c/..g"),
            ("./../g", "http://a/b/g"),
            ("./g/.", "http://a/b/c/g/"),
            ("g/./h", "http://a/b/c/g/h"),
            ("g/../h", "http://a/b/c/h"),
            ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
            ("g;x=1/../y", "http://a/b/c/y"),
            ("g?y/./x", "http://a/b/c/g?y/./x"),
            ("g?y/../x", "http://a/b/c/g?y/../x"),
            ("g#s/./x", "http://a/b/c/g"),
            ("g#s/../x", "http://a/b/c/g"),
            ("g/h:x", "http://a/b/c/g/h:x"),
            ("1g:h", "http://a/b/c/1g:h"),
            ("https://x/y", "https://x/y"),
            ("HTTP://x", "http://x/"),
            // Section 5.2.2: absolute and network-path references lose
            // their dot segments too.
            ("http://x/a/../b", "http://x/b"),
            ("HTTP://x/./a?b/../c", "http://x/a?b/../c"),
            ("//g/./h/..", "http://g/"),
        ] {
            assert_eq!(
                base.join(reference).unwrap().to_string(),
                target,
                "{reference}"
            );
        }
        for bad in ["g:h", "http:g", "ftp://x/", "/a%zz", "a\tb", "/a\u{7f}"] {
            assert!(base.join(bad).is_err(), "{bad}");
        }
        let tls = url("https://h:8443/d/a.srs?v=1");
        assert_eq!(tls.join("//cdn/x").unwrap().to_string(), "https://cdn/x");
        assert_eq!(
            tls.join("b c.srs").unwrap().to_string(),
            "https://h:8443/d/b%20c.srs"
        );
    }

    fn response(raw: &[u8]) -> Result<Response, String> {
        parse_response(raw, 10)
    }

    #[test]
    fn responses() {
        let ok = response(b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nabcEXTRA")
            .unwrap();
        assert_eq!(
            (ok.status, ok.etag.as_deref(), &ok.body[..], ok.until_close),
            (200, Some("\"v1\""), &b"abc"[..], false)
        );
        let chunked = response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2 ;x\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(
            (&chunked.body[..], chunked.until_close),
            (&b"abcde"[..], false)
        );
        let eof = response(b"HTTP/1.0 200 OK\r\n\r\nall of it").unwrap();
        assert_eq!((&eof.body[..], eof.until_close), (&b"all of it"[..], true));
        let nm =
            response(b"HTTP/1.1 304 Not Modified\r\nETag: x\r\nContent-Length: 5\r\n\r\n").unwrap();
        assert_eq!((nm.status, nm.body.len(), nm.until_close), (304, 0, false));
        let bare = response(b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(bare.status, 200);
        let redirect = response(b"HTTP/1.1 302 Found\r\nlocation:  /b \r\n\r\n").unwrap();
        assert_eq!(redirect.location.as_deref(), Some("/b"));
        for (raw, why) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..], "cut short"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", "too large"),
            (b"HTTP/1.1 200 OK\r\n\r\n0123456789A", "too large"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nab", "too large"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab", "cut short"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabc", "not terminated"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2", "size missing"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nab\r\n0\r\n\r\n", "chunk size"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 2\r\nab\r\n0\r\n\r\n", "chunk size"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "transfer-encoding"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", "transfer-encoding"),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", "transfer-encoding"),
            (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.0"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "conflicting"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nab", "content-length"),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 1, 1\r\n\r\na", "content-length"),
            (b"HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nab", "header name"),
            (b"HTTP/1.1 200 OK\r\n: x\r\n\r\n", "header name"),
            (b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n", "header line"),
            (b"HTTP/1.1 200 OK\r\n folded first\r\n\r\n", "header line"),
            (b"HTTP/1.1 200 OK\r\nETag: x\nInjected: y\r\n\r\n", "CR, LF or NUL"),
            (b"HTTP/1.1 200 OK\r\nETag: x\ry\r\n\r\n", "CR, LF or NUL"),
            (b"HTTP/1.1 200 OK\r\nETag: x\0\r\n\r\n", "CR, LF or NUL"),
            (b"HTTP/1.1 200 OK\r\nX: a\r\n \0\r\n\r\n", "CR, LF or NUL"),
            (b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", "status line"),
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "protocol switch"),
            (b"HTTP/2 200\r\n\r\n", "status line"),
            (b"HTTP/1.1 +200 OK\r\n\r\n", "status line"),
            (b"HTTP/1.1 2000 OK\r\n\r\n", "status line"),
            (b"HTTP/1.x 200 OK\r\n\r\n", "status line"),
            (b"SSH-2.0\r\n\r\n", "status line"),
            (b"HTTP/1.1 200 OK\r\n", "head missing"),
        ] {
            let e = response(raw).unwrap_err();
            assert!(e.contains(why), "{}: {e}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn bodies_may_fill_the_limit_exactly() {
        let at = |raw: &[u8]| parse_response(raw, 4).map(|r| r.body);
        assert_eq!(
            at(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd").unwrap(),
            b"abcd"
        );
        assert_eq!(at(b"HTTP/1.1 200 OK\r\n\r\nabcd").unwrap(), b"abcd");
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n3\r\nbcd\r\n0\r\n\r\n";
        assert_eq!(at(chunked).unwrap(), b"abcd");
        // The limit counts what earlier chunks took.
        let over = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n4\r\nbcde\r\n0\r\n\r\n";
        assert!(at(over).unwrap_err().contains("too large"));
    }

    #[test]
    fn interim_responses_are_skipped() {
        let ok = response(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .unwrap();
        assert_eq!((ok.status, &ok.body[..]), (200, &b"ok"[..]));
        // An interim response is not the answer, however many come.
        let e = response(b"HTTP/1.1 103 Early Hints\r\n\r\n").unwrap_err();
        assert!(e.contains("head missing"), "{e}");
    }

    #[test]
    fn fields_follow_rfc_9110_and_9112() {
        // Obsolete folding is unfolded into one value.
        let folded =
            response(b"HTTP/1.1 302 Found\r\nLocation: /a\r\n\t/b\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        assert_eq!(folded.location.as_deref(), Some("/a /b"));
        // A value may start on a continuation line; blank ones add nothing.
        for (raw, location) in [
            (&b"HTTP/1.1 302 Found\r\nLocation:\r\n /b\r\n\r\n"[..], "/b"),
            (
                b"HTTP/1.1 302 Found\r\nLocation: /b\r\n \r\n\t\r\n\r\n",
                "/b",
            ),
        ] {
            assert_eq!(response(raw).unwrap().location.as_deref(), Some(location));
        }
        let length = response(b"HTTP/1.1 200 OK\r\nContent-Length:\r\n 2\r\n\r\nab").unwrap();
        assert_eq!(length.body, b"ab");
        // obs-text elsewhere is opaque; an ETag holding it is not kept.
        let latin1 = response(
            b"HTTP/1.1 200 OK\r\nX-Name: caf\xe9\r\nETag: \"\xe9\"\r\nContent-Length: 2\r\n\r\nab",
        )
        .unwrap();
        assert_eq!((latin1.etag, &latin1.body[..]), (None, &b"ab"[..]));
        // Names are matched without regard to case; the last ETag wins.
        let cased =
            response(b"HTTP/1.1 200 OK\r\nETAG: a\r\netag: b\r\ncontent-LENGTH: 1\r\n\r\nxy")
                .unwrap();
        assert_eq!(
            (cased.etag.as_deref(), &cased.body[..]),
            (Some("b"), &b"x"[..])
        );
        // Identical Content-Length fields agree.
        let twice = response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx")
            .unwrap();
        assert_eq!(twice.body, b"x");
        // Chunked encoding overrides Content-Length (RFC 9112 section 6.3).
        let both = response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: Chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(both.body, b"x");
    }

    fn reply(status: u16, location: Option<&str>, until_close: bool) -> Response {
        Response {
            status,
            etag: Some("e".into()),
            location: location.map(Into::into),
            body: b"x".to_vec(),
            until_close,
        }
    }

    #[test]
    fn steps() {
        let tls = url("https://h/d/a.srs");
        let body = Step::Done(Fetched::Body {
            body: b"x".to_vec(),
            etag: Some("e".into()),
        });
        assert_eq!(step(&tls, false, reply(200, None, false), false), Ok(body));
        assert!(step(&tls, false, reply(200, None, true), true).is_ok());
        let cut = step(&tls, false, reply(200, None, true), false).unwrap_err();
        assert!(cut.contains("close_notify"), "{cut}");
        assert_eq!(
            step(&tls, true, reply(304, None, false), true),
            Ok(Step::Done(Fetched::NotModified))
        );
        assert!(step(&tls, false, reply(304, None, false), true).is_err());
        for status in [301, 302, 303, 307, 308] {
            assert_eq!(
                step(&tls, false, reply(status, Some("b.srs"), true), false),
                Ok(Step::Follow(url("https://h/d/b.srs"))),
            );
        }
        for (response, why) in [
            (reply(302, None, false), "location"),
            (reply(302, Some("http://h/a.srs"), false), "https to http"),
            (reply(302, Some("ftp://h/a.srs"), false), "http://"),
            (reply(300, Some("/b"), false), "status 300"),
            (reply(404, None, false), "status 404"),
        ] {
            let e = step(&tls, true, response, true).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        // Empty, fragment-only or self references would repeat the request.
        for location in ["", "#top", "a.srs", "/d/a.srs", "https://h/d/./a.srs"] {
            let e = step(&tls, false, reply(302, Some(location), false), true).unwrap_err();
            assert!(e.contains("same url"), "{location}: {e}");
        }
        let plain = url("http://h/a.srs");
        assert_eq!(
            step(
                &plain,
                false,
                reply(302, Some("https://h/a.srs"), false),
                true
            ),
            Ok(Step::Follow(url("https://h/a.srs")))
        );
    }

    /// Sends its bytes, then fails as rustls does on a close without
    /// `close_notify`.
    struct Truncated(Option<&'static [u8]>);

    impl AsyncRead for Truncated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(match self.0.take() {
                Some(data) => {
                    buf.put_slice(data);
                    Ok(())
                }
                None => Err(io::ErrorKind::UnexpectedEof.into()),
            })
        }
    }

    #[tokio::test]
    async fn reads_tell_a_clean_close_from_a_cut() {
        let mut clean: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nabc";
        assert_eq!(
            read_all(&mut clean).await.unwrap(),
            (b"HTTP/1.1 200 OK\r\n\r\nabc".to_vec(), true)
        );
        let (raw, clean) = read_all(&mut Truncated(Some(b"HTTP/1.1 200 OK\r\n\r\nab")))
            .await
            .unwrap();
        assert_eq!(
            (&raw[..], clean),
            (&b"HTTP/1.1 200 OK\r\n\r\nab"[..], false)
        );
        let e = read_all(&mut Truncated(None)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn reads_stop_at_the_size_cap() {
        let cap = MAX_READ as u64;
        let (raw, _) = read_all(&mut tokio::io::repeat(b'a').take(cap))
            .await
            .unwrap();
        assert_eq!(raw.len() as u64, cap);
        let e = read_all(&mut tokio::io::repeat(b'a').take(cap + 1))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("too large"), "{e}");
    }

    #[tokio::test]
    async fn a_body_at_the_limit_in_small_chunks_is_read_whole() {
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for chunk in vec![b'a'; MAX_BODY].chunks(64) {
            raw.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            raw.extend_from_slice(chunk);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let (read, _) = read_all(&mut raw.as_slice()).await.unwrap();
        assert_eq!(
            parse_response(&read, MAX_BODY).unwrap().body.len(),
            MAX_BODY
        );
    }

    #[test]
    fn the_body_limit_covers_a_binary_set_at_the_parser_limit() {
        // Stored zlib blocks add 5 bytes per 65 535; the header is 4 bytes.
        let stored = ssp_route::MAX_BODY + ssp_route::MAX_BODY.div_ceil(65_535) * 5 + 4 + 6;
        assert!(MAX_BODY >= stored);
    }
}
