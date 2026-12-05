//! HTTP(S) GET for remote rule-sets: one request per connection
//! (`Connection: close`), `If-None-Match` revalidation, a size cap and a few
//! redirects. The response parser is separate and IO-free so it can be fuzzed.

use std::{io, sync::Arc, time::Duration};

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
/// Largest body accepted; public rule-sets are well under 1 MiB.
pub const MAX_BODY: usize = 32 << 20;
const MAX_HEAD: usize = 64 << 10;
const MAX_REDIRECTS: usize = 3;
/// Whole fetch, redirects included.
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// An `http` or `https` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    pub host: Box<str>,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: Box<str>,
}

impl Url {
    /// # Errors
    /// Not an absolute http(s) URL with a host.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || format!("url {text:?}: use http:// or https:// with a host");
        let (https, rest) = if let Some(rest) = text.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = text.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(bad());
        };
        let rest = rest.split('#').next().unwrap_or_default();
        let (authority, path) = rest
            .find(['/', '?'])
            .map_or((rest, "/"), |i| rest.split_at(i));
        if authority.contains('@') {
            return Err(format!("url {text:?}: credentials are not supported"));
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6.split_once(']').ok_or_else(bad)?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| bad())?,
                None if after.is_empty() => default_port,
                None => return Err(bad()),
            };
            (host, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, p)) => (host, p.parse().map_err(|_| bad())?),
                None => (authority, default_port),
            }
        };
        if host.is_empty() || host.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err(bad());
        }
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        Ok(Self {
            https,
            host: host.to_ascii_lowercase().into(),
            port,
            path: path.into(),
        })
    }

    /// Resolves a `Location` header against this URL.
    fn join(&self, location: &str) -> Result<Self, String> {
        if location.starts_with("http://") || location.starts_with("https://") {
            Self::parse(location)
        } else if location.starts_with('/') && !location.starts_with("//") {
            Ok(Self {
                path: location.into(),
                ..self.clone()
            })
        } else {
            Err(format!("unsupported redirect {location:?}"))
        }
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

/// A parsed response.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub etag: Option<String>,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

/// Parses a complete response read until the server closed the connection.
/// The body is bounded by `Content-Length`, decoded from chunked encoding,
/// or runs to the end; anything over `limit` is an error.
///
/// # Errors
/// Malformed, incomplete, or too large.
pub fn parse_response(raw: &[u8], limit: usize) -> Result<Response, String> {
    let end = raw
        .windows(4)
        .take(MAX_HEAD)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("response head missing or too long")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "response head is not UTF-8")?;
    let body = &raw[end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err("bad status line".into());
    };
    if !version.starts_with("HTTP/1.") {
        return Err("bad status line".into());
    }
    let status: u16 = code.parse().map_err(|_| "bad status code")?;
    let (mut length, mut chunked, mut etag, mut location) = (None, false, None, None);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("bad header line")?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n: usize = value.parse().map_err(|_| "bad content-length")?;
            if length.is_some_and(|m| m != n) {
                return Err("conflicting content-length".into());
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.eq_ignore_ascii_case("chunked");
            if !chunked {
                return Err(format!("unsupported transfer-encoding {value:?}"));
            }
        } else if name.eq_ignore_ascii_case("etag") {
            etag = Some(value.to_owned());
        } else if name.eq_ignore_ascii_case("location") {
            location = Some(value.to_owned());
        }
    }
    let body = if status == 304 || status == 204 || (100..200).contains(&status) {
        Vec::new()
    } else if chunked {
        dechunk(body, limit)?
    } else if let Some(n) = length {
        if n > limit {
            return Err("body too large".into());
        }
        body.get(..n).ok_or("body cut short")?.to_vec()
    } else {
        if body.len() > limit {
            return Err("body too large".into());
        }
        body.to_vec()
    };
    Ok(Response {
        status,
        etag,
        location,
        body,
    })
}

fn dechunk(mut data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("chunk size missing")?;
        let size_text = std::str::from_utf8(&data[..line_end]).map_err(|_| "bad chunk size")?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| "bad chunk size")?;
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
#[derive(Debug)]
pub(crate) enum Fetched {
    NotModified,
    Body { body: Vec<u8>, etag: Option<String> },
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
        let raw = get(live, tls, &url, etag).await?;
        let response = parse_response(&raw, MAX_BODY).map_err(io::Error::other)?;
        match response.status {
            200 => {
                return Ok(Fetched::Body {
                    body: response.body,
                    etag: response.etag,
                });
            }
            304 if etag.is_some() => return Ok(Fetched::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                let location = response
                    .location
                    .ok_or_else(|| io::Error::other("redirect without location"))?;
                let next = url.join(&location).map_err(io::Error::other)?;
                if url.https && !next.https {
                    return Err(io::Error::other("refusing a redirect from https to http"));
                }
                url = next;
            }
            status => return Err(io::Error::other(format!("http status {status}"))),
        }
    }
    Err(io::Error::other("too many redirects"))
}

/// One request; returns the raw response read to the end.
async fn get(
    live: &Live,
    tls: Option<&TlsConnector>,
    url: &Url,
    etag: Option<&str>,
) -> io::Result<Vec<u8>> {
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

/// Reads to EOF, up to the size cap. A TLS peer that closes without
/// `close_notify` ends the read too; `parse_response` catches truncation
/// wherever the framing makes it visible.
async fn read_all(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() + n > MAX_BODY + MAX_HEAD {
                    return Err(io::Error::other("response too large"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok(out);
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("https://Raw.Example.com/a/b.srs?x=1#frag").unwrap();
        assert_eq!(
            (u.https, &*u.host, u.port, &*u.path),
            (true, "raw.example.com", 443, "/a/b.srs?x=1")
        );
        let u = Url::parse("http://[::1]:8080").unwrap();
        assert_eq!((&*u.host, u.port, &*u.path), ("::1", 8080, "/"));
        assert_eq!(u.to_string(), "http://[::1]:8080/");
        for bad in [
            "ftp://x/",
            "https://",
            "https://u:p@h/",
            "http://h:x/",
            "http://[::1/",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
        let base = Url::parse("https://h/a").unwrap();
        assert_eq!(base.join("/b").unwrap().to_string(), "https://h/b");
        assert!(base.join("//evil/").is_err());
    }

    #[test]
    fn responses() {
        let ok = parse_response(
            b"HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 3\r\n\r\nabcEXTRA",
            10,
        )
        .unwrap();
        assert_eq!(
            (ok.status, ok.etag.as_deref(), &ok.body[..]),
            (200, Some("\"v1\""), &b"abc"[..])
        );
        let chunked = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x\r\nde\r\n0\r\n\r\n", 10).unwrap();
        assert_eq!(chunked.body, b"abcde");
        let eof = parse_response(b"HTTP/1.0 200 OK\r\n\r\nall of it", 10).unwrap();
        assert_eq!(eof.body, b"all of it");
        let nm = parse_response(b"HTTP/1.1 304 Not Modified\r\nETag: x\r\n\r\n", 10).unwrap();
        assert_eq!((nm.status, nm.body.len()), (304, 0));
        for (raw, why) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..],
                "cut short",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n",
                "too large",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nab",
                "too large",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab",
                "cut short",
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
                "transfer-encoding",
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                "conflicting",
            ),
            (b"SSH-2.0\r\n\r\n", "status line"),
            (b"HTTP/1.1 200 OK\r\n", "head missing"),
        ] {
            let e = parse_response(raw, 10).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
    }
}
