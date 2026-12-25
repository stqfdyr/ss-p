//! The client end of the control socket: asks a running server.

use std::{
    io::{self, Read as _, Write as _},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};

use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::{
    config::MAX_DNS_TIMEOUT,
    proto::{MAX_REQUEST, PROTOCOL, REQUEST_TIMEOUT, Request},
};

/// Past a DNS lookup of both families in turn, each up to `dns.timeout`.
const REPLY_TIMEOUT: Duration = MAX_DNS_TIMEOUT
    .saturating_mul(2)
    .saturating_add(Duration::from_secs(20));

/// A request as sent: the protocol version beside the request's fields.
#[derive(Serialize)]
struct Envelope<'a> {
    v: u32,
    #[serde(flatten)]
    request: &'a Request,
}

/// Why a request to a running server failed, and whether it may have been
/// carried out.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The socket could not be connected to: no server, or no access.
    /// Nothing was sent.
    #[error("{0}")]
    Unreachable(String),
    /// The request could not be sent: too long, say. Nothing was sent.
    #[error("{0}")]
    Unsent(String),
    /// The server answered with an error. Its requests fail before they
    /// act; only a reply it could not encode would come after, and the
    /// reply types always encode.
    #[error("{0}")]
    Refused(String),
    /// Failed once the request was sent: no reply, or nonsense. The server
    /// may have carried it out.
    #[error("{0}")]
    Failed(String),
}

impl Error {
    /// Whether the server may have carried the request out.
    #[must_use]
    pub const fn may_have_run(&self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Sends one request to a running server and decodes its answer.
///
/// # Errors
/// [`Error::Unreachable`] and [`Error::Unsent`]: nothing was sent.
/// [`Error::Refused`]: the server answered with an error. [`Error::Failed`]:
/// no usable reply came, and the request may have been carried out, so
/// retrying one that is not idempotent needs care ([`Error::may_have_run`]).
pub fn request<T: DeserializeOwned>(socket: &Path, request: &Request) -> Result<T, Error> {
    let line = encode(request)?;
    let unsent = |e: io::Error| Error::Unsent(format!("{}: {e}", socket.display()));
    let failed = |e: io::Error| Error::Failed(format!("{}: {e}", socket.display()));
    let mut stream = connect(socket)?;
    stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(unsent)?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(unsent)?;
    stream.write_all(line.as_bytes()).map_err(failed)?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(failed)?;
    decode(&reply)
}

/// The request as sent, newline included.
fn encode(request: &Request) -> Result<String, Error> {
    let mut line = serde_json::to_string(&Envelope {
        v: PROTOCOL,
        request,
    })
    .map_err(|e| Error::Unsent(format!("encoding the request: {e}")))?;
    line.push('\n');
    if line.len() > MAX_REQUEST {
        return Err(Error::Unsent(format!(
            "request of {} bytes is over the control socket's limit of {MAX_REQUEST}",
            line.len()
        )));
    }
    Ok(line)
}

fn connect(socket: &Path) -> Result<UnixStream, Error> {
    UnixStream::connect(socket).map_err(|e| {
        let hint = match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                " (is ssp running with this control socket?)"
            }
            _ => "",
        };
        Error::Unreachable(format!("{}: {e}{hint}", socket.display()))
    })
}

fn decode<T: DeserializeOwned>(reply: &str) -> Result<T, Error> {
    if reply.is_empty() {
        return Err(Error::Failed("no reply from the server".to_owned()));
    }
    let foreign = || {
        Error::Failed(format!(
            "the server does not speak control protocol {PROTOCOL} (it answered {:?}); use the ssp binary of the running server",
            reply.lines().next().unwrap_or_default()
        ))
    };
    let mut value: Value = serde_json::from_str(reply).map_err(|_| foreign())?;
    if value.get("v").and_then(Value::as_u64) != Some(u64::from(PROTOCOL)) {
        return Err(foreign());
    }
    if let Some(error) = value.get("error") {
        return Err(Error::Refused(
            error
                .as_str()
                .map_or_else(|| error.to_string(), str::to_owned),
        ));
    }
    let ok = value.get_mut("ok").ok_or_else(foreign)?.take();
    serde_json::from_value(ok).map_err(|e| Error::Failed(format!("decoding the reply: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{Closed, MAX_CLOSE_IDS};

    #[test]
    fn replies_decode_or_say_why_not() {
        let closed = |reply| decode::<Closed>(reply).map_err(|e| (e.may_have_run(), e.to_string()));
        assert_eq!(
            closed("{\"v\":3,\"ok\":{\"closed\":[1],\"unknown\":[]}}\n"),
            Ok(Closed {
                closed: vec![1],
                unknown: Vec::new(),
            })
        );
        assert_eq!(
            closed("{\"v\":3,\"error\":\"bad\"}\n"),
            Err((false, "bad".to_owned()))
        );
        for (reply, why) in [
            ("", "no reply"),
            ("ok\nmore", "protocol 3 (it answered \"ok\")"),
            ("{\"v\":2,\"ok\":null}", "protocol 3"),
            ("{\"v\":3}", "protocol 3"),
            ("{\"v\":3,\"ok\":null}", "decoding the reply"),
        ] {
            let (may_have_run, e) = closed(reply).unwrap_err();
            assert!(may_have_run && e.contains(why), "{reply}: {e}");
        }
    }

    #[test]
    fn a_request_is_encoded_up_to_the_limit() {
        let most = Request::Close {
            ids: vec![u64::MAX; MAX_CLOSE_IDS],
        };
        encode(&most).unwrap();
        let named = |len| {
            encode(&Request::DnsLookup {
                name: "x".repeat(len),
                family: None,
            })
        };
        let longest = MAX_REQUEST - named(0).unwrap().len();
        assert_eq!(named(longest).unwrap().len(), MAX_REQUEST);
        let err = named(longest + 1).unwrap_err();
        assert!(
            matches!(&err, Error::Unsent(e) if e.contains("limit of 4096")),
            "{err:?}"
        );
    }
}
