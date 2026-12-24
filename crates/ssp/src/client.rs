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
    let unsent = |e: io::Error| Error::Unsent(format!("{}: {e}", socket.display()));
    let failed = |e: io::Error| Error::Failed(format!("{}: {e}", socket.display()));
    let mut stream = UnixStream::connect(socket).map_err(|e| {
        let hint = match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                " (is ssp running with this control socket?)"
            }
            _ => "",
        };
        Error::Unreachable(format!("{}: {e}{hint}", socket.display()))
    })?;
    stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(unsent)?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(unsent)?;
    stream.write_all(line.as_bytes()).map_err(failed)?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(failed)?;
    if reply.is_empty() {
        return Err(Error::Failed("no reply from the server".to_owned()));
    }
    let foreign = || {
        Error::Failed(format!(
            "the server does not speak control protocol {PROTOCOL} (it answered {:?}); use the ssp binary of the running server",
            reply.lines().next().unwrap_or_default()
        ))
    };
    let mut reply: Value = serde_json::from_str(&reply).map_err(|_| foreign())?;
    if reply.get("v").and_then(Value::as_u64) != Some(u64::from(PROTOCOL)) {
        return Err(foreign());
    }
    if let Some(error) = reply.get("error") {
        return Err(Error::Refused(
            error
                .as_str()
                .map_or_else(|| error.to_string(), str::to_owned),
        ));
    }
    let ok = reply.get_mut("ok").ok_or_else(foreign)?.take();
    serde_json::from_value(ok).map_err(|e| Error::Failed(format!("decoding the reply: {e}")))
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::{
        proto::{Closed, MAX_CLOSE_IDS, Status},
        scratch::Scratch,
    };

    #[test]
    fn a_closed_connection_without_reply_is_an_error() {
        let dir = Scratch::new("client-unit-silent");
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // Reads the command, then closes without answering.
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(stream), &mut line).unwrap();
        });
        let err = request::<Status>(&path, &Request::Status).unwrap_err();
        assert!(
            matches!(&err, Error::Failed(e) if e == "no reply from the server"),
            "{err:?}"
        );
        server.join().unwrap();
    }

    #[test]
    fn a_close_request_of_the_most_ids_fits() {
        let ids = Request::Close {
            ids: vec![u64::MAX; MAX_CLOSE_IDS],
        };
        let line = serde_json::to_string(&Envelope {
            v: PROTOCOL,
            request: &ids,
        })
        .unwrap();
        assert!(line.len() < MAX_REQUEST, "{}", line.len());
        // A request of exactly MAX_REQUEST bytes, newline included, is sent;
        // one byte more is refused before connecting.
        let sized = |len: usize| {
            let mut ids = vec![1; (len - 30) / 2];
            loop {
                let request = Request::Close { ids: ids.clone() };
                let line = serde_json::to_string(&Envelope {
                    v: PROTOCOL,
                    request: &request,
                })
                .unwrap();
                match (line.len() + 1).cmp(&len) {
                    std::cmp::Ordering::Equal => return request,
                    std::cmp::Ordering::Less => ids.push(1),
                    std::cmp::Ordering::Greater => {
                        ids.pop();
                        ids[0] = 10;
                    }
                }
            }
        };
        let nowhere = Path::new("/nonexistent/control.sock");
        let err = request::<Closed>(nowhere, &sized(MAX_REQUEST)).unwrap_err();
        assert!(matches!(err, Error::Unreachable(_)), "{err:?}");
        let err = request::<Closed>(nowhere, &sized(MAX_REQUEST + 1)).unwrap_err();
        assert!(
            matches!(&err, Error::Unsent(e) if e.contains("limit of 4096")),
            "{err:?}"
        );
    }
}
