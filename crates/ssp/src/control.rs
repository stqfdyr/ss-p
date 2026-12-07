//! Local control socket: one request per connection in the protocol of
//! [`proto`]. Access is limited by the socket's mode (0600) and its
//! directory.

mod proto;

pub use proto::{
    CacheState, Closed, ConnInfo, Conns, Counts, DnsAnswer, DnsFlushed, FamilyAnswer, IpFamily,
    LimitsStatus, LogLevels, MAX_CLOSE_IDS, PROTOCOL, ReloadStatus, Request, RuleSetInfo,
    RuleSetKind, RuleSetStatus, RuleSetUpdate, RuleSetUpdates, RuleSets, Status, TcpStatus,
    Traffic, Transport, UdpStatus, UpdateResult,
};

use std::{
    io::{self, Read as _, Write as _},
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

use serde::{Deserialize as _, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use ssp_dns::Family;
use ssp_route::Network;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    time::{Instant, sleep, timeout_at},
};
use tracing::warn;

use crate::{
    keys::{self, Effective},
    logging,
    server::{AbortOnDrop, Live, Reloader, Server, now},
    trace::{TraceArgs, trace_live},
};

/// Longest request accepted, newline included.
const MAX_REQUEST: usize = 4096;
/// Bytes read and dropped after an overlong request.
const MAX_DISCARD: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Server side: how long a forced rule-set update waits for its downloads:
/// one already running when it came, then its own.
const UPDATE_TIMEOUT: Duration = crate::fetch::FETCH_TIMEOUT
    .saturating_mul(2)
    .saturating_add(Duration::from_secs(10));
/// Client side: past a forced update's wait; a reload reads every rule-set
/// and may take a while too.
const REPLY_TIMEOUT: Duration = UPDATE_TIMEOUT.saturating_add(Duration::from_secs(20));

/// Binds the control socket, replacing the file a previous run left behind.
///
/// # Errors
/// The path is taken by something else, or bind failed.
pub(crate) fn bind(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let context =
        |e: io::Error| io::Error::new(e.kind(), format!("control {}: {e}", path.display()));
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(context(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exists and is not a socket",
            )));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(context(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another process serves it",
            )));
        }
        std::fs::remove_file(path).map_err(context)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(context)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(context)?;
    listener.set_nonblocking(true).map_err(context)?;
    Ok(listener)
}

/// A serving control socket; its file is removed when this is dropped.
pub(crate) struct Control {
    pub(crate) path: PathBuf,
    _accept: AbortOnDrop,
}

impl Control {
    pub(crate) fn start(
        server: &Rc<Server>,
        path: PathBuf,
        listener: UnixListener,
        reloader: Reloader,
    ) -> Self {
        let accept = tokio::task::spawn_local(accept_loop(Rc::clone(server), listener, reloader));
        Self {
            path,
            _accept: AbortOnDrop(accept),
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn accept_loop(server: Rc<Server>, listener: UnixListener, reloader: Reloader) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::task::spawn_local(handle(Rc::clone(&server), stream, reloader.clone()));
            }
            Err(e) => {
                warn!(error = %e, "control accept failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle(server: Rc<Server>, mut stream: UnixStream, reloader: Reloader) {
    let mut buf = [0u8; MAX_REQUEST];
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let parsed = match read_request(&mut stream, &mut buf, deadline).await {
        Some(Read::Request(len)) => parse(&buf[..len]),
        Some(Read::TooLong) => Err(format!("request longer than {MAX_REQUEST} bytes")),
        None => return,
    };
    let answer = match parsed {
        Ok(request) => answer(&server, &reloader, request).await,
        Err(e) => Err(e),
    };
    let reply = match answer {
        Ok(value) => json!({ "v": PROTOCOL, "ok": value }),
        Err(e) => json!({ "v": PROTOCOL, "error": e }),
    };
    let _ = send(&mut stream, format!("{reply}\n").as_bytes()).await;
}

/// Writes the reply and closes the connection. A client that stops
/// reading has [`REQUEST_TIMEOUT`] to take it, so it cannot hold the task.
async fn send(stream: &mut UnixStream, reply: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    timeout_at(deadline, async {
        stream.write_all(reply).await?;
        stream.shutdown().await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

/// What [`read_request`] found.
enum Read {
    /// A request of this many bytes, up to a newline or EOF.
    Request(usize),
    /// More than `MAX_REQUEST` bytes.
    TooLong,
}

/// Reads one request into `buf` by `deadline`; `None` when the client
/// went quiet, closed early or failed. The rest of a request too long for
/// `buf` is read and dropped, up to `MAX_DISCARD` bytes and within the
/// deadline: closing with unread input makes the client's read fail with
/// ECONNRESET before it sees the reply.
async fn read_request(
    stream: &mut UnixStream,
    buf: &mut [u8; MAX_REQUEST],
    deadline: Instant,
) -> Option<Read> {
    let mut len = 0;
    while len < buf.len() {
        let n = timeout_at(deadline, stream.read(&mut buf[len..]))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return Some(Read::Request(len));
        }
        // The request ends at its newline; anything after it is ignored.
        if let Some(i) = buf[len..len + n].iter().position(|&b| b == b'\n') {
            return Some(Read::Request(len + i));
        }
        len += n;
    }
    let mut rest = [0u8; 1024];
    let mut discarded = 0;
    while discarded < MAX_DISCARD {
        match timeout_at(deadline, stream.read(&mut rest)).await {
            // The request filled `buf` exactly and ended at EOF.
            Ok(Ok(0)) if discarded == 0 => return Some(Read::Request(len)),
            Ok(Ok(n)) if n > 0 && !rest[..n].contains(&b'\n') => discarded += n,
            _ => break,
        }
    }
    Some(Read::TooLong)
}

/// A request line, checked for this protocol version.
fn parse(line: &[u8]) -> Result<Request, String> {
    let value: Value = serde_json::from_slice(line.trim_ascii()).map_err(|_| {
        format!(
            "not a control protocol {PROTOCOL} request; use the ssp binary of the running server"
        )
    })?;
    match value.get("v") {
        Some(v) if v.as_u64() == Some(u64::from(PROTOCOL)) => {}
        v => {
            return Err(format!(
                "control protocol {}; this server speaks {PROTOCOL}: use the ssp binary of the running server",
                v.map_or_else(|| "missing".to_owned(), Value::to_string)
            ));
        }
    }
    Request::deserialize(value).map_err(|e| format!("bad request: {e}"))
}

/// The loaded configuration's values, the PSK masked, with the log level
/// `ssp log level` set in place of the file's until the next reload.
fn config_in_force(server: &Server) -> Result<Effective, String> {
    let live = server.live();
    let mut effective = keys::effective(live.config.text.as_str(), false)?;
    let level = server.log_level.get();
    if level != live.config.log.level {
        effective.overlay(&["log", "level"], level.name().into());
    }
    Ok(effective)
}

async fn answer(server: &Server, reloader: &Reloader, request: Request) -> Result<Value, String> {
    let encode = |value: Result<Value, serde_json::Error>| {
        value.map_err(|e| format!("encoding the reply: {e}"))
    };
    let value = match request {
        Request::RuleSets => serde_json::to_value(RuleSets {
            rule_sets: rule_sets(&server.live()),
        }),
        Request::UpdateRuleSets { tags } => {
            return encode(serde_json::to_value(update_rule_sets(server, &tags).await?));
        }
        Request::DnsLookup { name, family } => {
            return encode(serde_json::to_value(dns_lookup(server, name, family).await));
        }
        Request::DnsFlush => serde_json::to_value(DnsFlushed {
            entries: server.live().resolver.flush(),
        }),
        Request::LogLevel { level } => {
            let current = server.log_level.get();
            if let Some(level) = level
                && level != current
            {
                // Logged under the more verbose of the two levels, so that
                // going quieter is recorded too.
                let configured = server.live().config.log.level;
                let said = || {
                    warn!(%level, %configured, "log level changed");
                };
                if level < current {
                    said();
                }
                logging::set_level(level);
                server.log_level.set(level);
                if level > current {
                    said();
                }
            }
            serde_json::to_value(LogLevels {
                level: server.log_level.get(),
                configured: server.live().config.log.level,
            })
        }
        Request::Trace {
            udp,
            source,
            sniff,
            target,
        } => {
            let args = TraceArgs {
                network: if udp { Network::Udp } else { Network::Tcp },
                source,
                sniff,
                target,
            };
            let live = server.live();
            return encode(serde_json::to_value(
                trace_live(&live, &args, server.udp.dual_stack).await?,
            ));
        }
        Request::Status => serde_json::to_value(status(server)),
        Request::Config => serde_json::to_value(config_in_force(server)?),
        Request::Conns => serde_json::to_value(Conns {
            conns: server.conns.list(),
        }),
        Request::Close { mut ids } => {
            // A TCP connection stays listed until its task ends, so a
            // repeated ID would be counted closed twice.
            let mut seen = std::collections::HashSet::new();
            ids.retain(|id| seen.insert(*id));
            let (closed, unknown) = ids.into_iter().partition(|&id| server.conns.close(id));
            serde_json::to_value(Closed { closed, unknown })
        }
        Request::Reload => return reloader.reload_from_disk().await.map(|()| Value::Null),
    };
    encode(value)
}

/// Every rule-set of the generation in force.
fn rule_sets(live: &Live) -> Vec<RuleSetInfo> {
    let route = &live.config.route;
    let router = live.router();
    let handles = live.sets.borrow();
    route
        .tags
        .iter()
        .zip(router.rule_sets())
        .enumerate()
        .map(|(index, (tag, set))| {
            let (kind, source) = if let Some(r) = route.remotes.iter().find(|r| r.index == index) {
                (RuleSetKind::Remote, Some(r.url.to_string()))
            } else if let Some(l) = route.locals.iter().find(|l| l.index == index) {
                (RuleSetKind::Local, Some(l.path.display().to_string()))
            } else {
                (RuleSetKind::Inline, None)
            };
            let state = handles
                .get(index)
                .map_or_default(|h| h.state.borrow().clone());
            let (last_result, error) = state.last.map_or((None, None), |(r, e)| (Some(r), e));
            RuleSetInfo {
                tag: tag.clone(),
                kind,
                source,
                rules: set.len(),
                loaded_at: state.loaded_at,
                checked_at: state.checked_at,
                next_check_at: state.next_check_at,
                last_result,
                error,
            }
        })
        .collect()
}

/// Makes the named sets (every set that can be checked, when none is
/// named) check now, and waits for each to finish its check.
async fn update_rule_sets(server: &Server, tags: &[String]) -> Result<RuleSetUpdates, String> {
    let live = server.live();
    let route = &live.config.route;
    let mut waiting = Vec::new();
    {
        let handles = live.sets.borrow();
        // Every tag checked before any set is kicked: a refused request
        // must not have started a download.
        for tag in tags {
            let Some(index) = route.tags.iter().position(|t| t == tag) else {
                return Err(format!("no rule-set {tag:?}"));
            };
            if handles.get(index).is_none_or(|h| h.kick.is_none()) {
                return Err(format!("rule-set {tag:?} is inline: nothing to update"));
            }
        }
        for (index, tag) in route.tags.iter().enumerate() {
            if !tags.is_empty() && !tags.contains(tag) {
                continue;
            }
            if let Some((handle, kick)) = handles
                .get(index)
                .and_then(|h| h.kick.as_ref().map(|k| (h, k)))
            {
                let mut state = handle.state.clone();
                let before = state.borrow_and_update().started;
                kick.notify_one();
                waiting.push((index, tag.clone(), state, before));
            }
        }
    }
    let deadline = Instant::now() + UPDATE_TIMEOUT;
    let mut results = Vec::new();
    for (index, tag, mut state, before) in waiting {
        let (result, error) =
            match timeout_at(deadline, state.wait_for(|s| s.checks > before)).await {
                Ok(Ok(state)) => state
                    .last
                    .clone()
                    .unwrap_or((UpdateResult::Failed, Some("no result".to_owned()))),
                Ok(Err(_)) => (
                    UpdateResult::Failed,
                    Some("the configuration was reloaded meanwhile".to_owned()),
                ),
                Err(_) => (
                    UpdateResult::Failed,
                    Some(format!("still running after {}s", UPDATE_TIMEOUT.as_secs())),
                ),
            };
        results.push(RuleSetUpdate {
            tag,
            result,
            // The generation asked; after a reload, the index may be
            // another set's.
            rules: live.router().rule_sets().get(index).map_or(0, |s| s.len()),
            error,
        });
    }
    Ok(RuleSetUpdates { results })
}

/// A lookup through the resolver in force, for each family asked.
async fn dns_lookup(server: &Server, name: String, family: Option<IpFamily>) -> DnsAnswer {
    let resolver = Rc::clone(&server.live().resolver);
    let families = match family {
        Some(f) => vec![f],
        None => vec![IpFamily::Ipv4, IpFamily::Ipv6],
    };
    let mut answers = Vec::new();
    for family in families {
        let f = match family {
            IpFamily::Ipv4 => Family::V4,
            IpFamily::Ipv6 => Family::V6,
        };
        let cache = resolver.cached(&name, f);
        let (addrs, error) = match resolver.lookup(&name, f).await {
            Ok(addrs) => (addrs.to_vec(), None),
            Err(e) => (Vec::new(), Some(io::Error::from(e).to_string())),
        };
        answers.push(FamilyAnswer {
            family,
            cache,
            addrs,
            error,
        });
    }
    DnsAnswer { name, answers }
}

/// Counters since start and the configuration in force.
fn status(server: &Server) -> Status {
    let live = server.live();
    let stats = &server.stats;
    let router = live.router();
    let uptime_secs = server.started.elapsed().as_secs();
    let limits = &live.config.limits;
    Status {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        commit: option_env!("SSP_COMMIT").map(str::to_owned),
        pid: std::process::id(),
        started_at: now().saturating_sub(uptime_secs),
        uptime_secs,
        rss_bytes: rss_bytes(),
        config: live.config.source.as_ref().map(|p| p.display().to_string()),
        reloads: server.reloads.borrow().clone(),
        log_level: server.log_level.get(),
        limits: LimitsStatus {
            max_connections: limits.max_connections,
            max_udp_sessions: limits.max_udp_sessions,
            salt_pool: limits.salt_pool,
        },
        listen: live.config.listen.clone(),
        tcp: TcpStatus {
            open: stats.tcp_open.get(),
            accepted: stats.tcp_accepted.get(),
            rejected: stats.tcp_rejected.totals(),
            congestion: server.conns.congestion(),
        },
        udp: UdpStatus {
            sessions: stats.udp_sessions.get(),
            rejected: stats.udp_rejected.totals(),
        },
        bytes: Traffic {
            up: stats.bytes_up.get(),
            down: stats.bytes_down.get(),
        },
        salts: server.salts.borrow().len(),
        dns: live.resolver.servers().to_vec(),
        rule_sets: live
            .config
            .route
            .tags
            .iter()
            .zip(router.rule_sets())
            .map(|(tag, set)| RuleSetStatus {
                tag: tag.clone(),
                rules: set.len(),
            })
            .collect(),
    }
}

/// A request as sent: the protocol version beside the request's fields.
#[derive(Serialize)]
struct Envelope<'a> {
    v: u32,
    #[serde(flatten)]
    request: &'a Request,
}

/// This process's resident memory: `VmRSS` in /proc/self/status.
fn rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?;
    kib.checked_mul(1024)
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
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| {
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
    use super::*;
    use crate::scratch::Scratch;

    fn scratch(name: &str) -> Scratch {
        Scratch::new(&format!("control-unit-{name}"))
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_stops_reading_cannot_hold_the_reply() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let e = send(&mut ours, &vec![b'x'; 16 << 20]).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
        assert_eq!(started.elapsed(), REQUEST_TIMEOUT);
        drop(theirs);
    }

    #[test]
    fn bind_refuses_a_path_that_is_not_a_socket() {
        let dir = scratch("file");
        let path = dir.join("control.sock");
        std::fs::write(&path, "keep").unwrap();
        let err = bind(&path).unwrap_err();
        assert!(err.to_string().contains("not a socket"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
    }

    #[test]
    fn bind_replaces_a_socket_nobody_serves_and_refuses_a_served_one() {
        let dir = scratch("stale");
        let path = dir.join("control.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let err = bind(&path).unwrap_err();
        assert!(err.to_string().contains("another process"), "{err}");
        drop(listener);
    }

    #[test]
    fn a_closed_connection_without_reply_is_an_error() {
        let dir = scratch("silent");
        let path = dir.join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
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
