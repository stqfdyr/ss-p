//! The serving end of the control socket: one request per connection, in the
//! protocol of [`crate::proto`]. Access is limited by the socket's mode (0600)
//! and its directory.

use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    fs::{File, TryLockError},
    io,
    os::unix::fs::{FileTypeExt as _, MetadataExt as _},
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

use serde::{Deserialize as _, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    time::{Instant, sleep, timeout_at},
};
use tracing::warn;

use crate::{
    config::{self, LogLevel},
    keys::{self, Effective},
    logging,
    proto::{
        Closed, Conns, DnsAnswer, DnsFlushed, FamilyAnswer, IpFamily, LogLevels, MAX_REQUEST,
        PROTOCOL, REQUEST_TIMEOUT, ReloadStatus, Request, Status, TcpStatus, Traffic, UdpStatus,
    },
    reload::{ReloadError, Reloader},
    state::State,
    stats,
    task::AbortOnDrop,
    tcp,
    time::unix_time,
};

/// Bytes read and dropped after the reply.
const MAX_DISCARD: usize = 64 * 1024;

/// How often, and how long apart, a lock another holds is tried for.
const LOCK_TRIES: u32 = 20;
const LOCK_RETRY: Duration = Duration::from_millis(5);

/// Why a request got no answer; the client shows it.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("request longer than {MAX_REQUEST} bytes")]
    TooLong,
    #[error("not a control protocol {PROTOCOL} request; use the ssp binary of the running server")]
    Foreign,
    #[error(
        "control protocol {0}; this server speaks {PROTOCOL}: use the ssp binary of the running server"
    )]
    Version(String),
    #[error("bad request: {0}")]
    Malformed(serde_json::Error),
    #[error(transparent)]
    Reload(#[from] ReloadError),
    #[error(transparent)]
    Config(#[from] keys::Error),
    #[error("encoding the reply: {0}")]
    Encode(serde_json::Error),
}

/// Binds the control socket, replacing the file a previous run left behind.
///
/// # Errors
/// The path is taken by something else, or bind failed.
pub(crate) fn bind(path: &Path) -> io::Result<(SocketFile, std::os::unix::net::UnixListener)> {
    let context =
        |e: io::Error| io::Error::new(e.kind(), format!("control {}: {e}", path.display()));
    // Of two servers that find the same file left behind, the second would
    // remove what the first has bound by then.
    let _lock = lock_directory_of(path);
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(context(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exists and is not a socket",
            )));
        }
        if ssp_net::unix_served(path).map_err(context)? {
            return Err(context(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another process serves it",
            )));
        }
        std::fs::remove_file(path).map_err(context)?;
    }
    let listener = ssp_net::unix_listener(path).map_err(context)?;
    let file = SocketFile {
        path: path.to_owned(),
        id: file_id(path).map_err(context)?,
    };
    Ok((file, listener))
}

/// Has the directory to itself among servers binding a control socket there,
/// which takes them microseconds. Best effort: whoever may read the directory
/// can lock it for good, and must not keep a server from starting.
fn lock_directory_of(path: &Path) -> Option<File> {
    // Through its `.`: opening a FIFO in its place would wait for a writer.
    let directory = File::open(path.with_file_name(".")).ok()?;
    for _ in 0..LOCK_TRIES {
        match directory.try_lock() {
            Ok(()) => return Some(directory),
            Err(TryLockError::WouldBlock) => std::thread::sleep(LOCK_RETRY),
            Err(TryLockError::Error(_)) => break,
        }
    }
    None
}

/// What a running server tells and does over its control socket. Kept whether
/// or not there is one: a reload may open it.
pub(crate) struct Control {
    state: Rc<State>,
    /// Its unauthenticated connections make way for a client.
    tcp: Rc<tcp::Relay>,
    reloader: Reloader,
    started: Instant,
    /// The log level in force: the configured one, or one set through the
    /// control socket since the last reload.
    log_level: Cell<LogLevel>,
    reloads: RefCell<ReloadStatus>,
}

/// A serving control socket.
pub(crate) struct Socket {
    /// Before the listener, as [`SocketFile`] asks.
    pub(crate) file: SocketFile,
    _accept: AbortOnDrop,
}

/// The file of a bound control socket, removed when this is dropped unless
/// another has taken its place. To be dropped before the listener: no other
/// file gets its number while the socket is open.
#[derive(Debug)]
pub(crate) struct SocketFile {
    path: PathBuf,
    id: FileId,
}

impl Control {
    pub(crate) fn new(state: Rc<State>, tcp: Rc<tcp::Relay>, reloader: Reloader) -> Self {
        let level = state.live().config.log.level;
        Self {
            state,
            tcp,
            reloader,
            started: Instant::now(),
            log_level: Cell::new(level),
            reloads: RefCell::default(),
        }
    }

    /// Records how a reload went.
    pub(crate) fn reloaded(&self, result: &Result<(), ReloadError>) {
        let mut reloads = self.reloads.borrow_mut();
        reloads.count += u64::from(result.is_ok());
        reloads.last_at = Some(unix_time());
        reloads.last_error = result.as_ref().err().map(ToString::to_string);
    }

    pub(crate) fn set_log_level(&self, level: LogLevel) {
        if level != self.log_level.get() {
            logging::set_level(level);
            self.log_level.set(level);
        }
    }

    async fn answer(&self, request: Request) -> Result<Value, Refusal> {
        match request {
            Request::Status => encode(&self.status()),
            Request::Reload => {
                self.reloader.reload().await?;
                Ok(Value::Null)
            }
            Request::Conns => encode(&Conns {
                conns: self.state.conns.list(),
            }),
            Request::Close { ids } => encode(&self.close(ids)),
            Request::DnsLookup { name, family } => encode(&self.dns_lookup(name, family).await),
            Request::DnsFlush => encode(&DnsFlushed {
                entries: self.state.live().resolver.flush(),
            }),
            Request::LogLevel { level } => {
                if let Some(level) = level {
                    self.override_log_level(level);
                }
                encode(&LogLevels {
                    level: self.log_level.get(),
                    configured: self.state.live().config.log.level,
                })
            }
            Request::Config => encode(&self.config_in_force()?),
        }
    }

    /// Counters since start and the configuration in force.
    fn status(&self) -> Status {
        let live = self.state.live();
        let stats = &self.state.stats;
        let uptime_secs = self.started.elapsed().as_secs();
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: option_env!("SSP_COMMIT").map(str::to_owned),
            pid: std::process::id(),
            started_at: unix_time().saturating_sub(uptime_secs),
            uptime_secs,
            rss_bytes: stats::rss_bytes(),
            config: live.config.source.as_ref().map(|path| {
                let absolute = std::path::absolute(path);
                absolute.as_ref().unwrap_or(path).display().to_string()
            }),
            reloads: self.reloads.borrow().clone(),
            log_level: self.log_level.get(),
            limits: live.config.limits.clone(),
            listen: live.config.listen.clone(),
            tcp: TcpStatus {
                open: stats.tcp_open.get(),
                accepted: stats.tcp_accepted.get(),
                rejected: stats.tcp_rejected.totals(),
                unreached: stats.tcp_unreached.totals(),
                congestion: self.state.conns.congestion(),
            },
            udp: UdpStatus {
                sessions: stats.udp_sessions.get(),
                rejected: stats.udp_rejected.totals(),
                unreached: stats.udp_unreached.totals(),
            },
            bytes: Traffic {
                up: stats.bytes_up.get(),
                down: stats.bytes_down.get(),
            },
            salts: self.state.salts.borrow().len(),
            dns: live
                .resolver
                .servers()
                .iter()
                .map(ToString::to_string)
                .collect(),
        }
    }

    fn close(&self, mut ids: Vec<u64>) -> Closed {
        // A TCP connection stays listed until its task ends, so a repeated
        // ID would be counted closed twice.
        let mut seen = HashSet::new();
        ids.retain(|id| seen.insert(*id));
        let (closed, unknown) = ids.into_iter().partition(|&id| self.state.conns.close(id));
        Closed { closed, unknown }
    }

    /// A lookup through the resolver in force, for each family asked.
    async fn dns_lookup(&self, name: String, family: Option<IpFamily>) -> DnsAnswer {
        let resolver = Rc::clone(&self.state.live().resolver);
        let families = match family {
            Some(f) => vec![f],
            None => vec![IpFamily::Ipv4, IpFamily::Ipv6],
        };
        let mut answers = Vec::new();
        for family in families {
            let (found, cache) = resolver.lookup_from(&name, family.into()).await;
            let (addrs, error) = match found {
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

    /// Sets the log level until the next reload.
    fn override_log_level(&self, level: LogLevel) {
        let current = self.log_level.get();
        // Logged under the more verbose of the two levels, so that going
        // quieter is recorded too.
        let configured = self.state.live().config.log.level;
        let said = || {
            warn!(to = %level, %configured, "log level changed");
        };
        if level < current {
            said();
        }
        self.set_log_level(level);
        if level > current {
            said();
        }
    }

    /// The loaded configuration's values, the PSK masked, with the log level
    /// `ssp log level` set in place of the file's until the next reload.
    fn config_in_force(&self) -> Result<Effective, keys::Error> {
        let live = self.state.live();
        let base = live.config.source.as_deref().map(config::base_of);
        let base = base.unwrap_or(Path::new("."));
        let mut effective = keys::effective(live.config.text.as_str(), base, false)?;
        effective.file_psk = live.config.file_psk();
        let level = self.log_level.get();
        if level != live.config.log.level {
            effective.set_log_level(level);
        }
        Ok(effective)
    }
}

fn encode(value: &impl Serialize) -> Result<Value, Refusal> {
    serde_json::to_value(value).map_err(Refusal::Encode)
}

/// Device and inode.
type FileId = (u64, u64);

fn file_id(path: &Path) -> io::Result<FileId> {
    let meta = std::fs::symlink_metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

impl Socket {
    /// Serves `listener`, which [`bind`] returned with `file`.
    pub(crate) fn serve(control: &Rc<Control>, file: SocketFile, listener: UnixListener) -> Self {
        let accept = tokio::task::spawn_local(accept_loop(Rc::clone(control), listener));
        Self {
            file,
            _accept: AbortOnDrop(accept),
        }
    }
}

impl SocketFile {
    /// Whether clients reach the socket at `path`, however that is spelled:
    /// its file was neither removed nor replaced since it was bound.
    pub(crate) fn is_at(&self, path: &Path) -> bool {
        file_id(path).is_ok_and(|id| id == self.id)
    }

    /// Goes by `path` from now on, where it [is](Self::is_at) too.
    pub(crate) fn respell(&mut self, path: PathBuf) {
        self.path = path;
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if self.is_at(&self.path) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

async fn accept_loop(control: Rc<Control>, listener: UnixListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::task::spawn_local(handle(Rc::clone(&control), stream));
            }
            Err(e) => {
                warn!(error = %e, "control accept failed");
                if ssp_net::out_of_sockets(&e) {
                    control.tcp.make_room();
                }
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle(control: Rc<Control>, mut stream: UnixStream) {
    let mut buf = [0u8; MAX_REQUEST + 1];
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let Some(read) = read_request(&mut stream, &mut buf, deadline).await else {
        return;
    };
    let answer = match read.and_then(|len| parse(&buf[..len])) {
        Ok(request) => control.answer(request).await,
        Err(e) => Err(e),
    };
    let reply = match answer {
        Ok(value) => json!({ "v": PROTOCOL, "ok": value }),
        Err(e) => json!({ "v": PROTOCOL, "error": e.to_string() }),
    };
    let _ = send(&mut stream, format!("{reply}\n").as_bytes()).await;
}

/// Writes the reply, then reads and drops what else the client sends: closing
/// with unread input makes its read fail with ECONNRESET, maybe before it has
/// seen the reply. It cannot hold the task: it has [`REQUEST_TIMEOUT`] and
/// `MAX_DISCARD` bytes.
async fn send(stream: &mut UnixStream, reply: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    timeout_at(deadline, async {
        stream.write_all(reply).await?;
        stream.shutdown().await?;
        let mut rest = [0u8; 1024];
        let mut discarded = 0;
        while discarded < MAX_DISCARD {
            match stream.read(&mut rest).await? {
                0 => break,
                n => discarded += n,
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

/// Reads one request, up to a newline or EOF, into `buf` by `deadline` and
/// returns its length; `None` when the client went quiet or failed. One that
/// fills `buf` is too long.
async fn read_request(
    stream: &mut UnixStream,
    buf: &mut [u8; MAX_REQUEST + 1],
    deadline: Instant,
) -> Option<Result<usize, Refusal>> {
    let mut len = 0;
    while len < buf.len() {
        let n = timeout_at(deadline, stream.read(&mut buf[len..]))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return Some(Ok(len));
        }
        // The request ends at its newline; anything after it is ignored.
        if let Some(i) = buf[len..len + n].iter().position(|&b| b == b'\n') {
            let end = len + i;
            // The newline counts.
            return Some(if end < MAX_REQUEST {
                Ok(end)
            } else {
                Err(Refusal::TooLong)
            });
        }
        len += n;
    }
    Some(Err(Refusal::TooLong))
}

/// A request line, checked for this protocol version.
fn parse(line: &[u8]) -> Result<Request, Refusal> {
    let value: Value = serde_json::from_slice(line.trim_ascii()).map_err(|_| Refusal::Foreign)?;
    match value.get("v") {
        Some(v) if v.as_u64() == Some(u64::from(PROTOCOL)) => {}
        v => {
            let version = v.map_or_else(|| "missing".to_owned(), Value::to_string);
            return Err(Refusal::Version(version));
        }
    }
    Request::deserialize(value).map_err(Refusal::Malformed)
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt as _, sync::Mutex};

    use super::*;
    use crate::scratch::Scratch;

    /// Held to make a child, and by tests for which a socket they close must be
    /// gone: until it execs, the child has the descriptors of the whole process.
    static CHILD: Mutex<()> = Mutex::new(());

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

    #[tokio::test(start_paused = true)]
    async fn a_quiet_client_is_dropped_at_the_deadline() {
        let (mut ours, _theirs) = UnixStream::pair().unwrap();
        let started = Instant::now();
        let mut buf = [0; MAX_REQUEST + 1];
        let read = read_request(&mut ours, &mut buf, started + REQUEST_TIMEOUT).await;
        assert!(read.is_none());
        assert_eq!(started.elapsed(), REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn a_request_may_be_as_long_as_the_limit_and_no_longer() {
        for (line, fits) in [
            ("x".repeat(MAX_REQUEST), true),
            ("x".repeat(MAX_REQUEST - 1) + "\n", true),
            ("x".repeat(MAX_REQUEST + 1), false),
            ("x".repeat(MAX_REQUEST) + "\n", false),
        ] {
            let (mut ours, mut theirs) = UnixStream::pair().unwrap();
            theirs.write_all(line.as_bytes()).await.unwrap();
            theirs.shutdown().await.unwrap();
            let mut buf = [0; MAX_REQUEST + 1];
            let deadline = Instant::now() + REQUEST_TIMEOUT;
            match read_request(&mut ours, &mut buf, deadline).await.unwrap() {
                Ok(len) => assert_eq!((len, fits), (line.trim_end().len(), true)),
                Err(e) => assert!(!fits && matches!(e, Refusal::TooLong), "{e}"),
            }
        }
    }

    /// What it sends past its request does not cost the client the reply.
    #[tokio::test]
    async fn a_client_that_sends_more_gets_the_reply_and_a_clean_end() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(&[b'x'; 5000]).await.unwrap();
        let client = async move {
            let mut reply = Vec::new();
            theirs.read_to_end(&mut reply).await.map(|_| reply)
        };
        let server = async move { send(&mut ours, b"reply\n").await };
        let (sent, reply) = tokio::join!(server, client);
        sent.unwrap();
        assert_eq!(reply.unwrap(), b"reply\n");
    }

    #[tokio::test(start_paused = true)]
    async fn what_follows_a_request_is_dropped_up_to_a_deadline_and_a_limit() {
        for (endless, waits) in [(false, REQUEST_TIMEOUT), (true, Duration::ZERO)] {
            let (mut ours, mut theirs) = UnixStream::pair().unwrap();
            let client = AbortOnDrop(tokio::spawn(async move {
                while endless && theirs.write_all(&[b'x'; 1024]).await.is_ok() {}
                std::future::pending::<()>().await;
            }));
            let started = Instant::now();
            assert_eq!(send(&mut ours, b"reply\n").await.is_ok(), endless);
            assert_eq!(started.elapsed(), waits);
            drop(client);
        }
    }

    /// Of servers that start at once over a socket left behind, one gets it.
    #[test]
    fn one_server_takes_over_a_socket_left_behind() {
        let _no_child = CHILD.lock().unwrap();
        let dir = scratch("race");
        let path = dir.join("control.sock");
        for round in 0..50 {
            let _ = std::fs::remove_file(&path);
            drop(ssp_net::unix_listener(&path).unwrap());
            let together = std::sync::Barrier::new(4);
            let bound: Vec<_> = std::thread::scope(|scope| {
                let servers: Vec<_> = (0..4)
                    .map(|_| {
                        scope.spawn(|| {
                            together.wait();
                            bind(&path)
                        })
                    })
                    .collect();
                servers.into_iter().map(|s| s.join().unwrap()).collect()
            });
            let served = bound.iter().filter(|b| b.is_ok()).count();
            assert_eq!(served, 1, "round {round}: {bound:?}");
        }
    }

    /// Any user who may read the directory can hold a lock on it.
    #[test]
    fn a_lock_held_by_another_does_not_keep_a_server_from_starting() {
        let dir = scratch("locked");
        let held = File::open(&*dir).unwrap();
        held.lock().unwrap();
        bind(&dir.join("control.sock")).unwrap();
    }

    #[test]
    fn bind_does_not_wait_for_a_writer_where_the_directory_should_be() {
        let dir = scratch("fifo");
        let fifo = dir.join("fifo");
        let child = CHILD.lock().unwrap();
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        drop(child);
        assert!(made.unwrap().success());
        let (tell, told) = std::sync::mpsc::channel();
        std::thread::spawn(move || tell.send(bind(&fifo.join("control.sock")).map(drop)));
        let error = told.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(error.unwrap_err().kind(), io::ErrorKind::NotADirectory);
    }

    #[test]
    fn a_dropped_socket_takes_only_its_own_file_along() {
        let dir = scratch("own");
        let path = dir.join("control.sock");
        let bound = bind(&path).unwrap();
        assert!(path.exists());
        drop(bound);
        assert!(!path.exists());
        let bound = bind(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let _theirs = ssp_net::unix_listener(&path).unwrap();
        drop(bound);
        assert!(path.exists());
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
    fn bind_leaves_another_kind_of_socket_alone() {
        let _no_child = CHILD.lock().unwrap();
        let dir = scratch("datagram");
        let path = dir.join("control.sock");
        let theirs = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        bind(&path).unwrap_err();
        assert!(path.exists());
        drop(theirs);
        // Its file outlives it, and nobody is behind it any more.
        bind(&path).unwrap();
    }

    #[test]
    fn bind_replaces_a_socket_nobody_serves_and_refuses_a_served_one() {
        let _no_child = CHILD.lock().unwrap();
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
}
