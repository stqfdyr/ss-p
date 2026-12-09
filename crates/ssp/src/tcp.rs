//! TCP: handshake, rejection, and the relay.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    future::{Future, poll_fn},
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll, ready},
    time::Duration,
};

use ss2022::{
    Method, Salt, TAG_LEN,
    tcp::{
        Chunk, ChunkReader, LENGTH_CHUNK_LEN, MAX_CHUNK_PAYLOAD, RequestHead, ResponseSealer,
        request_fixed_len, response_fixed_len,
    },
};
use tokio::{
    io::{AsyncRead as _, AsyncReadExt, AsyncWrite as _, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    task::AbortHandle,
    time::{Instant, Sleep, sleep, timeout_at},
};
use tracing::{debug, warn};

use ssp_route::{MAX_STREAM_SNIFF, Network, RejectMethod, Sniff, StreamProgress, sniff_stream};

use crate::{
    conns::TcpConn,
    dial,
    dns::LookupError,
    logging::{self, access},
    route::{self, Decided, Plan, Verdict},
    server::{Live, Server, now},
    stats::{Reject, add},
    target::{Target, unmap},
};

/// Read-ahead capacity: one maximum chunk, the next length chunk, and slack
/// so a read can pull several small chunks at once.
const READ_AHEAD: usize = MAX_CHUNK_PAYLOAD + TAG_LEN + LENGTH_CHUNK_LEN + 16 * 1024;
const _: () = assert!(
    READ_AHEAD >= MAX_CHUNK_PAYLOAD + TAG_LEN,
    "up scratch needs room for the largest chunk"
);
const _: () = assert!(
    READ_AHEAD <= u32::MAX as usize,
    "chunk payload ranges in up scratch use u32 offsets"
);

/// Downstream scratch capacity: room for the largest initial response frame
/// (AES-256-GCM header + 64 KiB payload + tag) plus a second maximum chunk
/// so bulk streams seal and write two 64 KiB chunks in one write.
const DOWN_SCRATCH: usize = response_fixed_len(Method::Aes256Gcm)
    + MAX_CHUNK_PAYLOAD
    + TAG_LEN
    + LENGTH_CHUNK_LEN
    + MAX_CHUNK_PAYLOAD
    + TAG_LEN;

/// Shared drain sink for rejected or dropped connections in `hold_unauth`.
const HOLD_SINK_LEN: usize = 4096;
/// Cap drain reads per wakeup in `hold_unauth` so a flooding peer cannot
/// starve the single-threaded runtime.
const MAX_HOLD_DRAIN: usize = 32;
/// Maximum decrypted payload chunks gathered into one `write_vectored` call.
const MAX_UP_BATCH: usize = 8;
/// Cap per-direction iterations in a single `RelayState::poll` so saturated
/// loopback transfers interleave fairly with the reverse direction and timers.
const MAX_ITERS_PER_POLL: usize = 8;

/// Server-wide scratch buffers shared across all TCP tasks on this
/// single-threaded runtime. Borrowed strictly within synchronous polls and
/// never across `.await`, so idle connections hold zero transfer buffers.
pub(crate) struct Scratch {
    up: RefCell<Box<[u8]>>,
    down: RefCell<Box<[u8]>>,
    hold: RefCell<Box<[u8; HOLD_SINK_LEN]>>,
}

impl Scratch {
    pub(crate) fn new() -> Self {
        Self {
            up: RefCell::new(vec![0u8; READ_AHEAD].into_boxed_slice()),
            down: RefCell::new(vec![0u8; DOWN_SCRATCH].into_boxed_slice()),
            hold: RefCell::new(Box::new([0u8; HOLD_SINK_LEN])),
        }
    }
}

/// Keeps an accepted connection armed to close with RST until it authenticates
/// (SIP022 3.1.4, strategy 1). Wrapping the stream immediately after `accept`
/// ensures even a task evicted before its first poll closes with RST, while
/// authenticated connections skip both `SO_LINGER` setsockopt calls.
struct UnauthStream {
    stream: Option<TcpStream>,
}

impl UnauthStream {
    const fn new(stream: TcpStream) -> Self {
        Self {
            stream: Some(stream),
        }
    }

    fn as_mut(&mut self) -> Option<&mut TcpStream> {
        self.stream.as_mut()
    }

    fn into_authenticated(mut self) -> Option<TcpStream> {
        self.stream.take()
    }
}

impl Drop for UnauthStream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            let _ = ssp_net::set_linger_zero(&stream);
        }
    }
}

pub(crate) async fn accept_loop(server: Rc<Server>, listener: Rc<TcpListener>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // EMFILE and friends: back off instead of spinning.
                warn!(error = %e, "accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Wrap before any branch or spawn so any early drop or pre-poll
        // eviction sends RST.
        let stream = UnauthStream::new(stream);
        let live = server.live();
        let stats = &server.stats;
        stats.tcp_accepted.set(stats.tcp_accepted.get() + 1);
        if stats.tcp_open.get() >= live.config.limits.max_connections {
            match server.tcp_pending.evict() {
                Some(Stage::Handshake) => stats.tcp_rejected.add(Reject::Limit),
                // Already counted under the reason it was rejected for.
                Some(Stage::Held) => {}
                None => {
                    stats.tcp_rejected.add(Reject::Limit);
                    continue;
                }
            }
        }
        // Counted here, not in the task: a backlog drained in one go would
        // otherwise see none of its own connections.
        let open = OpenGuard::new(Rc::clone(&server));
        let key = server.tcp_pending.reserve();
        let accepted_at = Instant::now();
        let task = tokio::task::spawn_local({
            let server = Rc::clone(&server);
            async move {
                let _open = open;
                serve(&server, live, stream, peer, accepted_at, key).await;
            }
        });
        server.tcp_pending.insert(key, task.abort_handle());
    }
}

/// Counts a connection as open for its whole life, handshake and hold included.
struct OpenGuard(Rc<Server>);

impl OpenGuard {
    fn new(server: Rc<Server>) -> Self {
        let open = &server.stats.tcp_open;
        open.set(open.get() + 1);
        Self(server)
    }
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        let open = &self.0.stats.tcp_open;
        open.set(open.get() - 1);
    }
}

/// Connections that have not authenticated: in handshake, or held after a
/// failed one. At the connection limit one is evicted to admit a new
/// connection, so peers without the key cannot lock users out by holding
/// every slot: they would have to refill all of them within the time an
/// honest handshake takes. Held connections go first, since they can never
/// authenticate; then the oldest handshake. Authenticated connections are
/// never evicted.
///
/// An evicted task keeps its socket and its place in `tcp_open` until the
/// runtime next polls it, so one batch of accepts can briefly overshoot the
/// limit by the number it evicted.
#[derive(Default)]
pub(crate) struct Pending {
    next: Cell<u64>,
    /// By arrival.
    handshake: RefCell<BTreeMap<u64, AbortHandle>>,
    /// By arrival.
    held: RefCell<BTreeMap<u64, AbortHandle>>,
}

/// Where an evicted connection was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    Held,
}

impl Pending {
    fn reserve(&self) -> u64 {
        let key = self.next.get();
        self.next.set(key + 1);
        key
    }

    fn insert(&self, key: u64, task: AbortHandle) {
        self.handshake.borrow_mut().insert(key, task);
    }

    /// Aborts the oldest held connection, else the oldest handshake; `None`
    /// when there is neither.
    fn evict(&self) -> Option<Stage> {
        let held = self.held.borrow_mut().pop_first();
        let (task, stage) = match held {
            Some((_, task)) => (task, Stage::Held),
            None => (self.handshake.borrow_mut().pop_first()?.1, Stage::Handshake),
        };
        task.abort();
        Some(stage)
    }

    /// Aborts every held connection: they only wait out `reject_hold`.
    /// Handshakes are left to finish, since they may be users.
    pub(crate) fn abort_held(&self) {
        let held = std::mem::take(&mut *self.held.borrow_mut());
        for task in held.into_values() {
            task.abort();
        }
    }
}

/// A connection's place in [`Pending`], given up when it authenticates or ends.
struct PendingEntry<'a> {
    pending: &'a Pending,
    key: u64,
}

impl PendingEntry<'_> {
    fn held(&self) {
        let task = self.pending.handshake.borrow_mut().remove(&self.key);
        if let Some(task) = task {
            self.pending.held.borrow_mut().insert(self.key, task);
        }
    }

    /// Removes the handshake entry upon authentication and returns the task's
    /// `AbortHandle` for [`TcpConn`].
    fn take_authenticated(self) -> Option<AbortHandle> {
        self.pending.handshake.borrow_mut().remove(&self.key)
    }
}

impl Drop for PendingEntry<'_> {
    fn drop(&mut self) {
        self.pending.handshake.borrow_mut().remove(&self.key);
        self.pending.held.borrow_mut().remove(&self.key);
    }
}

enum Failure {
    /// The peer went away before sending anything: nothing to hide.
    Closed,
    Reject(Reject),
}

impl From<ss2022::ProtocolError> for Failure {
    fn from(e: ss2022::ProtocolError) -> Self {
        Self::Reject(e.into())
    }
}

struct Accepted {
    target: Target,
    initial_payload: Vec<u8>,
    leftover: Vec<u8>,
    reader: ChunkReader,
    request_salt: Salt,
}

async fn serve(
    server: &Server,
    live: Rc<Live>,
    mut stream: UnauthStream,
    peer: SocketAddr,
    accepted_at: Instant,
    pending_key: u64,
) {
    let id = server.next_id();
    let reject_hold = live.config.tcp.reject_hold.get();
    let pending = PendingEntry {
        pending: &server.tcp_pending,
        key: pending_key,
    };
    let Some(raw) = stream.as_mut() else {
        return;
    };
    match handshake(server, &live, raw).await {
        Ok(accepted) => {
            let abort = pending.take_authenticated();
            let Some(client) = stream.into_authenticated() else {
                return;
            };
            debug!(id, peer = %unmap(peer), target = %accepted.target, "tcp open");
            // Only for listed connections: probes never authenticate.
            let congestion = match ssp_net::tcp_congestion(&client) {
                Ok(congestion) => Some(congestion),
                Err(e) => {
                    debug!(id, error = %e, "tcp congestion control");
                    None
                }
            };
            let conn = Rc::new(TcpConn::new(
                peer,
                accepted_at,
                accepted.target.clone(),
                congestion,
                abort,
            ));
            let weak: Weak<TcpConn> = Rc::downgrade(&conn);
            let _listed = server.conns.add(id, weak);
            let mut record = Record {
                id,
                conn: &conn,
                decided: None,
                remote: None,
                connect: None,
                end: End::Aborted,
            };
            // Box the short-lived routing/dialing phase so its state machine
            // is freed before steady-state relaying begins.
            let established = match Box::pin(route_and_dial(
                server,
                live,
                &conn,
                client,
                peer,
                accepted,
                &mut record,
            ))
            .await
            {
                Ok(Ok(established)) => established,
                Ok(Err(end)) => {
                    record.end = end;
                    return;
                }
                Err(e) => {
                    record.end = End::Error(e);
                    return;
                }
            };
            record.end = run_relay(server, &conn, established)
                .await
                .unwrap_or_else(End::Error);
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(reason)) => {
            pending.held();
            server.stats.tcp_rejected.add(reason);
            debug!(id, peer = %unmap(peer), reason = reason.name(), "tcp rejected");
            drop(live);
            hold_unauth(server, stream, accepted_at + reject_hold).await;
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST (on `UnauthStream::drop`).
async fn hold_unauth(server: &Server, mut stream: UnauthStream, until: Instant) {
    let Some(raw) = stream.as_mut() else {
        return;
    };
    let _ = timeout_at(until, drain_until_eof(server, raw)).await;
}

async fn drain_until_eof(server: &Server, stream: &mut TcpStream) {
    poll_fn(|cx| {
        let mut sink = server.tcp_scratch.hold.borrow_mut();
        for _ in 0..MAX_HOLD_DRAIN {
            let mut rb = ReadBuf::new(&mut sink[..]);
            match Pin::new(&mut *stream).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Ready(Ok(())) if rb.filled().is_empty() => return Poll::Ready(()),
                Poll::Ready(Ok(())) => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Reads at least `need` encrypted bytes from `from` (starting from any bytes
/// already in `leftover`), decrypts/parses the exact `need`-byte chunk inside
/// `server.tcp_scratch.up`, and retains only trailing unread bytes in
/// `leftover`. Uses `AsyncRead::poll_read` so short reads clear Tokio's
/// readiness cache without an extra `EAGAIN` syscall, and stays cancel-safe
/// across `.await`.
async fn read_and_open<T>(
    server: &Server,
    from: &mut TcpStream,
    leftover: &mut Vec<u8>,
    need: usize,
    parse: impl FnOnce(&mut [u8]) -> Result<T, ss2022::ProtocolError>,
) -> io::Result<Option<T>> {
    if leftover.len() >= need {
        let out = parse(&mut leftover[..need]).map_err(invalid)?;
        if leftover.len() == need {
            *leftover = Vec::new();
        } else {
            leftover.drain(..need);
        }
        return Ok(Some(out));
    }
    let mut parse = Some(parse);
    poll_fn(|cx| {
        let mut scratch = server.tcp_scratch.up.borrow_mut();
        let mut have = leftover.len();
        if have > 0 {
            scratch[..have].copy_from_slice(leftover);
        }
        while have < need {
            let mut rb = ReadBuf::new(&mut scratch[have..]);
            match Pin::new(&mut *from).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    if have > 0 {
                        leftover.clear();
                        leftover.extend_from_slice(&scratch[..have]);
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(if have == 0 {
                            Ok(None)
                        } else {
                            Err(io::ErrorKind::UnexpectedEof.into())
                        });
                    }
                    have += n;
                }
            }
        }
        let Some(f) = parse.take() else {
            return Poll::Ready(Err(io::Error::other("chunk parser already consumed")));
        };
        let out = match f(&mut scratch[..need]).map_err(invalid) {
            Ok(out) => out,
            Err(e) => return Poll::Ready(Err(e)),
        };
        if have > need {
            leftover.clear();
            leftover.extend_from_slice(&scratch[need..have]);
        } else {
            *leftover = Vec::new();
        }
        Poll::Ready(Ok(Some(out)))
    })
    .await
}

async fn handshake(
    server: &Server,
    live: &Live,
    stream: &mut TcpStream,
) -> Result<Accepted, Failure> {
    let deadline = Instant::now() + live.config.tcp.handshake_timeout.get();
    let psk = &live.config.psk;
    let mut fixed = [0u8; 64];
    let fixed = &mut fixed[..request_fixed_len(psk.method())];
    // SIP022 3.1.4: exactly one read for the salt and fixed header.
    let n = match timeout_at(deadline, stream.read(fixed)).await {
        Err(_) => return Err(Failure::Reject(Reject::Timeout)),
        Ok(Err(_) | Ok(0)) => return Err(Failure::Closed),
        Ok(Ok(n)) => n,
    };
    let head = RequestHead::open(psk, &mut fixed[..n], now())?;
    server
        .salts
        .borrow_mut()
        .check_and_insert(head.salt(), now())?;
    let request_salt = *head.salt();

    let need = head.variable_chunk_len();
    let mut leftover = Vec::new();
    let opened = match timeout_at(
        deadline,
        read_and_open(server, stream, &mut leftover, need, |chunk| {
            let (request, reader) = head.open_variable(chunk)?;
            let target = Target::from(&request.target);
            let initial_payload = if request.initial_payload.is_empty() {
                Vec::new()
            } else {
                request.initial_payload.to_vec()
            };
            Ok((target, initial_payload, reader))
        }),
    )
    .await
    {
        Err(_) => return Err(Failure::Reject(Reject::Timeout)),
        Ok(Ok(Some(opened))) => opened,
        Ok(Ok(None) | Err(_)) => return Err(Failure::Reject(Reject::Malformed)),
    };
    let (target, initial_payload, reader) = opened;
    Ok(Accepted {
        target,
        initial_payload,
        leftover,
        reader,
        request_salt,
    })
}

async fn connect(live: &Live, plan: &Plan) -> io::Result<(TcpStream, SocketAddr)> {
    let tcp = &live.config.tcp;
    let block_private = live.config.route.block_private;
    let fallback_delay = plan.fallback_delay.unwrap_or(tcp.fallback_delay.get());
    match (&plan.target, &plan.resolved) {
        (Target::Ip(addr), _) => {
            if block_private && route::is_forbidden(addr.ip()) {
                return Err(LookupError::Forbidden.into());
            }
            dial::connect_one(*addr, tcp.connect_timeout.get()).await
        }
        (Target::Domain(_, port), Some(addrs)) => {
            let addrs = route::guard(block_private, addrs.clone())?;
            dial::dial_addrs(
                &addrs,
                *port,
                plan.strategy,
                fallback_delay,
                tcp.connect_timeout.get(),
            )
            .await
        }
        (Target::Domain(host, port), None) => {
            dial::dial_name(
                &live.resolver,
                host,
                *port,
                plan.strategy,
                fallback_delay,
                tcp.connect_timeout.get(),
                block_private,
            )
            .await
        }
    }
}

/// The access record of an authenticated connection: filled in as the
/// connection goes and logged once when it drops, however it ends, an
/// abort (`ssp conns close`, the server stopping) included.
struct Record<'a> {
    id: u64,
    conn: &'a TcpConn,
    decided: Option<Decided>,
    /// The destination's address, once connected.
    remote: Option<SocketAddr>,
    /// From the route being decided to connected or given up: the lookup
    /// `connect` makes counts, a `resolve` rule's does not.
    connect: Option<Duration>,
    end: End,
}

/// How a relayed connection ended.
#[derive(Debug)]
enum End {
    /// `ssp conns close`, or the server stopping.
    Aborted,
    /// Both directions finished.
    Eof,
    /// No traffic for `idle_timeout`, or for `half_close_timeout` after
    /// one direction finished.
    Idle,
    /// A `block`, `reject` or `drop` ended it.
    Rule,
    /// The destination could not be reached: its lookup or every connect
    /// attempt failed.
    Dial(io::Error),
    /// Either side failed while relaying, or the client while sniffing.
    Error(io::Error),
}

impl End {
    const fn name(&self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Eof => "eof",
            Self::Idle => "idle",
            Self::Rule => "rule",
            Self::Dial(_) => "dial",
            Self::Error(_) => "error",
        }
    }

    const fn error(&self) -> Option<&io::Error> {
        match self {
            Self::Dial(e) | Self::Error(e) => Some(e),
            _ => None,
        }
    }
}

impl Drop for Record<'_> {
    fn drop(&mut self) {
        let conn = self.conn;
        let decided = self.decided.as_ref();
        access!(
            id = self.id,
            peer = %unmap(conn.peer),
            target = Some(display(conn.target())),
            protocol = decided.and_then(Decided::protocol),
            sniffed = decided.and_then(Decided::host),
            rule = decided.map(|d| display(d.rule)),
            action = decided.map(|d| d.action),
            remote = self.remote.map(display),
            connect_ms = self.connect.map(logging::millis),
            up = conn.up.get(),
            down = conn.down.get(),
            duration_ms = logging::millis(conn.started.elapsed()),
            end = self.end.name(),
            error = self.end.error().map(display),
            "tcp closed"
        );
    }
}

/// Steady-state relay inputs handed from `route_and_dial` to `run_relay` once
/// `live` and the initial payload have been dropped.
struct Established {
    client: TcpStream,
    remote: TcpStream,
    reader: ChunkReader,
    leftover: Vec<u8>,
    sealer: ResponseSealer,
    idle_limit: Option<Duration>,
    half_limit: Option<Duration>,
}

/// Sniffs if needed, runs route rules, dials the outbound connection, and
/// sends the initial payload. Holds `live` only until `Established` is returned.
async fn route_and_dial(
    server: &Server,
    live: Rc<Live>,
    conn: &TcpConn,
    mut client: TcpStream,
    peer: SocketAddr,
    accepted: Accepted,
    record: &mut Record<'_>,
) -> io::Result<Result<Established, End>> {
    let Accepted {
        target,
        initial_payload,
        leftover,
        mut reader,
        request_salt,
    } = accepted;
    let mut sniffing = Peek {
        server,
        leftover,
        reader: &mut reader,
        client: &mut client,
        data: initial_payload,
        exhausted: false,
        scanned: 0,
    };
    let sniff = async |s: &Sniff| sniffing.sniff(s).await;
    let (verdict, decided) = route::decide(&live, Network::Tcp, peer, &target, sniff, None)
        .await?
        .split();
    record.decided = Some(decided);
    let Peek {
        data: first,
        leftover,
        ..
    } = sniffing;
    let plan = match verdict {
        Verdict::Direct(plan) => plan,
        Verdict::Block => return Ok(Err(End::Rule)),
        Verdict::Reject(RejectMethod::Default) => {
            let _ = ssp_net::set_linger_zero(&client);
            return Ok(Err(End::Rule));
        }
        Verdict::Reject(RejectMethod::Drop) => {
            let until = Instant::now() + live.config.tcp.reject_hold.get();
            drop(live);
            hold_unauth(server, UnauthStream::new(client), until).await;
            return Ok(Err(End::Rule));
        }
        Verdict::Unresolved(e) => return Ok(Err(End::Dial(e.into()))),
    };
    let dialing = Instant::now();
    let connected = connect(&live, &plan).await;
    record.connect = Some(dialing.elapsed());
    let (mut remote, remote_addr) = match connected {
        Ok(pair) => pair,
        Err(e) => return Ok(Err(End::Dial(e))),
    };
    record.remote = Some(unmap(remote_addr));
    ssp_net::configure_tcp(&remote, &live.tcp_options)?;
    if !first.is_empty() {
        remote.write_all(&first).await?;
        add(&server.stats.bytes_up, first.len());
        add(&conn.up, first.len());
    }
    drop(first);
    let psk = &live.config.psk;
    let sealer = ResponseSealer::new(psk, server.random_salt(psk.method())?, request_salt);
    let idle_limit = live.config.tcp.idle_timeout.nonzero();
    // The idle limit still applies after a half-close, whichever is shorter.
    let half_limit = [live.config.tcp.half_close_timeout.nonzero(), idle_limit]
        .into_iter()
        .flatten()
        .min();
    drop(live);
    Ok(Ok(Established {
        client,
        remote,
        reader,
        leftover,
        sealer,
        idle_limit,
        half_limit,
    }))
}

/// Runs both relay directions and the idle/half-close watchdog in a single flat
/// poll loop without nested `select!`, `try_join!`, or `Notify` overhead.
async fn run_relay(server: &Server, conn: &TcpConn, est: Established) -> io::Result<End> {
    let mut state = RelayState::new(server, conn, est);
    // Sleep is not registered in the timer wheel until polled; reset on first arm.
    let sleep = sleep(Duration::ZERO);
    tokio::pin!(sleep);
    poll_fn(|cx| state.poll(cx, sleep.as_mut())).await
}

struct UpState {
    reader: ChunkReader,
    /// Unconsumed encrypted bytes from a partial chunk or stopped batch;
    /// freed to empty as soon as consumed.
    raw_pending: Vec<u8>,
    /// Decrypted plaintext awaiting outbound write readiness; freed when flushed.
    plain_pending: Vec<u8>,
    plain_pos: usize,
    eof_pending: bool,
    done: bool,
}

struct DownState {
    sealer: ResponseSealer,
    /// Sealed ciphertext awaiting client write readiness; freed when flushed.
    pending: Vec<u8>,
    pos: usize,
    /// Plaintext bytes represented by `pending`, counted once fully delivered.
    pending_plain: usize,
    eof_pending: bool,
    done: bool,
}

struct RelayState<'a> {
    server: &'a Server,
    conn: &'a TcpConn,
    client: TcpStream,
    remote: TcpStream,
    up: UpState,
    down: DownState,
    idle_limit: Option<Duration>,
    half_limit: Option<Duration>,
    half_closed: bool,
    activity: Instant,
    sleep_armed: bool,
    sleep_deadline: Instant,
}

impl<'a> RelayState<'a> {
    fn new(server: &'a Server, conn: &'a TcpConn, est: Established) -> Self {
        let now = Instant::now();
        Self {
            server,
            conn,
            client: est.client,
            remote: est.remote,
            up: UpState {
                reader: est.reader,
                raw_pending: est.leftover,
                plain_pending: Vec::new(),
                plain_pos: 0,
                eof_pending: false,
                done: false,
            },
            down: DownState {
                sealer: est.sealer,
                pending: Vec::new(),
                pos: 0,
                pending_plain: 0,
                eof_pending: false,
                done: false,
            },
            idle_limit: est.idle_limit,
            half_limit: est.half_limit,
            half_closed: false,
            activity: now,
            sleep_armed: false,
            sleep_deadline: now,
        }
    }

    const fn active_limit(&self) -> Option<Duration> {
        if self.half_closed {
            self.half_limit
        } else {
            self.idle_limit
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>, mut timer: Pin<&mut Sleep>) -> Poll<io::Result<End>> {
        let mut active = false;
        let mut yield_needed = false;

        if !self.up.done {
            match self.poll_up(cx, &mut active, &mut yield_needed) {
                Poll::Ready(Ok(())) => self.up.done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if !self.down.done {
            match self.poll_down(cx, &mut active, &mut yield_needed) {
                Poll::Ready(Ok(())) => self.down.done = true,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if self.up.done && self.down.done {
            return Poll::Ready(Ok(End::Eof));
        }

        // Entering half-close resets the activity clock and tightens the
        // deadline if the half-close limit is shorter than what is armed.
        if !self.half_closed && (self.up.done || self.down.done) {
            self.half_closed = true;
            if let Some(limit) = self.half_limit {
                let now = Instant::now();
                self.activity = now;
                let deadline = now + limit;
                if !self.sleep_armed || deadline < self.sleep_deadline {
                    timer.as_mut().reset(deadline);
                    self.sleep_deadline = deadline;
                    self.sleep_armed = true;
                }
            }
        } else if active && self.active_limit().is_some() {
            self.activity = Instant::now();
        }

        if let Some(limit) = self.active_limit() {
            loop {
                if !self.sleep_armed {
                    let deadline = self.activity + limit;
                    timer.as_mut().reset(deadline);
                    self.sleep_deadline = deadline;
                    self.sleep_armed = true;
                }
                match timer.as_mut().poll(cx) {
                    Poll::Pending => break,
                    Poll::Ready(()) => {
                        let expires = self.activity + limit;
                        if Instant::now() >= expires {
                            return Poll::Ready(Ok(End::Idle));
                        }
                        timer.as_mut().reset(expires);
                        self.sleep_deadline = expires;
                    }
                }
            }
        }

        if yield_needed {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn flush_up_plain(&mut self, cx: &mut Context<'_>, active: &mut bool) -> Poll<io::Result<()>> {
        while self.up.plain_pos < self.up.plain_pending.len() {
            let n = ready!(
                Pin::new(&mut self.remote)
                    .poll_write(cx, &self.up.plain_pending[self.up.plain_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.up.plain_pos += n;
            add(&self.server.stats.bytes_up, n);
            add(&self.conn.up, n);
            *active = true;
        }
        if !self.up.plain_pending.is_empty() {
            self.up.plain_pending = Vec::new();
            self.up.plain_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn fill_up_scratch(
        client: &mut TcpStream,
        at_boundary: bool,
        cx: &mut Context<'_>,
        scratch: &mut [u8],
        buf_start: &mut usize,
        buf_end: &mut usize,
        need: usize,
    ) -> io::Result<Option<UpLoopOutcome>> {
        if *buf_end - *buf_start >= need {
            return Ok(None);
        }
        if *buf_start > 0 {
            if *buf_start < *buf_end {
                scratch.copy_within(*buf_start..*buf_end, 0);
                *buf_end -= *buf_start;
            } else {
                *buf_end = 0;
            }
            *buf_start = 0;
        }
        while *buf_end < need {
            let mut rb = ReadBuf::new(&mut scratch[*buf_end..]);
            match Pin::new(&mut *client).poll_read(cx, &mut rb) {
                Poll::Pending => return Ok(Some(UpLoopOutcome::Pending)),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return if *buf_end == 0 && at_boundary {
                            Ok(Some(UpLoopOutcome::Eof))
                        } else {
                            Err(io::ErrorKind::UnexpectedEof.into())
                        };
                    }
                    *buf_end += n;
                }
            }
        }
        Ok(None)
    }

    fn poll_up(
        &mut self,
        cx: &mut Context<'_>,
        active: &mut bool,
        yield_needed: &mut bool,
    ) -> Poll<io::Result<()>> {
        // Drain any pending plaintext or EOF before borrowing the shared scratch.
        ready!(self.flush_up_plain(cx, active))?;
        if self.up.eof_pending {
            ready!(Pin::new(&mut self.remote).poll_shutdown(cx))?;
            return Poll::Ready(Ok(()));
        }

        // Keep `buf_start..buf_end` inside `up` scratch across batches so
        // partial tail chunks compact in place without heap spill/refill churn.
        let mut scratch = self.server.tcp_scratch.up.borrow_mut();
        let mut buf_start = 0usize;
        let mut buf_end = 0usize;
        if !self.up.raw_pending.is_empty() {
            let raw_rem = self.up.raw_pending.len();
            scratch[..raw_rem].copy_from_slice(&self.up.raw_pending);
            buf_end = raw_rem;
            self.up.raw_pending = Vec::new();
        }

        let mut outcome = UpLoopOutcome::Yield;
        for _ in 0..MAX_ITERS_PER_POLL {
            let need = self.up.reader.needed();
            if let Some(done) = Self::fill_up_scratch(
                &mut self.client,
                self.up.reader.at_boundary(),
                cx,
                &mut scratch,
                &mut buf_start,
                &mut buf_end,
                need,
            )? {
                outcome = done;
                break;
            }

            let mut ranges = [(0u32, 0u32); MAX_UP_BATCH];
            let mut count = 0usize;
            let mut total_plain = 0usize;
            while count < MAX_UP_BATCH {
                let need = self.up.reader.needed();
                if buf_end - buf_start < need {
                    break;
                }
                let chunk_start = buf_start;
                buf_start += need;
                match self
                    .up
                    .reader
                    .open(&mut scratch[chunk_start..buf_start])
                    .map_err(invalid)?
                {
                    Chunk::Length(_) => {}
                    Chunk::Payload(payload) => {
                        if !payload.is_empty() {
                            let start = u32::try_from(chunk_start).unwrap_or(0);
                            let end = start + u32::try_from(payload.len()).unwrap_or(0);
                            ranges[count] = (start, end);
                            total_plain += payload.len();
                            count += 1;
                        }
                    }
                }
            }
            if count == 0 {
                continue;
            }

            match self.write_up_batch(cx, &scratch, &ranges[..count], total_plain, active)? {
                UpStep::Continue if self.up.plain_pending.is_empty() => {}
                UpStep::Continue => {
                    outcome = UpLoopOutcome::FlushPlain;
                    break;
                }
                UpStep::Pending => {
                    outcome = UpLoopOutcome::Pending;
                    break;
                }
            }
        }

        if buf_start < buf_end {
            self.up.raw_pending = scratch[buf_start..buf_end].to_vec();
        }
        drop(scratch);

        match outcome {
            UpLoopOutcome::Pending => Poll::Pending,
            UpLoopOutcome::Yield => {
                *yield_needed = true;
                Poll::Pending
            }
            UpLoopOutcome::Eof => {
                self.up.eof_pending = true;
                ready!(Pin::new(&mut self.remote).poll_shutdown(cx))?;
                Poll::Ready(Ok(()))
            }
            UpLoopOutcome::FlushPlain => {
                ready!(self.flush_up_plain(cx, active))?;
                *yield_needed = true;
                Poll::Pending
            }
        }
    }

    fn write_up_batch(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &[u8],
        ranges: &[(u32, u32)],
        total_plain: usize,
        active: &mut bool,
    ) -> io::Result<UpStep> {
        let mut iovs = [IoSlice::new(&[]); MAX_UP_BATCH];
        for (slot, &(s, e)) in iovs.iter_mut().zip(ranges) {
            *slot = IoSlice::new(&scratch[s as usize..e as usize]);
        }

        let res = if ranges.len() == 1 {
            Pin::new(&mut self.remote).poll_write(cx, &iovs[0])
        } else {
            Pin::new(&mut self.remote).poll_write_vectored(cx, &iovs[..ranges.len()])
        };
        match res {
            Poll::Pending => {
                spill_ranges(scratch, ranges, 0, total_plain, &mut self.up.plain_pending);
                Ok(UpStep::Pending)
            }
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(0)) => Err(io::ErrorKind::WriteZero.into()),
            Poll::Ready(Ok(w)) => {
                add(&self.server.stats.bytes_up, w);
                add(&self.conn.up, w);
                *active = true;
                if w < total_plain {
                    spill_ranges(
                        scratch,
                        ranges,
                        w,
                        total_plain - w,
                        &mut self.up.plain_pending,
                    );
                }
                Ok(UpStep::Continue)
            }
        }
    }

    fn flush_down_pending(
        &mut self,
        cx: &mut Context<'_>,
        active: &mut bool,
    ) -> Poll<io::Result<()>> {
        while self.down.pos < self.down.pending.len() {
            let n = ready!(
                Pin::new(&mut self.client).poll_write(cx, &self.down.pending[self.down.pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.down.pos += n;
            *active = true;
        }
        if !self.down.pending.is_empty() {
            add(&self.server.stats.bytes_down, self.down.pending_plain);
            add(&self.conn.down, self.down.pending_plain);
            self.down.pending_plain = 0;
            self.down.pending = Vec::new();
            self.down.pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_down(
        &mut self,
        cx: &mut Context<'_>,
        active: &mut bool,
        yield_needed: &mut bool,
    ) -> Poll<io::Result<()>> {
        for _ in 0..MAX_ITERS_PER_POLL {
            ready!(self.flush_down_pending(cx, active))?;
            if self.down.eof_pending {
                ready!(Pin::new(&mut self.client).poll_shutdown(cx))?;
                return Poll::Ready(Ok(()));
            }

            let step = self.poll_down_batch(cx, active)?;
            match step {
                DownStep::Continue => {}
                DownStep::Pending => return Poll::Pending,
                DownStep::Eof => {
                    self.down.eof_pending = true;
                    ready!(Pin::new(&mut self.client).poll_shutdown(cx))?;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        *yield_needed = true;
        Poll::Pending
    }

    /// Reads up to 64 KiB from `remote` directly into the shared `down`
    /// scratch buffer, seals in place, opportunistically batches a second
    /// chunk when the first read filled the 64 KiB maximum, and writes to
    /// `client`. Uses `AsyncRead::poll_read` so short reads clear Tokio's
    /// readiness cache without an extra `EAGAIN` syscall; spills to
    /// `down.pending` only on client write backpressure.
    fn poll_down_batch(&mut self, cx: &mut Context<'_>, active: &mut bool) -> io::Result<DownStep> {
        let mut scratch = self.server.tcp_scratch.down.borrow_mut();
        let prefix1 = self.down.sealer.prefix_len();
        let n1 = {
            let mut rb = ReadBuf::new(&mut scratch[prefix1..prefix1 + MAX_CHUNK_PAYLOAD]);
            match Pin::new(&mut self.remote).poll_read(cx, &mut rb) {
                Poll::Pending => return Ok(DownStep::Pending),
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Ok(DownStep::Eof);
                    }
                    n
                }
            }
        };

        let ts = if self.down.sealer.needs_head() {
            now()
        } else {
            0
        };
        let end1 = prefix1 + n1 + TAG_LEN;
        self.down
            .sealer
            .seal(&mut scratch[..end1], ts)
            .map_err(invalid)?;
        let mut total_sealed = end1;
        let mut total_plain = n1;

        // Only probe for a second contiguous chunk when the first filled a full
        // 64 KiB chunk, batching bulk downloads without adding EAGAIN syscalls
        // to interactive responses.
        if n1 == MAX_CHUNK_PAYLOAD {
            let prefix2 = self.down.sealer.prefix_len();
            let mut rb2 =
                ReadBuf::new(&mut scratch[end1 + prefix2..end1 + prefix2 + MAX_CHUNK_PAYLOAD]);
            match Pin::new(&mut self.remote).poll_read(cx, &mut rb2) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(())) => {
                    let n2 = rb2.filled().len();
                    if n2 == 0 {
                        self.down.eof_pending = true;
                    } else {
                        let end2 = end1 + prefix2 + n2 + TAG_LEN;
                        self.down
                            .sealer
                            .seal(&mut scratch[end1..end2], 0)
                            .map_err(invalid)?;
                        total_sealed = end2;
                        total_plain += n2;
                    }
                }
            }
        }

        let mut written = 0usize;
        while written < total_sealed {
            match Pin::new(&mut self.client).poll_write(cx, &scratch[written..total_sealed]) {
                Poll::Pending => {
                    self.down.pending = scratch[written..total_sealed].to_vec();
                    self.down.pos = 0;
                    self.down.pending_plain = total_plain;
                    return Ok(DownStep::Pending);
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(w)) => {
                    written += w;
                    *active = true;
                }
            }
        }

        add(&self.server.stats.bytes_down, total_plain);
        add(&self.conn.down, total_plain);
        Ok(DownStep::Continue)
    }
}

enum UpStep {
    Continue,
    Pending,
}

enum UpLoopOutcome {
    Pending,
    Yield,
    Eof,
    FlushPlain,
}

enum DownStep {
    Continue,
    Pending,
    Eof,
}

/// Copies the unwritten tail of decrypted chunk slices starting after `skip`
/// bytes into `out`.
fn spill_ranges(
    scratch: &[u8],
    ranges: &[(u32, u32)],
    mut skip: usize,
    remaining: usize,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve_exact(remaining);
    for &(s, e) in ranges {
        let slice = &scratch[s as usize..e as usize];
        if skip >= slice.len() {
            skip -= slice.len();
            continue;
        }
        out.extend_from_slice(&slice[skip..]);
        skip = 0;
    }
}

/// What `sniff` rules see of the client's stream: the payload that came with
/// the request header (most clients send some), and further chunks read only
/// while a sniffer needs them. Everything read goes upstream first.
struct Peek<'a> {
    server: &'a Server,
    /// Unconsumed encrypted bytes after the last parsed chunk.
    leftover: Vec<u8>,
    reader: &'a mut ChunkReader,
    client: &'a mut TcpStream,
    /// All decrypted initial/sniffed bytes so far, sent upstream before relay.
    data: Vec<u8>,
    /// Nothing more came in time, the client closed, or the sniffers used up
    /// `MAX_SNIFF_SCAN`: later sniff rules use what is here without waiting
    /// again.
    exhausted: bool,
    /// Bytes the sniffers have gone over, counting each re-run.
    scanned: usize,
}

/// Bytes the sniffers go over at most, counting each re-run. Every chunk
/// read re-runs them over everything so far, so tiny chunks would make the
/// work quadratic in `MAX_STREAM_SNIFF`. 64 full passes: a 16 KiB hello in
/// chunks of 256 bytes fits, a 2 KiB one in chunks of 4.
const MAX_SNIFF_SCAN: usize = 64 * MAX_STREAM_SNIFF;

impl Peek<'_> {
    /// A read error ends the routing decision: the connection is broken.
    async fn sniff(&mut self, rule: &Sniff) -> io::Result<Option<route::Sniffed>> {
        let deadline = Instant::now() + rule.timeout.unwrap_or(route::SNIFF_TIMEOUT);
        loop {
            // A protocol already recognized stands if nothing more comes.
            let settled = match sniff_stream(&self.data, &rule.sniffers) {
                StreamProgress::Done(protocol, host) => return Ok(Some((protocol, host))),
                StreamProgress::Unknown => return Ok(None),
                StreamProgress::NeedMore(seen) => seen.map(|protocol| (protocol, None)),
            };
            self.scanned += self.data.len();
            if self.exhausted || self.scanned >= MAX_SNIFF_SCAN {
                self.exhausted = true;
                return Ok(settled);
            }
            if !next_payload(
                self.server,
                &mut self.leftover,
                self.reader,
                self.client,
                deadline,
                &mut self.data,
            )
            .await?
            {
                self.exhausted = true;
                return Ok(settled);
            }
        }
    }
}

/// Appends the client's next payload chunk to `out`. `Ok(false)`: none
/// came before `deadline`, or the client closed. Chunk state and any trailing
/// encrypted bytes carry over, so relaying resumes exactly where this stopped.
async fn next_payload(
    server: &Server,
    leftover: &mut Vec<u8>,
    reader: &mut ChunkReader,
    from: &mut TcpStream,
    deadline: Instant,
    out: &mut Vec<u8>,
) -> io::Result<bool> {
    loop {
        let need = reader.needed();
        match timeout_at(
            deadline,
            read_and_open(server, from, leftover, need, |chunk| {
                match reader.open(chunk)? {
                    Chunk::Length(_) => Ok(false),
                    Chunk::Payload(payload) => {
                        out.extend_from_slice(payload);
                        Ok(true)
                    }
                }
            }),
        )
        .await
        {
            Err(_) | Ok(Ok(None)) => return Ok(false),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(Some(true))) => return Ok(true),
            Ok(Ok(Some(false))) => {}
        }
    }
}

fn invalid(e: ss2022::ProtocolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unauth_stream_sends_rst_when_aborted_before_first_poll() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut client = TcpStream::connect(addr).await.unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            let guarded = UnauthStream::new(accepted);
            let task = tokio::task::spawn_local(async move {
                let _held = guarded;
                std::future::pending::<()>().await;
            });
            // Abort before yielding so the task is dropped without ever being polled.
            task.abort();
            let _ = task.await;
            let mut buf = [0u8; 16];
            let err = client.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        });
    }

    #[test]
    fn spill_ranges_skips_written_prefix_across_slices() {
        let scratch = b"0123456789abcdefghij";
        let ranges = [(0, 4), (6, 10), (12, 18)];
        let mut out = Vec::new();
        spill_ranges(scratch, &ranges, 0, 14, &mut out);
        assert_eq!(out, b"01236789cdefgh");

        spill_ranges(scratch, &ranges, 5, 9, &mut out);
        assert_eq!(out, b"789cdefgh");

        spill_ranges(scratch, &ranges, 8, 6, &mut out);
        assert_eq!(out, b"cdefgh");
    }

    #[test]
    fn relay_state_and_ciphers_stay_compact() {
        assert!(
            size_of::<ChunkReader>() <= 32,
            "ChunkReader grew to {} B",
            size_of::<ChunkReader>()
        );
        assert!(
            size_of::<ResponseSealer>() <= 112,
            "ResponseSealer grew to {} B",
            size_of::<ResponseSealer>()
        );
        assert!(
            size_of::<RelayState<'_>>() <= 384,
            "RelayState grew to {} B",
            size_of::<RelayState<'_>>()
        );
        assert!(
            size_of::<Established>() <= 256,
            "Established grew to {} B",
            size_of::<Established>()
        );
    }

    #[test]
    fn read_and_open_handles_trickled_chunks_and_eof() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let cfg = crate::config::Config::parse(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                 psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[dns]\nservers = [\"127.0.0.1:53\"]\n",
                std::path::Path::new("."),
            )
            .unwrap();
            let resolver = Rc::new(crate::dns::Resolver::new(
                &cfg.dns,
                vec!["127.0.0.1:53".parse().unwrap()],
            ));
            let server = Server::for_test(Rc::new(Live::new(cfg, resolver)));

            let sizes = [18, 300, 18, 4096, 18, 1];
            let data: Vec<u8> = (0..sizes.iter().sum::<usize>())
                .map(|i| u8::try_from(i % 251).unwrap())
                .collect();

            for step in [7usize, 500, READ_AHEAD] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let wire = data.clone();
                let writer = tokio::task::spawn_local(async move {
                    let mut tx = TcpStream::connect(addr).await.unwrap();
                    for piece in wire.chunks(step) {
                        tx.write_all(piece).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                });
                let (mut rx, _) = listener.accept().await.unwrap();
                let mut leftover = Vec::new();
                let mut offset = 0;
                for n in sizes {
                    let got = read_and_open(&server, &mut rx, &mut leftover, n, |c| Ok(c.to_vec()))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(got, &data[offset..offset + n], "step {step}");
                    offset += n;
                }
                assert!(
                    read_and_open(&server, &mut rx, &mut leftover, 1, |c| Ok(c.len()))
                        .await
                        .unwrap()
                        .is_none()
                );
                assert_eq!(leftover, Vec::<u8>::new());
                writer.await.unwrap();
            }

            // EOF inside a chunk is UnexpectedEof, not a clean end.
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let writer = tokio::task::spawn_local(async move {
                let mut tx = TcpStream::connect(addr).await.unwrap();
                tx.write_all(&[0u8; 10]).await.unwrap();
            });
            let (mut rx, _) = listener.accept().await.unwrap();
            let mut leftover = Vec::new();
            let err = read_and_open(&server, &mut rx, &mut leftover, 18, |_| Ok(()))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            writer.await.unwrap();
        });
    }

    #[test]
    fn pending_evicts_held_before_handshakes_oldest_first() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let pending = Pending::default();
            let mut keys = Vec::new();
            let mut tasks = Vec::new();
            for _ in 0..4 {
                let key = pending.reserve();
                let task = tokio::task::spawn_local(std::future::pending::<()>());
                pending.insert(key, task.abort_handle());
                keys.push(key);
                tasks.push(task);
            }
            let entry = |i: usize| PendingEntry {
                pending: &pending,
                key: keys[i],
            };
            // 1 authenticates and leaves, 2 is held, 0 and 3 are in handshake.
            assert!(entry(1).take_authenticated().is_some());
            let (_e0, e2, e3) = (entry(0), entry(2), entry(3));
            e2.held();
            assert_eq!(pending.evict(), Some(Stage::Held));
            assert_eq!(pending.evict(), Some(Stage::Handshake));
            // At shutdown only held connections are aborted.
            e3.held();
            pending.abort_held();
            assert_eq!(pending.evict(), None);

            let [first, second, third, fourth] = <[_; 4]>::try_from(tasks).unwrap();
            assert!(third.await.unwrap_err().is_cancelled());
            assert!(first.await.unwrap_err().is_cancelled());
            assert!(fourth.await.unwrap_err().is_cancelled());
            assert!(!second.is_finished());
        });
    }
}
