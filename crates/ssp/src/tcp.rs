//! TCP: handshake, rejection, and the relay.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io,
    net::SocketAddr,
    ops::Range,
    rc::{Rc, Weak},
    time::Duration,
};

use ss2022::{
    Salt, TAG_LEN,
    tcp::{
        Chunk, ChunkReader, LENGTH_CHUNK_LEN, MAX_CHUNK_PAYLOAD, RequestHead, ResponseSealer,
        request_fixed_len, response_fixed_len,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::AbortHandle,
    time::{Instant, sleep, sleep_until, timeout_at},
};
use tracing::{debug, warn};

use crate::{
    config::TcpConfig,
    conns::TcpConn,
    dial,
    dns::LookupError,
    logging::{self, access},
    outbound,
    state::{Live, State, unix_time},
    stats::{Reject, Rejection, Stats, add},
    target::{Target, unmap},
};

/// Read-ahead capacity: one maximum chunk, the next length chunk, and slack
/// so a read can pull several small chunks at once.
const READ_AHEAD: usize = MAX_CHUNK_PAYLOAD + TAG_LEN + LENGTH_CHUNK_LEN + 16 * 1024;
const _: () = assert!(
    READ_AHEAD >= MAX_CHUNK_PAYLOAD + TAG_LEN,
    "ReadAhead::fill needs room for the largest chunk"
);

/// Bytes one relay direction moves before it yields: one full chunk. The
/// check follows each write, so a direction moves under two slices between
/// yields; both directions share a task, so a connection busy both ways holds
/// the thread for under four. The runtime is single-threaded, and tokio's per-task
/// budget (128 ready operations, some 4 MiB of relaying) would otherwise let a
/// download whose sockets stay ready hold up every other connection, adding
/// milliseconds to tens of milliseconds to their requests under load.
const RELAY_SLICE: usize = MAX_CHUNK_PAYLOAD;

/// Every listener's connections: the shared state, and those that have not
/// authenticated, evictable at the connection limit.
pub(crate) struct Relay {
    state: Rc<State>,
    pending: Pending,
}

impl Relay {
    pub(crate) fn new(state: Rc<State>) -> Self {
        Self {
            state,
            pending: Pending::default(),
        }
    }

    /// Ends the connections not worth waiting for, the server stopping.
    pub(crate) fn stop(&self) {
        self.pending.abort_held();
    }
}

pub(crate) async fn accept_loop(relay: Rc<Relay>, listener: Rc<TcpListener>) {
    let Relay { state, pending } = &*relay;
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
        let live = state.live();
        let stats = &state.stats;
        stats.tcp_accepted.set(stats.tcp_accepted.get() + 1);
        // Until it authenticates, however the connection ends it ends with RST
        // (SIP022 3.1.4, strategy 1); `serve` clears this after the handshake.
        let _ = ssp_net::set_linger_zero(&stream);
        if stats.tcp_open.get() >= live.config.limits.max_connections {
            match pending.evict() {
                Some(Stage::Handshake) => stats.tcp_rejected.add(Reject::Limit),
                // Already counted under the reason it was rejected for.
                Some(Stage::Held) => {}
                None => {
                    stats.tcp_refused(None, peer, Reject::Limit.into(), None);
                    continue;
                }
            }
        }
        if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
            debug!(error = %e, "socket options on accepted connection");
        }
        // Counted here, not in the task: a backlog drained in one go would
        // otherwise see none of its own connections.
        let open = OpenGuard::new(Rc::clone(state));
        let key = pending.reserve();
        let conn = Rc::new(TcpConn::new(peer));
        let task = tokio::task::spawn_local({
            let relay = Rc::clone(&relay);
            let conn = Rc::clone(&conn);
            async move {
                let _open = open;
                let pending = PendingEntry {
                    pending: &relay.pending,
                    key,
                };
                serve(&relay.state, live, &conn, stream, peer, pending).await;
            }
        });
        pending.insert(key, task.abort_handle());
        let _ = conn.task.set(task.abort_handle());
    }
}

/// Counts a connection as open for its whole life, handshake and hold included.
struct OpenGuard(Rc<State>);

impl OpenGuard {
    fn new(state: Rc<State>) -> Self {
        let open = &state.stats.tcp_open;
        open.set(open.get() + 1);
        Self(state)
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
struct Pending {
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
    fn abort_held(&self) {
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
    Reject(Rejection),
}

impl From<ss2022::ProtocolError> for Failure {
    fn from(e: ss2022::ProtocolError) -> Self {
        Self::Reject(e.into())
    }
}

struct Accepted {
    target: Target,
    upstream: ReadAhead,
    initial_payload: Range<usize>,
    reader: ChunkReader,
    request_salt: Salt,
}

async fn serve(
    state: &State,
    live: Rc<Live>,
    conn: &Rc<TcpConn>,
    mut stream: TcpStream,
    peer: SocketAddr,
    pending: PendingEntry<'_>,
) {
    let accepted_at = Instant::now();
    let id = state.next_id();
    let reject_hold = live.config.tcp.reject_hold.get();
    let mut received = 0;
    match handshake(state, &live, &mut stream, &mut received).await {
        Ok(accepted) => {
            drop(pending);
            if let Err(e) = ssp_net::clear_linger(&stream) {
                debug!(id, error = %e, "tcp linger");
            }
            debug!(id, peer = %unmap(peer), target = %accepted.target, "tcp open");
            conn.set_target(accepted.target.clone());
            // Only for listed connections: probes never authenticate.
            match ssp_net::tcp_congestion(&stream) {
                Ok(congestion) => conn.set_congestion(congestion),
                Err(e) => debug!(id, error = %e, "tcp congestion control"),
            }
            let weak: Weak<TcpConn> = Rc::downgrade(conn);
            let _listed = state.conns.add(id, weak);
            let mut record = Record {
                id,
                conn,
                remote: None,
                connect: None,
                end: End::Aborted,
            };
            record.end = relay(state, live, conn, stream, accepted, &mut record)
                .await
                .unwrap_or_else(End::Error);
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(rejection)) => {
            pending.held();
            state
                .stats
                .tcp_refused(Some(id), peer, rejection, Some(received));
            drop(live);
            hold(stream, accepted_at + reject_hold).await;
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST.
/// The connection still has the zero linger `accept_loop` set.
async fn hold(mut stream: TcpStream, until: Instant) {
    let mut sink = [0u8; 1024];
    let _ = timeout_at(until, async {
        while let Ok(n) = stream.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
}

/// `received` counts the bytes read, for the log when the handshake fails.
async fn handshake(
    state: &State,
    live: &Live,
    stream: &mut TcpStream,
    received: &mut usize,
) -> Result<Accepted, Failure> {
    let deadline = Instant::now() + live.config.tcp.handshake_timeout.get();
    let psk = &live.config.psk;
    let mut fixed = [0u8; 64];
    let fixed = &mut fixed[..request_fixed_len(psk.method())];
    // SIP022 3.1.4: exactly one read for the salt and fixed header.
    let n = match timeout_at(deadline, stream.read(fixed)).await {
        Err(_) => return Err(Failure::Reject(Reject::Timeout.into())),
        Ok(Err(_) | Ok(0)) => return Err(Failure::Closed),
        Ok(Ok(n)) => n,
    };
    *received = n;
    let head = RequestHead::open(psk, &mut fixed[..n], unix_time())?;
    state
        .salts
        .borrow_mut()
        .check_and_insert(head.salt(), unix_time())?;
    let request_salt = *head.salt();

    let mut upstream = ReadAhead::new();
    let need = head.variable_chunk_len();
    let filled = timeout_at(deadline, upstream.fill(stream, need)).await;
    *received = n + upstream.end;
    match filled {
        Err(_) => return Err(Failure::Reject(Reject::Timeout.into())),
        Ok(Err(_) | Ok(false)) => return Err(Failure::Reject(Reject::Malformed.into())),
        Ok(Ok(true)) => {}
    }
    let chunk = upstream.take(need);
    let plain_end = chunk.end - TAG_LEN;
    let (request, reader) = head.open_variable(&mut upstream.buf[chunk])?;
    let target = Target::from(&request.target);
    let initial_payload = plain_end - request.initial_payload.len()..plain_end;
    Ok(Accepted {
        target,
        upstream,
        initial_payload,
        reader,
        request_salt,
    })
}

/// Connects to the target: an address as it is, a domain by Happy
/// Eyeballs over the families `dns.strategy` allows.
async fn connect(live: &Live, target: &Target) -> io::Result<TcpStream> {
    let tcp = &live.config.tcp;
    let block_private = live.config.outbound.block_private;
    match target {
        Target::Ip(addr) => {
            if block_private && outbound::is_forbidden(addr.ip()) {
                return Err(LookupError::Forbidden.into());
            }
            dial::connect_one(*addr, tcp.connect_timeout.get()).await
        }
        Target::Domain(host, port) => {
            dial::dial_name(
                &live.resolver,
                host,
                *port,
                live.config.dns.strategy,
                tcp.fallback_delay.get(),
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
    /// The destination's address, once connected.
    remote: Option<SocketAddr>,
    /// From the dial's start to connected or given up, lookup included.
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
    /// The destination could not be reached: its lookup or every connect
    /// attempt failed.
    Dial(io::Error),
    /// Either side failed while relaying.
    Error(io::Error),
}

impl End {
    const fn name(&self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Eof => "eof",
            Self::Idle => "idle",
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
        access!(
            id = self.id,
            peer = %unmap(conn.peer),
            target = conn.target().map(display),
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

/// Holds the configuration generation only until the relay starts, so a
/// long connection does not keep a replaced one alive.
async fn relay(
    state: &State,
    live: Rc<Live>,
    conn: &TcpConn,
    mut client: TcpStream,
    accepted: Accepted,
    record: &mut Record<'_>,
) -> io::Result<End> {
    let Accepted {
        target,
        mut upstream,
        initial_payload,
        mut reader,
        request_salt,
    } = accepted;
    let dialing = Instant::now();
    let connected = connect(&live, &target).await;
    let took = dialing.elapsed();
    record.connect = Some(took);
    let mut remote = match connected {
        Ok(remote) => {
            state.stats.tcp_connect.add(took.into());
            remote
        }
        Err(e) => {
            state.stats.tcp_unreached.add((&e).into());
            return Ok(End::Dial(e));
        }
    };
    record.remote = remote.peer_addr().ok().map(unmap);
    ssp_net::configure_tcp(&remote, &live.tcp_options)?;
    let first = &upstream.buf[initial_payload];
    if !first.is_empty() {
        remote.write_all(first).await?;
        add(&state.stats.bytes_up, first.len());
        add(&conn.up, first.len());
    }
    let psk = &live.config.psk;
    let mut sealer = ResponseSealer::new(psk, state.random_salt(psk.method())?, request_salt);
    let mut down_buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
    let tcp = live.config.tcp.clone();
    drop(live);

    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let activity = Cell::new(Instant::now());
    let half_closed = Notify::new();
    let up = async {
        pump_up(
            &state.stats,
            conn,
            &mut upstream,
            &mut reader,
            &mut client_read,
            &mut remote_write,
            &activity,
        )
        .await?;
        // The end of one direction starts the half-close clock.
        activity.set(Instant::now());
        half_closed.notify_one();
        io::Result::Ok(())
    };
    let down = async {
        pump_down(
            &state.stats,
            conn,
            &mut sealer,
            &mut down_buf,
            &mut remote_read,
            &mut client_write,
            &activity,
        )
        .await?;
        // The end of one direction starts the half-close clock.
        activity.set(Instant::now());
        half_closed.notify_one();
        io::Result::Ok(())
    };
    tokio::select! {
        result = async { tokio::try_join!(up, down) } => result.map(|_| End::Eof),
        () = watchdog(&tcp, &activity, &half_closed) => Ok(End::Idle),
    }
}

/// Resolves when the connection has been idle too long: `idle_timeout` while
/// both directions are open; from the moment one ends, the shorter of
/// `half_close_timeout` and `idle_timeout`.
async fn watchdog(tcp: &TcpConfig, activity: &Cell<Instant>, half_closed: &Notify) {
    tokio::select! {
        () = expiry(tcp.idle_timeout.nonzero(), activity) => return,
        () = half_closed.notified() => {}
    }
    // The idle limit still applies after a half-close, whichever is shorter.
    let limit = [tcp.half_close_timeout.nonzero(), tcp.idle_timeout.nonzero()]
        .into_iter()
        .flatten()
        .min();
    expiry(limit, activity).await;
}

/// Resolves once `limit` has passed without activity; never without a limit.
async fn expiry(limit: Option<Duration>, activity: &Cell<Instant>) {
    let Some(limit) = limit else {
        return std::future::pending().await;
    };
    loop {
        let expires = activity.get() + limit;
        if Instant::now() >= expires {
            return;
        }
        sleep_until(expires).await;
    }
}

async fn pump_up(
    stats: &Stats,
    conn: &TcpConn,
    upstream: &mut ReadAhead,
    reader: &mut ChunkReader,
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    activity: &Cell<Instant>,
) -> io::Result<()> {
    let mut slice = Slice::default();
    loop {
        let need = reader.needed();
        if !upstream.fill(from, need).await? {
            if reader.at_boundary() {
                return to.shutdown().await;
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let chunk = upstream.take(need);
        match reader.open(&mut upstream.buf[chunk]).map_err(invalid)? {
            Chunk::Length(_) => {}
            Chunk::Payload(payload) => {
                to.write_all(payload).await?;
                add(&stats.bytes_up, payload.len());
                add(&conn.up, payload.len());
                activity.set(Instant::now());
                slice.relayed(payload.len()).await;
            }
        }
    }
}

async fn pump_down(
    stats: &Stats,
    conn: &TcpConn,
    sealer: &mut ResponseSealer,
    buf: &mut [u8],
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    activity: &Cell<Instant>,
) -> io::Result<()> {
    let mut slice = Slice::default();
    loop {
        let prefix = sealer.prefix_len();
        let n = from
            .read(&mut buf[prefix..prefix + MAX_CHUNK_PAYLOAD])
            .await?;
        if n == 0 {
            return to.shutdown().await;
        }
        let frame = &mut buf[..prefix + n + TAG_LEN];
        sealer.seal(frame, unix_time()).map_err(invalid)?;
        to.write_all(frame).await?;
        add(&stats.bytes_down, n);
        add(&conn.down, n);
        activity.set(Instant::now());
        slice.relayed(n).await;
    }
}

/// Counts the bytes a relay direction has moved since its last forced yield;
/// waiting on a socket does not reset it.
#[derive(Default)]
struct Slice(usize);

impl Slice {
    /// Yields once `RELAY_SLICE` bytes have been relayed since the last yield.
    async fn relayed(&mut self, n: usize) {
        self.0 += n;
        if self.0 >= RELAY_SLICE {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

fn invalid(e: ss2022::ProtocolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Buffered reads of the request stream: one read can bring in several chunks.
struct ReadAhead {
    buf: Box<[u8]>,
    start: usize,
    end: usize,
}

impl ReadAhead {
    fn new() -> Self {
        Self {
            buf: vec![0u8; READ_AHEAD].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    /// Buffers at least `n` bytes. `Ok(false)` means EOF with nothing buffered;
    /// EOF with a partial chunk buffered is an error.
    async fn fill(&mut self, from: &mut (impl AsyncRead + Unpin), n: usize) -> io::Result<bool> {
        if self.end - self.start >= n {
            return Ok(true);
        }
        if self.start + n > self.buf.len() {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        while self.end - self.start < n {
            let read = from.read(&mut self.buf[self.end..]).await?;
            if read == 0 {
                return if self.end == self.start {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.end += read;
        }
        Ok(true)
    }

    /// Consumes `n` buffered bytes and returns where they are. They stay
    /// valid until the next `fill`.
    fn take(&mut self, n: usize) -> Range<usize> {
        let range = self.start..self.start + n;
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        range
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use ss2022::{Address, Method, Psk, client::RequestSealer, tcp::ChunkSealer};
    use tokio::io::ReadBuf;

    use super::*;

    /// Hands out at most `step` bytes per read.
    struct Trickle {
        data: Vec<u8>,
        at: usize,
        step: usize,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = self
                .step
                .min(buf.remaining())
                .min(self.data.len() - self.at);
            let at = self.at;
            buf.put_slice(&self.data[at..at + n]);
            self.at += n;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn read_ahead_returns_each_chunk_intact_however_reads_split() {
        let largest = MAX_CHUNK_PAYLOAD + TAG_LEN;
        let sizes = [18, 30_000, largest, 3, largest, 18, largest, 1];
        let data: Vec<u8> = (0..sizes.iter().sum::<usize>())
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        for step in [7, 40_000, READ_AHEAD] {
            runtime.block_on(async {
                let mut from = Trickle {
                    data: data.clone(),
                    at: 0,
                    step,
                };
                let mut ahead = ReadAhead::new();
                let mut offset = 0;
                for n in sizes {
                    assert!(ahead.fill(&mut from, n).await.unwrap(), "step {step}");
                    let range = ahead.take(n);
                    assert_eq!(&ahead.buf[range], &data[offset..offset + n], "step {step}");
                    offset += n;
                }
                assert!(!ahead.fill(&mut from, 1).await.unwrap());
            });
        }
        // A stream that ends inside a chunk is an error, not a clean end.
        runtime.block_on(async {
            let mut from = Trickle {
                data: vec![0; 10],
                at: 0,
                step: 4,
            };
            let mut ahead = ReadAhead::new();
            let end = ahead.fill(&mut from, 18).await.unwrap_err();
            assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof);
        });
    }

    /// Runs `pump` to its end beside a task that yields in a loop; returns
    /// the most bytes `conn` relayed between two turns of that task.
    fn largest_run(conn: &Rc<TcpConn>, pump: impl Future<Output = io::Result<()>>) -> u64 {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let done = Rc::new(Cell::new(false));
            let watcher = tokio::task::spawn_local({
                let (conn, done) = (Rc::clone(conn), Rc::clone(&done));
                async move {
                    let (mut last, mut largest) = (0, 0);
                    loop {
                        let relayed = conn.up.get() + conn.down.get();
                        largest = largest.max(relayed - last);
                        last = relayed;
                        if done.get() {
                            return largest;
                        }
                        tokio::task::yield_now().await;
                    }
                }
            });
            pump.await.unwrap();
            done.set(true);
            watcher.await.unwrap()
        })
    }

    fn test_conn() -> Rc<TcpConn> {
        Rc::new(TcpConn::new(SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    const SLICE_BOUND: u64 = 2 * RELAY_SLICE as u64;

    #[test]
    fn a_download_that_never_waits_lets_other_tasks_run() {
        let psk = Psk::new(Method::Aes128Gcm, &[7; 16]).unwrap();
        let mut sealer = ResponseSealer::new(&psk, Salt::new(&[1; 16]), Salt::new(&[2; 16]));
        let mut buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
        let (conn, stats, activity) = (test_conn(), Stats::default(), Cell::new(Instant::now()));
        let total = 8 << 20;
        let mut from = tokio::io::repeat(0).take(total);
        let mut to = tokio::io::sink();
        let pump = pump_down(
            &stats,
            &conn,
            &mut sealer,
            &mut buf,
            &mut from,
            &mut to,
            &activity,
        );
        let largest = largest_run(&conn, pump);
        assert_eq!(conn.down.get(), total);
        assert!(largest < SLICE_BOUND, "{largest} bytes without yielding");
    }

    #[test]
    fn an_upload_that_never_waits_lets_other_tasks_run() {
        let psk = Psk::new(Method::Aes128Gcm, &[7; 16]).unwrap();
        let target = Address::Ip(SocketAddr::from(([127, 0, 0, 1], 1)));
        let mut wire = Vec::new();
        let mut sealer = RequestSealer::new(&psk, Salt::new(&[3; 16]))
            .seal_head(&target, 0, b"x", unix_time(), &mut wire)
            .unwrap();
        let chunks = 128;
        let mut chunk = vec![0u8; ChunkSealer::PREFIX_LEN + MAX_CHUNK_PAYLOAD + TAG_LEN];
        for _ in 0..chunks {
            chunk[ChunkSealer::PREFIX_LEN..ChunkSealer::PREFIX_LEN + MAX_CHUNK_PAYLOAD].fill(0);
            sealer.seal(&mut chunk).unwrap();
            wire.extend_from_slice(&chunk);
        }
        let (fixed, rest) = wire.split_at_mut(request_fixed_len(psk.method()));
        let head = RequestHead::open(&psk, fixed, unix_time()).unwrap();
        let (variable, stream) = rest.split_at_mut(head.variable_chunk_len());
        let (_, mut reader) = head.open_variable(variable).unwrap();

        let (conn, stats, activity) = (test_conn(), Stats::default(), Cell::new(Instant::now()));
        let mut upstream = ReadAhead::new();
        let mut from = std::io::Cursor::new(stream.to_vec());
        let mut to = tokio::io::sink();
        let pump = pump_up(
            &stats,
            &conn,
            &mut upstream,
            &mut reader,
            &mut from,
            &mut to,
            &activity,
        );
        let largest = largest_run(&conn, pump);
        assert_eq!(conn.up.get(), (chunks * MAX_CHUNK_PAYLOAD) as u64);
        assert!(largest < SLICE_BOUND, "{largest} bytes without yielding");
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
            drop(entry(1));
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
