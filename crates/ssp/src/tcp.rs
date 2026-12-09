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
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream,
        tcp::{ReadHalf, WriteHalf},
    },
    sync::Notify,
    task::AbortHandle,
    time::{Instant, sleep, sleep_until, timeout_at},
};
use tracing::{debug, warn};

use ssp_route::{MAX_STREAM_SNIFF, Network, RejectMethod, Sniff, StreamProgress, sniff_stream};

use crate::{
    config::TcpConfig,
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
    "ReadAhead::fill needs room for the largest chunk"
);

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
        let live = server.live();
        let stats = &server.stats;
        stats.tcp_accepted.set(stats.tcp_accepted.get() + 1);
        // Until it authenticates, however the connection ends it ends with RST
        // (SIP022 3.1.4, strategy 1); `serve` clears this after the handshake.
        let _ = ssp_net::set_linger_zero(&stream);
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
        if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
            debug!(error = %e, "socket options on accepted connection");
        }
        // Counted here, not in the task: a backlog drained in one go would
        // otherwise see none of its own connections.
        let open = OpenGuard::new(Rc::clone(&server));
        let key = server.tcp_pending.reserve();
        let conn = Rc::new(TcpConn::new(peer));
        let task = tokio::task::spawn_local({
            let server = Rc::clone(&server);
            let conn = Rc::clone(&conn);
            async move {
                let _open = open;
                serve(&server, live, &conn, stream, peer, key).await;
            }
        });
        server.tcp_pending.insert(key, task.abort_handle());
        let _ = conn.task.set(task.abort_handle());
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
    upstream: ReadAhead,
    initial_payload: Range<usize>,
    reader: ChunkReader,
    request_salt: Salt,
}

async fn serve(
    server: &Server,
    live: Rc<Live>,
    conn: &Rc<TcpConn>,
    mut stream: TcpStream,
    peer: SocketAddr,
    pending_key: u64,
) {
    let accepted_at = Instant::now();
    let id = server.next_id();
    let reject_hold = live.config.tcp.reject_hold.get();
    let pending = PendingEntry {
        pending: &server.tcp_pending,
        key: pending_key,
    };
    match handshake(server, &live, &mut stream).await {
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
            let _listed = server.conns.add(id, weak);
            let mut record = Record {
                id,
                conn,
                decided: None,
                remote: None,
                connect: None,
                end: End::Aborted,
            };
            record.end = relay(server, live, conn, stream, peer, accepted, &mut record)
                .await
                .unwrap_or_else(End::Error);
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(reason)) => {
            pending.held();
            server.stats.tcp_rejected.add(reason);
            debug!(id, peer = %unmap(peer), reason = reason.name(), "tcp rejected");
            drop(live);
            hold(stream, accepted_at + reject_hold).await;
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST.
async fn hold(mut stream: TcpStream, until: Instant) {
    // Already set for an unauthenticated connection; not for a rule's drop.
    let _ = ssp_net::set_linger_zero(&stream);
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

    let mut upstream = ReadAhead::new();
    let need = head.variable_chunk_len();
    match timeout_at(deadline, upstream.fill(stream, need)).await {
        Err(_) => return Err(Failure::Reject(Reject::Timeout)),
        Ok(Err(_) | Ok(false)) => return Err(Failure::Reject(Reject::Malformed)),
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

async fn connect(server: &Server, live: &Live, plan: &Plan) -> io::Result<TcpStream> {
    let tcp = &live.config.tcp;
    let block_private = live.config.route.block_private;
    let fallback_delay = plan.fallback_delay.unwrap_or(tcp.fallback_delay.get());
    let stream = match (&plan.target, &plan.resolved) {
        (Target::Ip(addr), _) => {
            if block_private && route::is_forbidden(addr.ip()) {
                return Err(LookupError::Forbidden.into());
            }
            dial::connect_one(*addr, tcp.connect_timeout.get()).await?
        }
        (Target::Domain(_, port), Some(addrs)) => {
            let addrs = route::guard(block_private, addrs.clone())?;
            dial::dial_addrs(
                Some(&server.dial_history),
                &addrs,
                *port,
                plan.strategy,
                fallback_delay,
                tcp.connect_timeout.get(),
            )
            .await?
        }
        (Target::Domain(host, port), None) => {
            dial::dial_name(
                &live.resolver,
                Some(&server.dial_history),
                host,
                *port,
                plan.strategy,
                fallback_delay,
                tcp.connect_timeout.get(),
                block_private,
            )
            .await?
        }
    };
    Ok(stream)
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
            target = conn.target().map(display),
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

/// Holds the configuration generation only until the relay starts, so a
/// long connection does not keep replaced rules in memory.
async fn relay(
    server: &Server,
    live: Rc<Live>,
    conn: &TcpConn,
    mut client: TcpStream,
    peer: SocketAddr,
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
    let mut sniffing = Peek {
        upstream: &mut upstream,
        reader: &mut reader,
        client: &mut client,
        initial: initial_payload.clone(),
        peeked: None,
        exhausted: false,
        scanned: 0,
    };
    let sniff = async |s: &Sniff| sniffing.sniff(s).await;
    let (verdict, decided) = route::decide(&live, Network::Tcp, peer, &target, sniff, None)
        .await?
        .split();
    record.decided = Some(decided);
    let peeked = sniffing.peeked;
    let plan = match verdict {
        Verdict::Direct(plan) => plan,
        Verdict::Block => return Ok(End::Rule),
        Verdict::Reject(RejectMethod::Default) => {
            let _ = ssp_net::set_linger_zero(&client);
            return Ok(End::Rule);
        }
        Verdict::Reject(RejectMethod::Drop) => {
            let until = Instant::now() + live.config.tcp.reject_hold.get();
            drop(live);
            hold(client, until).await;
            return Ok(End::Rule);
        }
        Verdict::Unresolved(e) => return Ok(End::Dial(e.into())),
    };
    let dialing = Instant::now();
    let connected = connect(server, &live, &plan).await;
    record.connect = Some(dialing.elapsed());
    let mut remote = match connected {
        Ok(remote) => remote,
        Err(e) => return Ok(End::Dial(e)),
    };
    record.remote = remote.peer_addr().ok().map(unmap);
    ssp_net::configure_tcp(&remote, &live.tcp_options)?;
    let first = peeked.as_deref().unwrap_or(&upstream.buf[initial_payload]);
    if !first.is_empty() {
        remote.write_all(first).await?;
        add(&server.stats.bytes_up, first.len());
        add(&conn.up, first.len());
    }
    let psk = &live.config.psk;
    let mut sealer = ResponseSealer::new(psk, server.random_salt(psk.method())?, request_salt);
    let mut down_buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
    let tcp = live.config.tcp.clone();
    drop(live);

    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let activity = Cell::new(Instant::now());
    let half_closed = Notify::new();
    let up = async {
        pump_up(
            server,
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
            server,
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
    server: &Server,
    conn: &TcpConn,
    upstream: &mut ReadAhead,
    reader: &mut ChunkReader,
    from: &mut ReadHalf<'_>,
    to: &mut WriteHalf<'_>,
    activity: &Cell<Instant>,
) -> io::Result<()> {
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
                add(&server.stats.bytes_up, payload.len());
                add(&conn.up, payload.len());
                activity.set(Instant::now());
            }
        }
    }
}

async fn pump_down(
    server: &Server,
    conn: &TcpConn,
    sealer: &mut ResponseSealer,
    buf: &mut [u8],
    from: &mut ReadHalf<'_>,
    to: &mut WriteHalf<'_>,
    activity: &Cell<Instant>,
) -> io::Result<()> {
    loop {
        let prefix = sealer.prefix_len();
        let n = from
            .read(&mut buf[prefix..prefix + MAX_CHUNK_PAYLOAD])
            .await?;
        if n == 0 {
            return to.shutdown().await;
        }
        let frame = &mut buf[..prefix + n + TAG_LEN];
        sealer.seal(frame, now()).map_err(invalid)?;
        to.write_all(frame).await?;
        add(&server.stats.bytes_down, n);
        add(&conn.down, n);
        activity.set(Instant::now());
    }
}

/// What `sniff` rules see of the client's stream: the payload that came with
/// the request header (most clients send some), and further chunks read only
/// while a sniffer needs them. Everything read goes upstream first.
struct Peek<'a> {
    upstream: &'a mut ReadAhead,
    reader: &'a mut ChunkReader,
    client: &'a mut TcpStream,
    /// The request header's payload, in `upstream`.
    initial: Range<usize>,
    /// Everything sniffed, once more than the header's payload was needed.
    peeked: Option<Vec<u8>>,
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
            let data = self
                .peeked
                .as_deref()
                .unwrap_or(&self.upstream.buf[self.initial.clone()]);
            // A protocol already recognized stands if nothing more comes.
            let settled = match sniff_stream(data, &rule.sniffers) {
                StreamProgress::Done(protocol, host) => return Ok(Some((protocol, host))),
                StreamProgress::Unknown => return Ok(None),
                StreamProgress::NeedMore(seen) => seen.map(|protocol| (protocol, None)),
            };
            self.scanned += data.len();
            if self.exhausted || self.scanned >= MAX_SNIFF_SCAN {
                self.exhausted = true;
                return Ok(settled);
            }
            // Copied out before reading on: a read may move the buffer.
            let peeked = self
                .peeked
                .get_or_insert_with(|| self.upstream.buf[self.initial.clone()].to_vec());
            if !next_payload(self.upstream, self.reader, self.client, deadline, peeked).await? {
                self.exhausted = true;
                return Ok(settled);
            }
        }
    }
}

/// Appends the client's next payload chunk to `out`. `Ok(false)`: none
/// came before `deadline`, or the client closed. Chunk state carries over,
/// so relaying resumes exactly where this stopped.
async fn next_payload(
    upstream: &mut ReadAhead,
    reader: &mut ChunkReader,
    from: &mut TcpStream,
    deadline: Instant,
    out: &mut Vec<u8>,
) -> io::Result<bool> {
    loop {
        let need = reader.needed();
        match timeout_at(deadline, upstream.fill(from, need)).await {
            Err(_) | Ok(Ok(false)) => return Ok(false),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(true)) => {}
        }
        let chunk = upstream.take(need);
        if let Chunk::Payload(payload) = reader.open(&mut upstream.buf[chunk]).map_err(invalid)? {
            out.extend_from_slice(payload);
            return Ok(true);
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
