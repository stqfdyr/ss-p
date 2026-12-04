//! TCP: handshake, rejection, and the relay.

use std::{
    cell::Cell,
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
    time::{Instant, sleep, sleep_until, timeout_at},
};
use tracing::{debug, warn};

use ssp_route::{Network, RejectMethod, Sniff};

use crate::{
    config::TcpConfig,
    conns::TcpConn,
    dial,
    dns::LookupError,
    route::{self, Plan, Verdict},
    server::{Live, Server, now},
    stats::{Reject, add},
    target::Target,
};

/// Read-ahead capacity: one maximum chunk, the next length chunk, and slack
/// so a read can pull several small chunks at once.
const READ_AHEAD: usize = MAX_CHUNK_PAYLOAD + TAG_LEN + LENGTH_CHUNK_LEN + 16 * 1024;
/// Without an idle timeout the watchdog still wakes this often to notice a half-close.
const WATCHDOG_TICK: Duration = Duration::from_secs(30);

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
        if stats.tcp_open.get() >= live.config.limits.max_connections {
            stats.tcp_rejected.add(Reject::Limit);
            let _ = ssp_net::set_linger_zero(&stream);
            continue;
        }
        if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
            debug!(error = %e, "socket options on accepted connection");
        }
        let conn = Rc::new(TcpConn::new(peer));
        let task = tokio::task::spawn_local({
            let server = Rc::clone(&server);
            let conn = Rc::clone(&conn);
            async move {
                let _open = OpenGuard::new(&server);
                serve(&server, live, &conn, stream, peer).await;
            }
        });
        let _ = conn.task.set(task.abort_handle());
    }
}

/// Counts a connection as open for its whole life, handshake and hold included.
struct OpenGuard<'a>(&'a Server);

impl<'a> OpenGuard<'a> {
    fn new(server: &'a Server) -> Self {
        let open = &server.stats.tcp_open;
        open.set(open.get() + 1);
        Self(server)
    }
}

impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        let open = &self.0.stats.tcp_open;
        open.set(open.get() - 1);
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
) {
    let accepted_at = Instant::now();
    let id = server.next_id();
    let reject_hold = live.config.tcp.reject_hold.get();
    match handshake(server, &live, &mut stream).await {
        Ok(accepted) => {
            debug!("[{id}] {peer} -> {}", accepted.target);
            conn.set_target(accepted.target.clone());
            let weak: Weak<TcpConn> = Rc::downgrade(conn);
            let _listed = server.conns.add(id, weak);
            match relay(server, live, conn, stream, peer, accepted).await {
                Ok(()) => debug!("[{id}] closed after {:?}", accepted_at.elapsed()),
                Err(e) => debug!("[{id}] closed after {:?}: {e}", accepted_at.elapsed()),
            }
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(reason)) => {
            server.stats.tcp_rejected.add(reason);
            debug!("[{id}] {peer} rejected: {}", reason.name());
            drop(live);
            hold(stream, accepted_at + reject_hold).await;
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST.
async fn hold(mut stream: TcpStream, until: Instant) {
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

async fn connect(live: &Live, plan: &Plan) -> io::Result<TcpStream> {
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
    ssp_net::configure_tcp(&stream, &live.tcp_options)?;
    Ok(stream)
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
) -> io::Result<()> {
    let Accepted {
        target,
        mut upstream,
        initial_payload,
        mut reader,
        request_salt,
    } = accepted;
    // Sniff rules need data; most clients send it with the request header.
    let mut early = None;
    if initial_payload.is_empty()
        && let Some(limit) = live.router().sniff_timeout(route::SNIFF_TIMEOUT)
    {
        early = first_payload(
            &mut upstream,
            &mut reader,
            &mut client,
            Instant::now() + limit,
        )
        .await?;
    }
    let payload = if initial_payload.is_empty() {
        early.as_deref()
    } else {
        Some(&upstream.buf[initial_payload.clone()])
    };
    let sniff =
        async |s: &Sniff| payload.and_then(|b| ssp_route::sniff(Network::Tcp, b, &s.sniffers));
    let plan = match route::decide(&live, Network::Tcp, peer, &target, sniff, None).await {
        Verdict::Direct(plan) => plan,
        Verdict::Block => return Ok(()),
        Verdict::Reject(RejectMethod::Default) => {
            let _ = ssp_net::set_linger_zero(&client);
            return Ok(());
        }
        Verdict::Reject(RejectMethod::Drop) => {
            let until = Instant::now() + live.config.tcp.reject_hold.get();
            drop(live);
            hold(client, until).await;
            return Ok(());
        }
        Verdict::Unresolved(e) => return Err(e.into()),
    };
    let mut remote = connect(&live, &plan).await?;
    let first = early.as_deref().unwrap_or(&upstream.buf[initial_payload]);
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
    let half_closed = Cell::new(false);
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
        half_closed.set(true);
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
        half_closed.set(true);
        io::Result::Ok(())
    };
    tokio::select! {
        result = async { tokio::try_join!(up, down) } => result.map(|_| ()),
        () = watchdog(&tcp, &activity, &half_closed) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "idle"))
        }
    }
}

/// Resolves when the connection has been idle too long.
async fn watchdog(tcp: &TcpConfig, activity: &Cell<Instant>, half_closed: &Cell<bool>) {
    loop {
        let limit = if half_closed.get() {
            tcp.half_close_timeout.nonzero()
        } else {
            tcp.idle_timeout.nonzero()
        };
        match limit {
            Some(limit) => {
                let expires = activity.get() + limit;
                if Instant::now() >= expires {
                    return;
                }
                sleep_until(expires.min(Instant::now() + WATCHDOG_TICK)).await;
            }
            None => sleep(WATCHDOG_TICK).await,
        }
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

/// Reads the first payload chunk for sniffing, giving up at `deadline`.
/// Chunk state carries over, so relaying resumes exactly where this stopped.
async fn first_payload(
    upstream: &mut ReadAhead,
    reader: &mut ChunkReader,
    from: &mut TcpStream,
    deadline: Instant,
) -> io::Result<Option<Vec<u8>>> {
    loop {
        let need = reader.needed();
        match timeout_at(deadline, upstream.fill(from, need)).await {
            Err(_) | Ok(Ok(false)) => return Ok(None),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(true)) => {}
        }
        let chunk = upstream.take(need);
        if let Chunk::Payload(payload) = reader.open(&mut upstream.buf[chunk]).map_err(invalid)? {
            return Ok(Some(payload.to_vec()));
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
