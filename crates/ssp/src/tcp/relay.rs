//! The relay of an authenticated connection: dialing its target, then moving
//! chunks both ways until both directions end or the connection idles out.

use std::{
    cell::{Cell, RefCell},
    io,
    net::SocketAddr,
    ops::Range,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};

use ss2022::{
    Salt, TAG_LEN,
    tcp::{
        Chunk, ChunkReader, LENGTH_CHUNK_LEN, MAX_CHUNK_PAYLOAD, ResponseSealer, response_fixed_len,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, tcp::WriteHalf},
    sync::Notify,
    time::{Instant, sleep, sleep_until},
};
use tracing::debug;

use super::{
    Relay,
    conn::{End, Record, TcpConn},
};
use crate::{
    config::TcpConfig,
    dial,
    dns::LookupError,
    outbound, random,
    state::Live,
    stats::{Stats, add},
    target::{Target, unmap},
    time::unix_time,
};

/// Read-ahead capacity: one maximum chunk, the next length chunk, and slack
/// so a read can pull several small chunks at once.
const READ_AHEAD: usize = MAX_CHUNK_PAYLOAD + TAG_LEN + LENGTH_CHUNK_LEN + 16 * 1024;
const _: () = assert!(
    READ_AHEAD >= MAX_CHUNK_PAYLOAD + TAG_LEN,
    "ReadAhead::fill needs room for the largest chunk"
);

/// Bytes one relay direction moves before it yields, those of an upload
/// counted as the client sends them, encrypted: one full chunk. The
/// runtime is single-threaded, and tokio's per-task budget (128 ready
/// operations, some 4 MiB of relaying) would let a download whose sockets stay
/// ready hold up every other connection for milliseconds. The check follows
/// each write, so a direction moves under two slices between yields.
const RELAY_SLICE: usize = MAX_CHUNK_PAYLOAD;

/// How often the idle clock asks what the peers have acknowledged. The send
/// buffer grows to megabytes, and the kernel reports room only once a third of
/// it is free: a slow reader takes minutes over that, or over what is left once
/// all is written, and must not pass for an idle one. One so slow that its own
/// kernel announces no room for as long as the limit still does.
const PROGRESS_CHECK: Duration = Duration::from_secs(1);

/// How many times the idle limit a peer gets that has data on its way, which the
/// end of the relay may drop: with a reset, at once or in answer to what the
/// peer sends later. One that reads little at a time out of a full buffer lets
/// the kernel announce no room for minutes, and until then looks like one that
/// does not read. One that vanished does too, and is kept as long: by default
/// still less than the quarter of an hour the kernel takes to give it up.
const PATIENCE: u32 = 10;

/// How often a relay cut short asks whether all it wrote has arrived, less and
/// less while nothing changes.
const DELIVERY_CHECK: Duration = Duration::from_millis(50);

/// An authenticated request, besides its target.
pub(super) struct Accepted {
    pub(super) upload: Upload,
    pub(super) request_salt: Salt,
}

/// What the client sends the destination.
pub(super) struct Upload {
    pub(super) ahead: ReadAhead,
    /// Where `ahead` holds the payload that came inside the request header.
    pub(super) initial_payload: Range<usize>,
    pub(super) reader: ChunkReader,
}

/// Holds the configuration generation only until the relay starts, so a
/// long connection does not keep a replaced one alive.
pub(super) async fn relay(
    shared: &Rc<Relay>,
    live: Rc<Live>,
    mut client: TcpStream,
    target: &Target,
    accepted: Accepted,
    record: &mut Record<'_>,
) -> io::Result<End> {
    let Accepted {
        upload,
        request_salt,
    } = accepted;
    let state = &shared.state;
    let dialing = Instant::now();
    let connected = connect(shared, &live, target).await;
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
    // Until the upload finishes, however the relay ends the destination sees
    // RST: a FIN would pass off what it got as the whole. The client's socket
    // has been set so since it was accepted, for the download.
    let _ = ssp_net::set_linger_zero(&remote);
    let flow = Flow::new(&state.stats, record.conn);
    let psk = &live.config.psk;
    let mut sealer = ResponseSealer::new(psk, random::salt(psk.method())?, request_salt);
    let mut down_buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
    let tcp = live.config.tcp.clone();
    drop(live);

    let (mut client_read, client_write) = client.split();
    let (mut remote_read, remote_write) = remote.split();
    let [to_client, to_remote] = [client_write, remote_write].map(Outlet::new);
    let held = || [&to_client, &to_remote].map(Outlet::held);
    let up = async {
        pump_up(&flow, upload, &mut client_read, &to_remote).await?;
        to_remote.finish()
    };
    let down = async {
        pump_down(
            &flow,
            &mut sealer,
            &mut down_buf,
            &mut remote_read,
            &to_client,
        )
        .await?;
        to_client.finish()
    };
    let ended = tokio::select! {
        result = async { tokio::try_join!(up, down) } => result.map(|_| End::Eof),
        () = flow.idle(&tcp, held) => Ok(End::Idle),
    };
    // An idle one has nothing on its way that still moves.
    if let Err(e) = &ended {
        debug!(id = record.conn.id, error = %e, "tcp cut short");
        flow.deliver(&tcp, held, [client_read, remote_read]).await;
    }
    ended
}

/// What the two directions of a relay share: the counters, and the clock
/// that ends it when idle.
struct Flow<'a> {
    stats: &'a Stats,
    conn: &'a TcpConn,
    /// When bytes last came from the client or moved on, in the kernel's hands
    /// too, or a direction finished.
    activity: Cell<Instant>,
    /// Told of each write, which the kernel may take a while to deliver.
    wrote: Notify,
    half_closed: Notify,
}

impl<'a> Flow<'a> {
    fn new(stats: &'a Stats, conn: &'a TcpConn) -> Self {
        Self {
            stats,
            conn,
            activity: Cell::new(Instant::now()),
            wrote: Notify::new(),
            half_closed: Notify::new(),
        }
    }

    /// Part of a chunk came from the client: one can take longer than the limit.
    fn received(&self) {
        self.activity.set(Instant::now());
    }

    /// `n` bytes went to the destination.
    fn up(&self, n: usize) {
        add(&self.stats.bytes_up, n);
        add(&self.conn.up, n);
        self.written();
    }

    /// `n` bytes went to the client.
    fn down(&self, n: usize) {
        add(&self.stats.bytes_down, n);
        add(&self.conn.down, n);
        self.written();
    }

    fn written(&self) {
        self.activity.set(Instant::now());
        self.wrote.notify_one();
    }

    /// The end of one direction starts the half-close clock.
    fn finished(&self) {
        self.activity.set(Instant::now());
        self.half_closed.notify_one();
    }

    /// Waits until the peers have acknowledged all that was written to them, as
    /// long as they keep at it. This has a limit even where the configuration
    /// sets none. A system may still drop on a reset what it acknowledged and
    /// the application has yet to read (RFC 9293 3.10.7.4); nothing tells.
    ///
    /// What comes `from` them meanwhile is dropped: a peer may not read before it
    /// has sent all it has.
    async fn deliver(
        &self,
        tcp: &TcpConfig,
        held: impl Fn() -> [usize; 2],
        from: [impl AsyncRead + Unpin; 2],
    ) {
        self.activity.set(Instant::now());
        let delivered = async {
            let mut check = DELIVERY_CHECK;
            let mut before = held();
            while before != [0; 2] {
                sleep(check).await;
                let after = held();
                check = if after == before {
                    PROGRESS_CHECK.min(check * 2)
                } else {
                    DELIVERY_CHECK
                };
                before = after;
            }
        };
        let limit = half_closed_limit(tcp).or_else(|| half_closed_limit(&TcpConfig::default()));
        let [client, remote] = from.map(discard);
        tokio::select! {
            () = delivered => {}
            () = self.expiry(limit, &held) => {}
            () = async { tokio::join!(client, remote, std::future::pending()).2 } => {}
        }
    }

    /// Resolves when the connection has been idle too long: `idle_timeout`
    /// while both directions are open; [`half_closed_limit`] from the moment
    /// one ends.
    async fn idle(&self, tcp: &TcpConfig, held: impl Fn() -> [usize; 2]) {
        tokio::select! {
            () = self.expiry(tcp.idle_timeout.nonzero(), &held) => return,
            () = self.half_closed.notified() => {}
        }
        self.expiry(half_closed_limit(tcp), &held).await;
    }

    /// Resolves once `limit` has passed without activity, or [`PATIENCE`]
    /// times that with data on its way; never without a limit. Any change in
    /// what the kernel holds for the peers is activity. A write that never ends,
    /// with nothing on its way before it, gets one `limit` more.
    async fn expiry(&self, limit: Option<Duration>, held: &impl Fn() -> [usize; 2]) {
        let Some(limit) = limit else {
            return std::future::pending().await;
        };
        let mut before = held();
        loop {
            let now = Instant::now();
            // With nothing on its way there is nothing to look at until a write,
            // so a quiet connection costs nothing.
            let quiet = before == [0; 2];
            let (patience, next) = if quiet {
                (1, limit)
            } else {
                (PATIENCE, PROGRESS_CHECK.min(limit / 2))
            };
            let expires = self.activity.get() + limit * patience;
            if now >= expires {
                return;
            }
            tokio::select! {
                () = sleep_until(expires.min(now + next)) => {}
                () = self.wrote.notified(), if quiet => {}
            }
            let after = held();
            if after != before {
                self.activity.set(Instant::now());
            }
            before = after;
        }
    }
}

/// How long a connection of which one direction has ended may be idle: the
/// general limit still applies, whichever is shorter.
fn half_closed_limit(tcp: &TcpConfig) -> Option<Duration> {
    [tcp.half_close_timeout.nonzero(), tcp.idle_timeout.nonzero()]
        .into_iter()
        .flatten()
        .min()
}

/// The writing half of a socket, shared by the relay direction that writes to
/// it and the idle clock.
struct Outlet<'a>(RefCell<WriteHalf<'a>>);

impl<'a> Outlet<'a> {
    fn new(half: WriteHalf<'a>) -> Self {
        Self(RefCell::new(half))
    }

    /// All has been written: closing the socket lets the kernel deliver it.
    fn finish(&self) -> io::Result<()> {
        ssp_net::clear_linger(self.0.borrow().as_ref())
    }

    /// Bytes written that the peer has yet to acknowledge; none for one that is
    /// gone.
    fn held(&self) -> usize {
        ssp_net::unacknowledged(self.0.borrow().as_ref()).unwrap_or(0)
    }
}

impl AsyncWrite for &Outlet<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.borrow_mut()).poll_shutdown(cx)
    }
}

async fn pump_up(
    flow: &Flow<'_>,
    upload: Upload,
    from: &mut (impl AsyncRead + Unpin),
    mut to: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let Upload {
        mut ahead,
        initial_payload,
        mut reader,
    } = upload;
    let mut slice = Slice::default();
    let first = &ahead.buf[initial_payload];
    if !first.is_empty() {
        to.write_all(first).await?;
        flow.up(first.len());
        slice.relayed(first.len()).await;
    }
    loop {
        let need = reader.needed();
        if !ahead.fill(from, need, || flow.received()).await? {
            if !reader.at_boundary() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            to.shutdown().await?;
            flow.finished();
            return Ok(());
        }
        let chunk = ahead.take(need);
        match reader.open(&mut ahead.buf[chunk]).map_err(invalid)? {
            Chunk::Length(_) => {}
            Chunk::Payload(payload) => {
                to.write_all(payload).await?;
                flow.up(payload.len());
            }
        }
        // As read, not the payload alone: chunks may have none, and opening
        // them takes time too.
        slice.relayed(need).await;
    }
}

async fn pump_down(
    flow: &Flow<'_>,
    sealer: &mut ResponseSealer,
    buf: &mut [u8],
    from: &mut (impl AsyncRead + Unpin),
    mut to: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut slice = Slice::default();
    loop {
        let prefix = sealer.prefix_len();
        let n = from
            .read(&mut buf[prefix..prefix + MAX_CHUNK_PAYLOAD])
            .await?;
        if n == 0 {
            to.shutdown().await?;
            flow.finished();
            return Ok(());
        }
        let frame = &mut buf[..prefix + n + TAG_LEN];
        sealer.seal(frame, unix_time()).map_err(invalid)?;
        to.write_all(frame).await?;
        flow.down(n);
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

/// Reads all there is and drops it.
async fn discard(mut from: impl AsyncRead + Unpin) {
    let _ = tokio::io::copy(&mut from, &mut tokio::io::sink()).await;
}

fn invalid(e: ss2022::ProtocolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Buffered reads of the request stream: one read can bring in several chunks.
pub(super) struct ReadAhead {
    pub(super) buf: Box<[u8]>,
    start: usize,
    end: usize,
}

impl ReadAhead {
    pub(super) fn new() -> Self {
        Self {
            buf: vec![0u8; READ_AHEAD].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    pub(super) const fn buffered(&self) -> usize {
        self.end - self.start
    }

    /// Buffers at least `n` bytes, calling `progress` whenever some arrive.
    /// `Ok(false)` means EOF with nothing buffered; EOF with a partial chunk
    /// buffered is an error.
    pub(super) async fn fill(
        &mut self,
        from: &mut (impl AsyncRead + Unpin),
        n: usize,
        progress: impl Fn(),
    ) -> io::Result<bool> {
        if self.buffered() >= n {
            return Ok(true);
        }
        if self.start + n > self.buf.len() {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        while self.buffered() < n {
            let read = from.read(&mut self.buf[self.end..]).await?;
            if read == 0 {
                return if self.buffered() == 0 {
                    Ok(false)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
            self.end += read;
            progress();
        }
        Ok(true)
    }

    /// Consumes `n` buffered bytes and returns where they are. They stay
    /// valid until the next `fill`.
    pub(super) fn take(&mut self, n: usize) -> Range<usize> {
        let range = self.start..self.start + n;
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        range
    }
}

/// Connects to the target: an address as it is, a domain by Happy
/// Eyeballs over the families `dns.strategy` allows. Each attempt is bounded by
/// `tcp.connect_timeout`.
async fn connect(shared: &Rc<Relay>, live: &Live, target: &Target) -> io::Result<TcpStream> {
    let limit = live.config.tcp.connect_timeout.get();
    match target {
        Target::Ip(addr) => {
            if live.config.outbound.block_private && outbound::is_forbidden(addr.ip()) {
                return Err(LookupError::Forbidden.into());
            }
            let begun = attempt(Rc::clone(shared), *addr, limit).await;
            begun
                .map_err(|e| {
                    let failure = dial::Failure::before_syn(*addr, e);
                    dial::reason(vec![failure], LookupError::NotFound)
                })?
                .await
        }
        Target::Domain(host, port) => {
            let open = Rc::default();
            let begin = |addr| {
                let counted = Attempt::new(&open, &shared.state.stats.tcp_more_attempts);
                shared.spare_files(0);
                let attempt = attempt(Rc::clone(shared), addr, limit);
                async move {
                    let connecting = attempt.await?;
                    Ok(async move {
                        let connected = connecting.await;
                        drop(counted);
                        connected
                    })
                }
            };
            dial::dial_name(&live.resolver, &live.config, host, *port, begin).await
        }
    }
}

/// Begins to connect to `addr` ([`dial::begin`]), a second time where descriptors
/// ran out and a connection that has not authenticated makes way.
pub(super) async fn attempt(
    shared: Rc<Relay>,
    addr: SocketAddr,
    limit: Duration,
) -> io::Result<impl Future<Output = io::Result<TcpStream>>> {
    match dial::begin(addr, limit).await {
        Err(e) if ssp_net::out_of_sockets(&e) && shared.make_room() => {
            // Its descriptor is free once its task has run.
            tokio::task::yield_now().await;
            dial::begin(addr, limit).await
        }
        begun => begun,
    }
}

/// One of a connection's attempts to reach its destination, while it is open.
struct Attempt {
    /// The connection's.
    open: Rc<Cell<usize>>,
    /// Every connection's but one each.
    more: Rc<Cell<usize>>,
}

impl Attempt {
    fn new(open: &Rc<Cell<usize>>, more: &Rc<Cell<usize>>) -> Self {
        if open.get() > 0 {
            more.set(more.get() + 1);
        }
        open.set(open.get() + 1);
        Self {
            open: Rc::clone(open),
            more: Rc::clone(more),
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.open.set(self.open.get() - 1);
        if self.open.get() > 0 {
            self.more.set(self.more.get() - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use ss2022::{
        Address, Method, Psk,
        client::RequestSealer,
        tcp::{ChunkSealer, RequestHead, request_fixed_len},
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
                    assert!(
                        ahead.fill(&mut from, n, || ()).await.unwrap(),
                        "step {step}"
                    );
                    let range = ahead.take(n);
                    assert_eq!(&ahead.buf[range], &data[offset..offset + n], "step {step}");
                    offset += n;
                }
                assert!(!ahead.fill(&mut from, 1, || ()).await.unwrap());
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
            let end = ahead.fill(&mut from, 18, || ()).await.unwrap_err();
            assert_eq!(end.kind(), io::ErrorKind::UnexpectedEof);
        });
    }

    /// Runs `pump` to its end beside a task that yields in a loop and calls
    /// `turn` each time it runs, the last one after the end.
    fn beside(pump: impl Future<Output = io::Result<()>>, mut turn: impl FnMut() + 'static) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let done = Rc::new(Cell::new(false));
            let watcher = tokio::task::spawn_local({
                let done = Rc::clone(&done);
                async move {
                    loop {
                        turn();
                        if done.get() {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                }
            });
            pump.await.unwrap();
            done.set(true);
            watcher.await.unwrap();
        });
    }

    /// Runs `pump` to its end; returns the most bytes `conn` relayed between
    /// two turns of another task.
    fn largest_run(conn: &Rc<TcpConn>, pump: impl Future<Output = io::Result<()>>) -> u64 {
        let largest = Rc::new(Cell::new(0));
        beside(pump, {
            let (conn, largest) = (Rc::clone(conn), Rc::clone(&largest));
            let mut last = 0;
            move || {
                let relayed = conn.up.get() + conn.down.get();
                largest.set(largest.get().max(relayed - last));
                last = relayed;
            }
        });
        largest.get()
    }

    fn test_conn() -> Rc<TcpConn> {
        Rc::new(TcpConn::new(1, SocketAddr::from(([127, 0, 0, 1], 1))))
    }

    #[test]
    fn attempts_beside_one_are_counted_whichever_ends_first() {
        let (open, more) = (Rc::default(), Rc::default());
        let other = Attempt::new(&Rc::default(), &more);
        let [first, second, third] = [(); 3].map(|()| Attempt::new(&open, &more));
        assert_eq!(more.get(), 2);
        drop(first);
        assert_eq!(more.get(), 1);
        drop(third);
        assert_eq!(more.get(), 0);
        drop((second, other));
        assert_eq!((open.get(), more.get()), (0, 0));
    }

    #[test]
    fn a_quiet_connection_is_looked_at_only_when_it_may_expire() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let tcp = TcpConfig {
            idle_timeout: "300s".parse().unwrap(),
            ..TcpConfig::default()
        };
        let (conn, stats) = (test_conn(), Stats::default());
        let looks = Cell::new(0);
        runtime.block_on(async {
            let started = Instant::now();
            let flow = Flow::new(&stats, &conn);
            flow.idle(&tcp, || {
                looks.set(looks.get() + 1);
                [0; 2]
            })
            .await;
            assert_eq!(started.elapsed(), Duration::from_secs(300));
        });
        assert!(looks.get() <= 2, "{} times", looks.get());
    }

    /// What was written while the clock slept drains before it would look again.
    #[test]
    fn the_limit_runs_from_when_the_last_byte_was_taken() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let tcp = TcpConfig {
            idle_timeout: "60s".parse().unwrap(),
            ..TcpConfig::default()
        };
        let (conn, stats) = (test_conn(), Stats::default());
        runtime.block_on(async {
            let started = Instant::now();
            let flow = Flow::new(&stats, &conn);
            // Written after 10 s, taken steadily until 58 s.
            let held = || match started.elapsed().as_secs() {
                0..10 => [0; 2],
                after => [58_usize.saturating_sub(usize::try_from(after).unwrap()), 0],
            };
            tokio::select! {
                () = flow.idle(&tcp, held) => {}
                () = async {
                    sleep_until(started + Duration::from_secs(10)).await;
                    flow.down(48);
                    std::future::pending::<()>().await;
                } => {}
            }
            assert_eq!(started.elapsed().as_secs(), 118);
        });
    }

    /// How late progress shows adds to the limit, so a short one is looked at
    /// more often.
    #[test]
    fn a_short_limit_is_at_most_half_as_long_again() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let tcp = TcpConfig {
            idle_timeout: "1s".parse().unwrap(),
            ..TcpConfig::default()
        };
        let (conn, stats) = (test_conn(), Stats::default());
        runtime.block_on(async {
            let started = Instant::now();
            let taken = Duration::from_millis(100);
            let held = || [usize::from(started.elapsed() < taken), 0];
            Flow::new(&stats, &conn).idle(&tcp, held).await;
            assert_eq!(started.elapsed().as_millis(), 1500);
        });
    }

    #[test]
    fn a_slow_reader_is_not_idle_and_a_stalled_one_is() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        // When a connection counts as idle whose peer takes the `bytes` that
        // are held for it at `rate` a second.
        let idle_after = |limit: &str, bytes: usize, rate: usize| {
            let tcp = TcpConfig {
                idle_timeout: limit.parse().unwrap(),
                ..TcpConfig::default()
            };
            runtime.block_on(async {
                let (conn, stats) = (test_conn(), Stats::default());
                let since = Instant::now();
                let held = || {
                    let taken = rate * usize::try_from(since.elapsed().as_millis()).unwrap() / 1000;
                    [0, bytes.saturating_sub(taken)]
                };
                Flow::new(&stats, &conn).idle(&tcp, held).await;
                since.elapsed().as_secs()
            })
        };
        assert_eq!(idle_after("3s", 20_000, 1_000), 23);
        // Longer where the end could drop what is held.
        assert_eq!(idle_after("3s", 20_000, 0), 30);
        assert_eq!(idle_after("3s", 0, 0), 3);
        // Shorter than the checks are apart.
        assert_eq!(idle_after("1s", 20_000, 1_000), 21);
        assert_eq!(idle_after("1s", 0, 0), 1);
    }

    /// Always has room, and unlike tokio's own never makes a writer yield.
    struct Roomy;

    impl AsyncWrite for Roomy {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const SLICE_BOUND: u64 = 2 * RELAY_SLICE as u64;

    #[test]
    fn a_download_that_never_waits_lets_other_tasks_run() {
        let psk = Psk::new(Method::Aes128Gcm, &[7; 16]).unwrap();
        let mut sealer = ResponseSealer::new(&psk, Salt::new(&[1; 16]), Salt::new(&[2; 16]));
        let mut buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
        let (conn, stats) = (test_conn(), Stats::default());
        let flow = Flow::new(&stats, &conn);
        let total = 8 << 20;
        let mut from = tokio::io::repeat(0).take(total);
        let pump = pump_down(&flow, &mut sealer, &mut buf, &mut from, tokio::io::sink());
        let largest = largest_run(&conn, pump);
        assert_eq!(conn.down.get(), total);
        assert!(largest < SLICE_BOUND, "{largest} bytes without yielding");
    }

    /// An upload of `chunks` chunks of `len` bytes, the first of them read
    /// already, and the stream the others come from.
    fn upload(chunks: usize, len: usize) -> (Upload, std::io::Cursor<Vec<u8>>) {
        let psk = Psk::new(Method::Aes128Gcm, &[7; 16]).unwrap();
        let target = Address::Ip(SocketAddr::from(([127, 0, 0, 1], 1)));
        let mut wire = Vec::new();
        let mut sealer = RequestSealer::new(&psk, Salt::new(&[3; 16]))
            .seal_head(&target, 0, b"x", unix_time(), &mut wire)
            .unwrap();
        for _ in 1..chunks {
            let mut chunk = vec![0u8; ChunkSealer::PREFIX_LEN + len + TAG_LEN];
            sealer.seal(&mut chunk).unwrap();
            wire.extend_from_slice(&chunk);
        }
        let (fixed, rest) = wire.split_at_mut(request_fixed_len(psk.method()));
        let head = RequestHead::open(&psk, fixed, unix_time()).unwrap();
        let (variable, stream) = rest.split_at_mut(head.variable_chunk_len());
        let (_, reader) = head.open_variable(variable).unwrap();
        let upload = Upload {
            ahead: ReadAhead::new(),
            initial_payload: 0..len,
            reader,
        };
        (upload, std::io::Cursor::new(stream.to_vec()))
    }

    #[test]
    fn an_upload_that_never_waits_lets_other_tasks_run() {
        let chunks = 128;
        let (upload, mut from) = upload(chunks, MAX_CHUNK_PAYLOAD);
        let (conn, stats) = (test_conn(), Stats::default());
        let flow = Flow::new(&stats, &conn);
        let largest = largest_run(&conn, pump_up(&flow, upload, &mut from, tokio::io::sink()));
        assert_eq!(conn.up.get(), (chunks * MAX_CHUNK_PAYLOAD) as u64);
        assert!(largest < SLICE_BOUND, "{largest} bytes without yielding");
    }

    #[test]
    fn an_upload_counts_what_it_reads_not_its_payload_alone() {
        // Writes of its payload would yield in time, but chunks without any
        // are not written.
        let (upload, mut from) = upload(20_000, 1);
        let slices = from.get_ref().len() / RELAY_SLICE;
        let (conn, stats) = (test_conn(), Stats::default());
        let flow = Flow::new(&stats, &conn);
        let turns = Rc::new(Cell::new(0));
        beside(pump_up(&flow, upload, &mut from, Roomy), {
            let turns = Rc::clone(&turns);
            move || turns.set(turns.get() + 1)
        });
        assert!(turns.get() >= slices, "{} turns", turns.get());
    }
}
