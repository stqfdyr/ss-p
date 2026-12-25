//! The relay of an authenticated connection: dialing its target, then moving
//! chunks both ways until both directions end or the connection idles out.

use std::{cell::Cell, io, ops::Range, rc::Rc, time::Duration};

use ss2022::{
    Salt, TAG_LEN,
    tcp::{
        Chunk, ChunkReader, LENGTH_CHUNK_LEN, MAX_CHUNK_PAYLOAD, ResponseSealer, response_fixed_len,
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
    time::{Instant, sleep_until},
};

use super::conn::{End, Record, TcpConn};
use crate::{
    config::TcpConfig,
    dial,
    dns::LookupError,
    outbound, random,
    state::{Live, State},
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

/// Bytes one relay direction moves before it yields: one full chunk. The
/// check follows each write, so a direction moves under two slices between
/// yields; both directions share a task, so a connection busy both ways holds
/// the thread for under four. The runtime is single-threaded, and tokio's per-task
/// budget (128 ready operations, some 4 MiB of relaying) would otherwise let a
/// download whose sockets stay ready hold up every other connection, adding
/// milliseconds to tens of milliseconds to their requests under load.
const RELAY_SLICE: usize = MAX_CHUNK_PAYLOAD;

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
    state: &State,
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
    let dialing = Instant::now();
    let connected = connect(&live, target).await;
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
    // RST: a FIN would pass off what it got as the whole. The cost is what
    // the kernel has yet to send it.
    let _ = ssp_net::set_linger_zero(&remote);
    let flow = Flow::new(&state.stats, record.conn);
    let psk = &live.config.psk;
    let mut sealer = ResponseSealer::new(psk, random::salt(psk.method())?, request_salt);
    let mut down_buf = vec![0u8; response_fixed_len(psk.method()) + MAX_CHUNK_PAYLOAD + TAG_LEN];
    let tcp = live.config.tcp.clone();
    drop(live);

    let (mut client_read, mut client_write) = client.split();
    let (mut remote_read, mut remote_write) = remote.split();
    let up = async {
        pump_up(&flow, upload, &mut client_read, &mut remote_write).await?;
        ssp_net::clear_linger(remote_write.as_ref())
    };
    let down = pump_down(
        &flow,
        &mut sealer,
        &mut down_buf,
        &mut remote_read,
        &mut client_write,
    );
    tokio::select! {
        result = async { tokio::try_join!(up, down) } => result.map(|_| End::Eof),
        () = flow.idle(&tcp) => Ok(End::Idle),
    }
}

/// What the two directions of a relay share: the counters, and the clock
/// that ends it when idle.
struct Flow<'a> {
    stats: &'a Stats,
    conn: &'a TcpConn,
    /// When bytes last moved or a direction finished.
    activity: Cell<Instant>,
    half_closed: Notify,
}

impl<'a> Flow<'a> {
    fn new(stats: &'a Stats, conn: &'a TcpConn) -> Self {
        Self {
            stats,
            conn,
            activity: Cell::new(Instant::now()),
            half_closed: Notify::new(),
        }
    }

    /// `n` bytes went to the destination.
    fn up(&self, n: usize) {
        add(&self.stats.bytes_up, n);
        add(&self.conn.up, n);
        self.activity.set(Instant::now());
    }

    /// `n` bytes went to the client.
    fn down(&self, n: usize) {
        add(&self.stats.bytes_down, n);
        add(&self.conn.down, n);
        self.activity.set(Instant::now());
    }

    /// The end of one direction starts the half-close clock.
    fn finished(&self) {
        self.activity.set(Instant::now());
        self.half_closed.notify_one();
    }

    /// Resolves when the connection has been idle too long: `idle_timeout`
    /// while both directions are open; from the moment one ends, the shorter
    /// of `half_close_timeout` and `idle_timeout`.
    async fn idle(&self, tcp: &TcpConfig) {
        tokio::select! {
            () = self.expiry(tcp.idle_timeout.nonzero()) => return,
            () = self.half_closed.notified() => {}
        }
        // The idle limit still applies after a half-close, whichever is shorter.
        let limit = [tcp.half_close_timeout.nonzero(), tcp.idle_timeout.nonzero()]
            .into_iter()
            .flatten()
            .min();
        self.expiry(limit).await;
    }

    /// Resolves once `limit` has passed without activity; never without a limit.
    async fn expiry(&self, limit: Option<Duration>) {
        let Some(limit) = limit else {
            return std::future::pending().await;
        };
        loop {
            let expires = self.activity.get() + limit;
            if Instant::now() >= expires {
                return;
            }
            sleep_until(expires).await;
        }
    }
}

async fn pump_up(
    flow: &Flow<'_>,
    upload: Upload,
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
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
        if !ahead.fill(from, need).await? {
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
                slice.relayed(payload.len()).await;
            }
        }
    }
}

async fn pump_down(
    flow: &Flow<'_>,
    sealer: &mut ResponseSealer,
    buf: &mut [u8],
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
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

fn invalid(e: ss2022::ProtocolError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Buffered reads of the request stream: one read can bring in several chunks.
pub(super) struct ReadAhead {
    pub(super) buf: Box<[u8]>,
    start: usize,
    pub(super) end: usize,
}

impl ReadAhead {
    pub(super) fn new() -> Self {
        Self {
            buf: vec![0u8; READ_AHEAD].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    /// Buffers at least `n` bytes. `Ok(false)` means EOF with nothing buffered;
    /// EOF with a partial chunk buffered is an error.
    pub(super) async fn fill(
        &mut self,
        from: &mut (impl AsyncRead + Unpin),
        n: usize,
    ) -> io::Result<bool> {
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
/// Eyeballs over the families `dns.strategy` allows.
async fn connect(live: &Live, target: &Target) -> io::Result<TcpStream> {
    match target {
        Target::Ip(addr) => {
            if live.config.outbound.block_private && outbound::is_forbidden(addr.ip()) {
                return Err(LookupError::Forbidden.into());
            }
            dial::connect_one(*addr, live.config.tcp.connect_timeout.get()).await
        }
        Target::Domain(host, port) => {
            dial::dial_name(&live.resolver, &live.config, host, *port).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        pin::Pin,
        task::{Context, Poll},
    };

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
        let (conn, stats) = (test_conn(), Stats::default());
        let flow = Flow::new(&stats, &conn);
        let total = 8 << 20;
        let mut from = tokio::io::repeat(0).take(total);
        let mut to = tokio::io::sink();
        let pump = pump_down(&flow, &mut sealer, &mut buf, &mut from, &mut to);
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
        let (_, reader) = head.open_variable(variable).unwrap();
        let upload = Upload {
            ahead: ReadAhead::new(),
            initial_payload: 0..MAX_CHUNK_PAYLOAD,
            reader,
        };

        let (conn, stats) = (test_conn(), Stats::default());
        let flow = Flow::new(&stats, &conn);
        let mut from = std::io::Cursor::new(stream.to_vec());
        let mut to = tokio::io::sink();
        let pump = pump_up(&flow, upload, &mut from, &mut to);
        let largest = largest_run(&conn, pump);
        assert_eq!(conn.up.get(), ((1 + chunks) * MAX_CHUNK_PAYLOAD) as u64);
        assert!(largest < SLICE_BOUND, "{largest} bytes without yielding");
    }
}
