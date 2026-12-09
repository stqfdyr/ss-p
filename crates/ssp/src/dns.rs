//! Name lookups: the ssp-dns cache in front of queries to the configured
//! servers over UDP (TCP when truncated). Concurrent lookups of one name share
//! one query; an expired answer inside the stale window is served at once
//! while a background query refreshes it.

use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use ring::rand::{SecureRandom, SystemRandom};
use ssp_dns::{
    Answer, Cache, Family, Lookup, MAX_QUERY_LEN, ResponseError, encode_query, parse_response,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, Interest},
    net::{TcpStream, UdpSocket},
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout_at},
};
use tracing::debug;

use crate::{config::DnsConfig, control::CacheState};

/// Distinct names being queried at once; lookups beyond this fail fast
/// instead of piling up tasks and sockets.
const MAX_INFLIGHT: usize = 256;
/// One try at one server; a hedged attempt may start earlier.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Delay before hedging to another upstream server, bounding single-packet UDP
/// loss without adding traffic on fast answers.
const HEDGE_DELAY: Duration = Duration::from_millis(200);
/// Longer delay before retrying a server that already has a query in flight,
/// so slow recursive lookups on a single/local server are not amplified.
const SAME_SERVER_HEDGE_DELAY: Duration = Duration::from_millis(500);
/// Cap concurrent attempts per lookup so unreachable servers cannot pile up
/// sockets beyond `MAX_INFLIGHT * MAX_CONCURRENT_ATTEMPTS`.
const MAX_CONCURRENT_ATTEMPTS: usize = 3;
/// Largest UDP answer read: room for any answer to an EDNS0 query
/// advertising 1232 bytes. A longer datagram is cut short by the kernel, so
/// the query is asked again over TCP.
const MAX_RESPONSE: usize = 4096;
/// Cap mismatched UDP datagrams drained per wakeup so a spoofed flood cannot
/// starve the single-threaded runtime.
const MAX_RECV_DRAIN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LookupError {
    /// NXDOMAIN, no address of the family, or not a valid host name.
    #[error("no address")]
    NotFound,
    #[error("dns timed out")]
    Timeout,
    /// Every server failed (SERVFAIL, REFUSED, unreachable, malformed).
    #[error("dns failed")]
    Failed,
    /// Too many lookups in flight.
    #[error("too many dns lookups")]
    Busy,
    /// Every address is private and `route.block_private` is on.
    #[error("private destination")]
    Forbidden,
}

impl From<LookupError> for io::Error {
    fn from(e: LookupError) -> Self {
        let kind = match e {
            LookupError::NotFound => io::ErrorKind::NotFound,
            LookupError::Timeout => io::ErrorKind::TimedOut,
            LookupError::Failed => io::ErrorKind::Other,
            LookupError::Busy => io::ErrorKind::ResourceBusy,
            LookupError::Forbidden => io::ErrorKind::PermissionDenied,
        };
        io::Error::new(kind, e)
    }
}

pub(crate) type Addrs = Arc<[IpAddr]>;
type Shared = Option<Result<Addrs, LookupError>>;
type Key = (Box<str>, Family);

pub(crate) struct Resolver {
    servers: Box<[SocketAddr]>,
    timeout: Duration,
    cache: RefCell<Cache>,
    inflight: RefCell<HashMap<Key, watch::Receiver<Shared>>>,
    /// Shared across concurrent UDP attempts on this single-threaded runtime;
    /// borrowed only during synchronous `try_recv` + parse, never across `.await`.
    recv_buf: Rc<RefCell<Box<[u8; MAX_RESPONSE + 1]>>>,
    rng: SystemRandom,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver")
            .field("servers", &self.servers)
            .finish_non_exhaustive()
    }
}

impl Resolver {
    pub(crate) fn new(config: &DnsConfig, servers: Vec<SocketAddr>) -> Self {
        Self {
            servers: servers.into(),
            timeout: config.timeout.get(),
            cache: RefCell::new(Cache::new(config.cache())),
            inflight: RefCell::new(HashMap::new()),
            recv_buf: Rc::new(RefCell::new(Box::new([0u8; MAX_RESPONSE + 1]))),
            rng: SystemRandom::new(),
        }
    }

    pub(crate) fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// What the cache holds for `name` in `family`, without querying.
    pub(crate) fn cached(&self, name: &str, family: Family) -> CacheState {
        let mut buf = [0u8; 255];
        let Some(name) = normalize(name, &mut buf) else {
            return CacheState::Miss;
        };
        match self
            .cache
            .borrow()
            .lookup(name, family, std::time::Instant::now())
        {
            Lookup::Fresh(_) => CacheState::Fresh,
            Lookup::Stale(_) => CacheState::Stale,
            Lookup::Miss => CacheState::Miss,
        }
    }

    /// Forgets every cached answer; returns how many entries there were,
    /// expired ones not yet evicted included. Queries in flight still store
    /// theirs.
    pub(crate) fn flush(&self) -> usize {
        let mut cache = self.cache.borrow_mut();
        let entries = cache.len();
        cache.clear();
        entries
    }

    /// Addresses of `name` in `family`; never empty on success.
    pub(crate) async fn lookup(
        self: &Rc<Self>,
        name: &str,
        family: Family,
    ) -> Result<Addrs, LookupError> {
        let mut buf = [0u8; 255];
        let name = normalize(name, &mut buf).ok_or(LookupError::NotFound)?;
        if let Some(ip) = literal(name, family) {
            return Ok(ip);
        }
        if name.parse::<IpAddr>().is_ok() {
            return Err(LookupError::NotFound);
        }
        let stale = match self
            .cache
            .borrow()
            .lookup(name, family, std::time::Instant::now())
        {
            Lookup::Fresh(e) if e.addrs.is_empty() => return Err(LookupError::NotFound),
            Lookup::Fresh(e) => return Ok(e.addrs),
            Lookup::Stale(e) => Some(e.addrs),
            Lookup::Miss => None,
        };
        let rx = self.start(name, family);
        if let Some(addrs) = stale {
            return if addrs.is_empty() {
                Err(LookupError::NotFound)
            } else {
                Ok(addrs)
            };
        }
        let mut rx = rx?;
        let result = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| LookupError::Failed)?;
        (*result).clone().unwrap_or(Err(LookupError::Failed))
    }

    /// Joins the query for `name` in flight, or starts one in its own task
    /// so a caller that gives up does not cancel it for the others.
    fn start(
        self: &Rc<Self>,
        name: &str,
        family: Family,
    ) -> Result<watch::Receiver<Shared>, LookupError> {
        let mut inflight = self.inflight.borrow_mut();
        let key: Key = (name.into(), family);
        if let Some(rx) = inflight.get(&key) {
            return Ok(rx.clone());
        }
        if inflight.len() >= MAX_INFLIGHT {
            return Err(LookupError::Busy);
        }
        let (tx, rx) = watch::channel(None);
        inflight.insert(key.clone(), rx.clone());
        let this = Rc::clone(self);
        tokio::task::spawn_local(async move {
            let result = this.query(&key.0, key.1).await;
            let shared = match result {
                Ok(answer) => {
                    let entry = this.cache.borrow_mut().insert(
                        &key.0,
                        key.1,
                        &answer,
                        std::time::Instant::now(),
                    );
                    if entry.addrs.is_empty() {
                        Err(LookupError::NotFound)
                    } else {
                        Ok(entry.addrs)
                    }
                }
                Err(e) => {
                    debug!(name = %key.0, error = %e, "dns lookup failed");
                    Err(e)
                }
            };
            this.inflight.borrow_mut().remove(&key);
            let _ = tx.send(Some(shared));
        });
        Ok(rx)
    }

    async fn query(&self, name: &str, family: Family) -> Result<Answer, LookupError> {
        let mut query = [0u8; MAX_QUERY_LEN];
        let mut id = [0u8; 2];
        self.rng.fill(&mut id).map_err(|_| LookupError::Failed)?;
        let id = u16::from_ne_bytes(id);
        let len = encode_query(id, name, family, &mut query).ok_or(LookupError::NotFound)?;
        let query: Rc<[u8]> = Rc::from(&query[..len]);
        let name: Rc<str> = Rc::from(name);
        let deadline = Instant::now() + self.timeout;
        let mut remaining = self
            .servers
            .iter()
            .copied()
            .cycle()
            .take(self.servers.len() * 3);
        let mut attempts: JoinSet<(SocketAddr, Result<Answer, AttemptError>)> = JoinSet::new();
        let mut inflight: Vec<SocketAddr> = Vec::with_capacity(MAX_CONCURRENT_ATTEMPTS);
        let mut next_at = Instant::now();
        let mut timed_out = false;
        let mut next_server = remaining.next();
        loop {
            let now = Instant::now();
            if now >= deadline {
                timed_out = true;
                break;
            }
            let can_spawn = next_server.is_some() && attempts.len() < MAX_CONCURRENT_ATTEMPTS;
            if can_spawn
                && (attempts.is_empty() || now >= next_at)
                && let Some(server) = next_server.take()
            {
                next_server = remaining.next();
                inflight.push(server);
                let attempt_deadline = deadline.min(now + ATTEMPT_TIMEOUT);
                let q = Rc::clone(&query);
                let n = Rc::clone(&name);
                let recv_buf = Rc::clone(&self.recv_buf);
                attempts.spawn_local(async move {
                    let outcome = match timeout_at(
                        attempt_deadline,
                        exchange(server, &q, id, &n, family, recv_buf),
                    )
                    .await
                    {
                        Ok(Ok(answer)) => Ok(answer),
                        Ok(Err(e)) => {
                            debug!(%server, error = %e, "dns attempt");
                            Err(AttemptError::Failed)
                        }
                        Err(_) => Err(AttemptError::TimedOut),
                    };
                    (server, outcome)
                });
                next_at =
                    now + next_server.map_or(HEDGE_DELAY, |next| hedge_delay(next, &inflight));
                continue;
            }
            if attempts.is_empty() && next_server.is_none() {
                break;
            }
            tokio::select! {
                Some(joined) = attempts.join_next(), if !attempts.is_empty() => {
                    if let Ok((server, outcome)) = joined {
                        if let Some(pos) = inflight.iter().position(|&s| s == server) {
                            inflight.remove(pos);
                        }
                        match outcome {
                            Ok(answer) => return Ok(answer),
                            Err(AttemptError::TimedOut) => timed_out = true,
                            Err(AttemptError::Failed) => {}
                        }
                    }
                    // Advance immediately only when nothing is in flight or the next
                    // server is not already being queried: a fast SERVFAIL from a
                    // backup must not spam a slow primary with duplicate retries.
                    if inflight.is_empty()
                        || next_server.is_some_and(|next| !inflight.contains(&next))
                    {
                        next_at = Instant::now();
                    }
                }
                () = sleep_until(next_at), if can_spawn => {}
                () = sleep_until(deadline) => {
                    timed_out = true;
                    break;
                }
            }
        }
        Err(if timed_out {
            LookupError::Timeout
        } else {
            LookupError::Failed
        })
    }
}

#[derive(Debug, Clone, Copy)]
enum AttemptError {
    Failed,
    TimedOut,
}

fn hedge_delay(next: SocketAddr, inflight: &[SocketAddr]) -> Duration {
    if inflight.contains(&next) {
        SAME_SERVER_HEDGE_DELAY
    } else {
        HEDGE_DELAY
    }
}

/// One query to one server: UDP, then TCP if the answer was truncated.
async fn exchange(
    server: SocketAddr,
    query: &[u8],
    id: u16,
    name: &str,
    family: Family,
    recv_buf: Rc<RefCell<Box<[u8; MAX_RESPONSE + 1]>>>,
) -> io::Result<Answer> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    socket.send(query).await?;
    loop {
        // Connected UDP sockets deliver ICMP unreachable via EPOLLERR without
        // EPOLLIN, which `readable()` / `try_recv()` alone do not observe.
        let ready = socket.ready(Interest::READABLE | Interest::ERROR).await?;
        if ready.is_error() {
            if let Some(err) = socket.take_error()? {
                return Err(err);
            }
            let _ = socket.try_io(Interest::ERROR, || {
                Err::<(), _>(io::ErrorKind::WouldBlock.into())
            });
        }
        let mut retry_tcp = false;
        let mut hit_cap = false;
        {
            let mut buf = recv_buf.borrow_mut();
            let mut drained = 0usize;
            loop {
                if drained == MAX_RECV_DRAIN {
                    hit_cap = true;
                    break;
                }
                // One byte over the limit tells a datagram that was cut short.
                let n = match socket.try_recv(&mut buf[..]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                };
                drained += 1;
                match parse_response(&buf[..n], id, name, family) {
                    // Stray or spoofed: keep listening until the attempt times out.
                    Err(ResponseError::Mismatch) => {}
                    _ if n > MAX_RESPONSE => {
                        retry_tcp = true;
                        break;
                    }
                    Ok(answer) => return Ok(answer),
                    Err(ResponseError::Truncated) => {
                        retry_tcp = true;
                        break;
                    }
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
        }
        if retry_tcp {
            break;
        }
        if hit_cap {
            tokio::task::yield_now().await;
        }
    }
    exchange_tcp(server, query, id, name, family).await
}

async fn exchange_tcp(
    server: SocketAddr,
    query: &[u8],
    id: u16,
    name: &str,
    family: Family,
) -> io::Result<Answer> {
    let mut stream = TcpStream::connect(server).await?;
    let len = u16::try_from(query.len()).map_err(io::Error::other)?;
    // One write, so the prefix and the query share a segment; this path
    // already allocates for the answer.
    stream
        .write_all(&[&len.to_be_bytes()[..], query].concat())
        .await?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = usize::from(u16::from_be_bytes(len));
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    parse_response(&body, id, name, family).map_err(io::Error::other)
}

/// Lowercase without a trailing dot; `None` if too long.
fn normalize<'a>(name: &str, buf: &'a mut [u8; 255]) -> Option<&'a str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let out = buf.get_mut(..name.len())?;
    out.copy_from_slice(name.as_bytes());
    out.make_ascii_lowercase();
    std::str::from_utf8(out).ok()
}

/// A domain field holding an IP literal of the family (clients do send these).
fn literal(name: &str, family: Family) -> Option<Addrs> {
    let ip: IpAddr = name.parse().ok()?;
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    (ip.is_ipv4() == (family == Family::V4)).then(|| Arc::from([ip]))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use tokio::net::TcpListener;

    use super::*;

    /// How the fake server answers every query.
    #[derive(Clone, Copy)]
    enum Mode {
        /// 192.0.2.7 over UDP.
        Ok,
        /// SERVFAIL.
        Fail,
        /// NOERROR without records.
        NoData,
        /// Truncated over UDP; 192.0.2.7 over TCP.
        Truncated,
        /// 192.0.2.7 with trailing bytes to this length over UDP.
        Padded(usize),
        /// Over UDP, an oversized datagram with another ID, then 192.0.2.7.
        Stray,
        /// Never answers over UDP.
        Blackhole,
        /// Drops the first UDP packet, answers the second with 192.0.2.7.
        DropFirst,
        /// Waits `Duration` before answering 192.0.2.7.
        Delay(Duration),
    }

    /// The reply to `query` (header, question, OPT) with `flags` and, if
    /// `a`, one A record for the question name.
    fn reply(query: &[u8], flags: u16, a: bool) -> Vec<u8> {
        let question = &query[12..query.len() - 11];
        let mut out = query[..2].to_vec();
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, u8::from(a), 0, 0, 0, 0]);
        out.extend_from_slice(question);
        if a {
            out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        }
        out
    }

    /// A server on UDP and TCP at one port; counts the queries on each.
    async fn server(mode: Mode) -> (SocketAddr, Rc<Cell<u32>>, Rc<Cell<u32>>) {
        // The TCP port may be taken; pick UDP ports until it is not.
        let mut tries = 0;
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            match TcpListener::bind(udp.local_addr().unwrap()).await {
                Ok(tcp) => break (udp, tcp),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 100 => tries += 1,
                Err(e) => panic!("{e}"),
            }
        };
        let addr = udp.local_addr().unwrap();
        let (udp_count, tcp_count) = (Rc::new(Cell::new(0)), Rc::new(Cell::new(0)));
        let count = Rc::clone(&udp_count);
        tokio::task::spawn_local(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let seen = count.get() + 1;
                count.set(seen);
                match mode {
                    Mode::Blackhole => continue,
                    Mode::DropFirst if seen == 1 => continue,
                    Mode::Delay(wait) => tokio::time::sleep(wait).await,
                    _ => {}
                }
                let mut out = match mode {
                    Mode::Fail => reply(&buf[..n], 0x8182, false),
                    Mode::NoData => reply(&buf[..n], 0x8180, false),
                    Mode::Truncated => reply(&buf[..n], 0x8380, false),
                    Mode::Ok | Mode::Padded(_) | Mode::Stray | Mode::DropFirst | Mode::Delay(_) => {
                        reply(&buf[..n], 0x8180, true)
                    }
                    Mode::Blackhole => continue,
                };
                if let Mode::Stray = mode {
                    let mut stray = out.clone();
                    stray[0] ^= 0xFF;
                    stray.resize(MAX_RESPONSE + 100, 0);
                    for _ in 0..=MAX_RECV_DRAIN {
                        let _ = udp.send_to(&stray, from).await;
                    }
                    // Pause so the receiver drains to WouldBlock and waits again
                    // before the genuine answer arrives.
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                if let Mode::Padded(len) = mode {
                    out.resize(len, 0);
                }
                let _ = udp.send_to(&out, from).await;
            }
        });
        let count = Rc::clone(&tcp_count);
        tokio::task::spawn_local(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                count.set(count.get() + 1);
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).await.unwrap();
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                stream.read_exact(&mut query).await.unwrap();
                let answer = reply(&query, 0x8180, true);
                let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&answer);
                stream.write_all(&framed).await.unwrap();
            }
        });
        (addr, udp_count, tcp_count)
    }

    fn run(test: impl AsyncFnOnce()) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, test());
    }

    fn resolver(servers: &[SocketAddr]) -> Rc<Resolver> {
        Rc::new(Resolver::new(&DnsConfig::default(), servers.to_vec()))
    }

    #[test]
    fn truncated_answers_are_asked_again_over_tcp() {
        run(async || {
            let (addr, udp, tcp) = server(Mode::Truncated).await;
            let addrs = resolver(&[addr])
                .lookup("Big.Test.", Family::V4)
                .await
                .unwrap();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!((udp.get(), tcp.get()), (1, 1));
        });
    }

    #[test]
    fn datagrams_cut_short_are_asked_again_over_tcp() {
        for (len, tcp_queries) in [(MAX_RESPONSE, 0), (MAX_RESPONSE + 1, 1), (9000, 1)] {
            run(async || {
                let (addr, udp, tcp) = server(Mode::Padded(len)).await;
                let addrs = resolver(&[addr]).lookup("big.test", Family::V4).await;
                assert_eq!(*addrs.unwrap(), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
                assert_eq!((udp.get(), tcp.get()), (1, tcp_queries), "{len}");
            });
        }
    }

    #[test]
    fn stray_datagrams_are_ignored() {
        run(async || {
            let (addr, udp, tcp) = server(Mode::Stray).await;
            let addrs = resolver(&[addr]).lookup("a.test", Family::V4).await;
            assert_eq!(*addrs.unwrap(), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!((udp.get(), tcp.get()), (1, 0));
        });
    }

    #[test]
    fn each_server_is_tried_three_times() {
        run(async || {
            let (a, a_count, _) = server(Mode::Fail).await;
            let (b, b_count, _) = server(Mode::Fail).await;
            let result = resolver(&[a, b]).lookup("x.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Failed));
            assert_eq!((a_count.get(), b_count.get()), (3, 3));
        });
    }

    #[test]
    fn negative_answers_are_cached() {
        run(async || {
            let (addr, count, _) = server(Mode::NoData).await;
            let resolver = resolver(&[addr]);
            for _ in 0..2 {
                let result = resolver.lookup("x.test", Family::V6).await;
                assert_eq!(result, Err(LookupError::NotFound));
            }
            assert_eq!(count.get(), 1);
        });
    }

    #[test]
    fn literals_answer_only_their_family() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(literal("192.0.2.1", Family::V4).as_deref(), Some(&[v4][..]));
        assert_eq!(
            literal("::ffff:192.0.2.1", Family::V4).as_deref(),
            Some(&[v4][..])
        );
        assert_eq!(literal("192.0.2.1", Family::V6), None);
        assert_eq!(literal("::ffff:192.0.2.1", Family::V6), None);
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            literal("2001:db8::1", Family::V6).as_deref(),
            Some(&[v6][..])
        );
        assert_eq!(literal("2001:db8::1", Family::V4), None);
        assert_eq!(literal("a.test", Family::V4), None);
    }

    #[test]
    fn fast_primary_does_not_trigger_hedge() {
        run(async || {
            let (primary, p_count, _) = server(Mode::Ok).await;
            let (backup, b_count, _) = server(Mode::Ok).await;
            let addrs = resolver(&[primary, backup])
                .lookup("fast.test", Family::V4)
                .await
                .unwrap();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!((p_count.get(), b_count.get()), (1, 0));
        });
    }

    #[test]
    fn hedged_query_falls_back_before_attempt_timeout() {
        run(async || {
            let (blackhole, bh_count, _) = server(Mode::Blackhole).await;
            let (healthy, ok_count, _) = server(Mode::Ok).await;
            let started = Instant::now();
            let addrs = resolver(&[blackhole, healthy])
                .lookup("hedge.test", Family::V4)
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!((bh_count.get(), ok_count.get()), (1, 1));
            assert!(elapsed >= HEDGE_DELAY, "elapsed {elapsed:?}");
            assert!(elapsed < ATTEMPT_TIMEOUT / 2, "elapsed {elapsed:?}");
        });
    }

    #[test]
    fn single_server_uses_conservative_retry_delay() {
        run(async || {
            // A slow single server (300 ms, like a cold local recursive query)
            // completes without triggering a duplicate retry before 500 ms.
            let (slow, slow_count, _) = server(Mode::Delay(Duration::from_millis(300))).await;
            let addrs = resolver(&[slow])
                .lookup("recursive.test", Family::V4)
                .await
                .unwrap();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!(slow_count.get(), 1);

            // A dropped first UDP packet still recovers at SAME_SERVER_HEDGE_DELAY,
            // well before ATTEMPT_TIMEOUT.
            let (flaky, count, _) = server(Mode::DropFirst).await;
            let started = Instant::now();
            let addrs = resolver(&[flaky])
                .lookup("loss.test", Family::V4)
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!(count.get(), 2);
            assert!(elapsed >= SAME_SERVER_HEDGE_DELAY, "elapsed {elapsed:?}");
            assert!(elapsed < ATTEMPT_TIMEOUT / 2, "elapsed {elapsed:?}");
        });
    }

    #[test]
    fn slow_primary_still_wins_and_fast_backup_failure_does_not_spam_it() {
        run(async || {
            // Primary answers at 280 ms; backup returns SERVFAIL immediately at
            // 200 ms hedge. The backup failure must not reset the hedge delay
            // to spam the slow primary with duplicate queries.
            let (slow, slow_count, _) = server(Mode::Delay(Duration::from_millis(280))).await;
            let (failing, fail_count, _) = server(Mode::Fail).await;
            let addrs = resolver(&[slow, failing])
                .lookup("no-spam.test", Family::V4)
                .await
                .unwrap();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!((slow_count.get(), fail_count.get()), (1, 1));
        });
    }

    #[test]
    fn fast_backup_failure_immediately_advances_to_third_server() {
        run(async || {
            // Primary is a blackhole, second fails immediately on hedge at 200 ms,
            // third is healthy and has no query in flight: it should start at once.
            let (blackhole, bh_count, _) = server(Mode::Blackhole).await;
            let (failing, fail_count, _) = server(Mode::Fail).await;
            let (healthy, ok_count, _) = server(Mode::Ok).await;
            let started = Instant::now();
            let addrs = resolver(&[blackhole, failing, healthy])
                .lookup("third.test", Family::V4)
                .await
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(*addrs, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
            assert_eq!(
                (bh_count.get(), fail_count.get(), ok_count.get()),
                (1, 1, 1)
            );
            assert!(elapsed >= HEDGE_DELAY, "elapsed {elapsed:?}");
            assert!(
                elapsed < HEDGE_DELAY + Duration::from_millis(150),
                "elapsed {elapsed:?}"
            );
        });
    }

    #[test]
    fn stale_negative_serves_not_found_and_refreshes_in_background() {
        run(async || {
            let (addr, count, _) = server(Mode::NoData).await;
            let cfg = DnsConfig {
                min_ttl: "0".parse().unwrap(),
                negative_ttl: "0".parse().unwrap(),
                stale: "10s".parse().unwrap(),
                ..DnsConfig::default()
            };
            let resolver = Rc::new(Resolver::new(&cfg, vec![addr]));
            let now = std::time::Instant::now();
            resolver.cache.borrow_mut().insert(
                "v4only.test",
                Family::V4,
                &Answer::Addresses {
                    addrs: vec!["192.0.2.7".parse::<IpAddr>().unwrap()],
                    ttl: 60,
                },
                now,
            );
            resolver.cache.borrow_mut().insert(
                "v4only.test",
                Family::V6,
                &Answer::Negative { ttl: Some(0) },
                now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
            );
            let result = resolver.lookup("v4only.test", Family::V6).await;
            assert_eq!(result, Err(LookupError::NotFound));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(count.get(), 1);
        });
    }

    #[test]
    fn hedged_attempts_respect_concurrency_cap() {
        run(async || {
            let (s1, c1, _) = server(Mode::Blackhole).await;
            let (s2, c2, _) = server(Mode::Blackhole).await;
            let (s3, c3, _) = server(Mode::Blackhole).await;
            let (s4, c4, _) = server(Mode::Blackhole).await;
            let cfg = DnsConfig {
                timeout: "750ms".parse().unwrap(),
                ..DnsConfig::default()
            };
            let resolver = Rc::new(Resolver::new(&cfg, vec![s1, s2, s3, s4]));
            let result = resolver.lookup("cap.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Timeout));
            assert_eq!((c1.get(), c2.get(), c3.get(), c4.get()), (1, 1, 1, 0));
        });
    }
}
