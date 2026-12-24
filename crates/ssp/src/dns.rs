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

use ssp_dns::{
    Answer, Cache, Family, Lookup, MAX_QUERY_LEN, ResponseError, encode_query, parse_response,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
    time::{Instant, timeout_at},
};
use tracing::{debug, warn};

use crate::{config::DnsConfig, proto::CacheState, random};

const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Distinct names being queried at once; lookups beyond this fail fast
/// instead of piling up tasks and sockets.
const MAX_INFLIGHT: usize = 256;
/// How often a lookup goes round the servers before it gives up.
const ROUNDS: usize = 3;
/// One try at one server; the lookup moves to the next server after it.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// Largest UDP answer read: room for any answer to an EDNS0 query
/// advertising 1232 bytes. A longer datagram is cut short by the kernel, so
/// the query is asked again over TCP.
const MAX_RESPONSE: usize = 4096;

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
    /// Every address is private and `outbound.block_private` is on.
    #[error("private destination")]
    Forbidden,
}

impl LookupError {
    /// Whether the answer is only unknown for now, so that asking again may
    /// find the name.
    pub(crate) const fn is_transient(self) -> bool {
        matches!(self, Self::Timeout | Self::Failed | Self::Busy)
    }

    /// Of the errors of a name's two families, the one to report: a refused
    /// address explains more than a lookup left unanswered, and either more
    /// than a family without addresses, which many names have. `self` when
    /// both say as much.
    pub(crate) fn more_telling(self, other: Self) -> Self {
        let rank = |e| match e {
            Self::NotFound => 0,
            Self::Timeout | Self::Failed | Self::Busy => 1,
            Self::Forbidden => 2,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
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
            return Ok(addrs);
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
        let mut message = [0u8; MAX_QUERY_LEN];
        let mut id = [0u8; 2];
        random::fill(&mut id).map_err(|_| LookupError::Failed)?;
        let id = u16::from_ne_bytes(id);
        let len = encode_query(id, name, family, &mut message).ok_or(LookupError::NotFound)?;
        let query = Query {
            message: &message[..len],
            id,
            name,
            family,
        };
        let deadline = Instant::now() + self.timeout;
        let mut timed_out = false;
        for &server in self
            .servers
            .iter()
            .cycle()
            .take(self.servers.len() * ROUNDS)
        {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let attempt = deadline.min(now + ATTEMPT_TIMEOUT);
            match timeout_at(attempt, query.ask(server)).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(e)) => debug!(%server, error = %e, "dns attempt"),
                Err(_) => timed_out = true,
            }
        }
        Err(if timed_out {
            LookupError::Timeout
        } else {
            LookupError::Failed
        })
    }
}

/// The configured servers, or those of /etc/resolv.conf.
pub(crate) fn servers(config: &DnsConfig) -> io::Result<Vec<SocketAddr>> {
    if !config.servers.is_empty() {
        return Ok(config.servers.iter().map(|s| s.0).collect());
    }
    let text = std::fs::read_to_string(RESOLV_CONF)
        .map_err(|e| io::Error::new(e.kind(), format!("{RESOLV_CONF}: {e}; set dns.servers")))?;
    let found = ssp_dns::nameservers(&text);
    for value in found.skipped {
        warn!(
            nameserver = value,
            "{RESOLV_CONF}: skipped: scoped and link-local IPv6 servers are not supported; set dns.servers"
        );
    }
    let servers: Vec<SocketAddr> = found
        .servers
        .into_iter()
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable nameserver in {RESOLV_CONF}; set dns.servers"),
        ));
    }
    Ok(servers)
}

/// A query as sent, and what its answer must match.
struct Query<'a> {
    message: &'a [u8],
    id: u16,
    name: &'a str,
    family: Family,
}

impl Query<'_> {
    /// Asks one server: over UDP, then over TCP if the answer was cut short.
    async fn ask(&self, server: SocketAddr) -> io::Result<Answer> {
        match self.over_udp(server).await? {
            Some(answer) => Ok(answer),
            None => self.over_tcp(server).await,
        }
    }

    /// `None` when the answer did not fit.
    async fn over_udp(&self, server: SocketAddr) -> io::Result<Option<Answer>> {
        let local: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(server).await?;
        socket.send(self.message).await?;
        // One byte over the limit tells a datagram that was cut short.
        let mut buf = [0u8; MAX_RESPONSE + 1];
        loop {
            let n = socket.recv(&mut buf).await?;
            match self.parse(&buf[..n]) {
                // Stray or spoofed: keep listening until the attempt times out.
                Err(ResponseError::Mismatch) => {}
                _ if n > MAX_RESPONSE => return Ok(None),
                Ok(answer) => return Ok(Some(answer)),
                Err(ResponseError::Truncated) => return Ok(None),
                Err(e) => return Err(io::Error::other(e)),
            }
        }
    }

    async fn over_tcp(&self, server: SocketAddr) -> io::Result<Answer> {
        let mut stream = TcpStream::connect(server).await?;
        let len = u16::try_from(self.message.len()).map_err(io::Error::other)?;
        // One write, so the prefix and the query share a segment; this path
        // already allocates for the answer.
        stream
            .write_all(&[&len.to_be_bytes()[..], self.message].concat())
            .await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut body).await?;
        self.parse(&body).map_err(io::Error::other)
    }

    fn parse(&self, response: &[u8]) -> Result<Answer, ResponseError> {
        parse_response(response, self.id, self.name, self.family)
    }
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

    #[test]
    fn the_first_of_two_equally_telling_errors_is_kept() {
        use LookupError::{Failed, Timeout};
        assert_eq!(Timeout.more_telling(Failed), Timeout);
        assert_eq!(Failed.more_telling(Timeout), Failed);
    }

    /// How the fake server answers every query.
    #[derive(Clone, Copy)]
    enum Mode {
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
                count.set(count.get() + 1);
                let mut out = match mode {
                    Mode::Fail => reply(&buf[..n], 0x8182, false),
                    Mode::NoData => reply(&buf[..n], 0x8180, false),
                    Mode::Truncated => reply(&buf[..n], 0x8380, false),
                    Mode::Padded(_) | Mode::Stray => reply(&buf[..n], 0x8180, true),
                };
                if let Mode::Stray = mode {
                    let mut stray = out.clone();
                    stray[0] ^= 0xFF;
                    stray.resize(MAX_RESPONSE + 100, 0);
                    let _ = udp.send_to(&stray, from).await;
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
}
