//! Name lookups: the ssp-dns cache in front of queries to the configured
//! servers over UDP (TCP when truncated). Concurrent lookups of one name share
//! one query; an expired answer inside the stale window is served at once
//! while a background query refreshes it.

use std::{
    cell::RefCell,
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    os::fd::AsFd,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use ssp_dns::{
    Answer, Cache, Family, Lookup, MAX_QUERY_LEN, Nameserver, ResponseError, encode_query,
    parse_response, without_edns,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, UdpSocket},
    sync::watch,
    time::{Instant, timeout_at},
};
use tracing::{debug, warn};

use crate::{config::DnsConfig, proto::CacheState, random};

const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Queries in flight at once, one for each name and family; lookups beyond
/// this fail fast instead of piling up tasks and sockets.
pub(crate) const MAX_INFLIGHT: usize = 256;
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
    /// There was no socket to ask with, at the last attempt.
    #[error("no socket left for dns")]
    NoSocket,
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
        matches!(
            self,
            Self::Timeout | Self::Failed | Self::NoSocket | Self::Busy
        )
    }

    /// Of the errors of a name's two families, the one to report: a refused
    /// address explains more than a lookup left unanswered, and either more
    /// than a family without addresses, which many names have. `self` when
    /// both say as much.
    pub(crate) fn more_telling(self, other: Self) -> Self {
        let rank = |e| match e {
            Self::NotFound => 0,
            Self::Timeout | Self::Failed | Self::NoSocket | Self::Busy => 1,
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
            LookupError::Failed | LookupError::NoSocket => io::ErrorKind::Other,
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
    servers: Box<[Nameserver]>,
    timeout: Duration,
    cache: RefCell<Cache>,
    inflight: RefCell<HashMap<Key, watch::Receiver<Shared>>>,
}

impl Resolver {
    pub(crate) fn new(config: &DnsConfig, servers: Vec<Nameserver>) -> Self {
        Self {
            servers: servers.into(),
            timeout: config.timeout.get(),
            cache: RefCell::new(Cache::new(config.cache())),
            inflight: RefCell::new(HashMap::new()),
        }
    }

    pub(crate) fn servers(&self) -> &[Nameserver] {
        &self.servers
    }

    /// What the cache holds for `name` in `family`, without querying.
    pub(crate) fn cached(&self, name: &str, family: Family) -> CacheState {
        let mut buf = [0u8; 255];
        let Some(name) = normalize(name, &mut buf) else {
            return CacheState::Miss;
        };
        match self.look_in_cache(name, family) {
            Lookup::Fresh(_) => CacheState::Fresh,
            Lookup::Stale(_) => CacheState::Stale,
            Lookup::Miss => CacheState::Miss,
        }
    }

    /// Whether the cache holds addresses of `name` in `family`, or that it has
    /// none; `None` when a lookup would have to ask.
    pub(crate) fn held(&self, name: &str, family: Family) -> Option<bool> {
        let mut buf = [0u8; 255];
        let name = normalize(name, &mut buf)?;
        if let Ok(ip) = name.parse() {
            return Some(literal(ip, family).is_ok());
        }
        match self.look_in_cache(name, family) {
            Lookup::Fresh(addrs) | Lookup::Stale(addrs) => Some(!addrs.is_empty()),
            Lookup::Miss => None,
        }
    }

    /// Forgets every cached answer; returns how many entries there were,
    /// expired ones not yet evicted included. Queries in flight still store
    /// theirs.
    pub(crate) fn flush(&self) -> usize {
        self.cache.borrow_mut().clear()
    }

    fn look_in_cache(&self, name: &str, family: Family) -> Lookup {
        self.cache.borrow().lookup(name, family, now())
    }

    /// Addresses of `name` in `family`; never empty on success.
    pub(crate) async fn lookup(
        self: &Rc<Self>,
        name: &str,
        family: Family,
    ) -> Result<Addrs, LookupError> {
        let mut buf = [0u8; 255];
        let name = normalize(name, &mut buf).ok_or(LookupError::NotFound)?;
        if let Ok(ip) = name.parse() {
            return literal(ip, family);
        }
        match self.look_in_cache(name, family) {
            Lookup::Fresh(addrs) => found(addrs),
            Lookup::Stale(addrs) => {
                // The refresh is for later lookups: this one has its answer
                // even when none can start.
                let _ = self.start(name, family);
                Ok(addrs)
            }
            Lookup::Miss => {
                let mut query = self.start(name, family)?;
                let result = query.wait_for(Option::is_some).await;
                result
                    .ok()
                    .and_then(|shared| shared.clone())
                    .unwrap_or(Err(LookupError::Failed))
            }
        }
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
            let (name, family) = (&*key.0, key.1);
            let result = match this.query(name, family).await {
                Ok(answer) => {
                    let mut cache = this.cache.borrow_mut();
                    found(cache.insert(name, family, &answer, now()))
                }
                Err(e) => {
                    debug!(name, error = %e, "dns lookup failed");
                    Err(e)
                }
            };
            this.inflight.borrow_mut().remove(&key);
            let _ = tx.send(Some(result));
        });
        Ok(rx)
    }

    async fn query(&self, name: &str, family: Family) -> Result<Answer, LookupError> {
        let mut message = [0u8; MAX_QUERY_LEN];
        let mut id = [0u8; 2];
        random::fill(&mut id).map_err(|_| LookupError::Failed)?;
        let id = u16::from_ne_bytes(id);
        let len = encode_query(id, name, family, &mut message).ok_or(LookupError::NotFound)?;
        let mut query = Query {
            message,
            len,
            refused_by: Vec::new(),
            id,
            name,
            family,
        };
        let deadline = Instant::now() + self.timeout;
        let (mut timed_out, mut no_socket) = (false, false);
        for server in self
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
                Ok(Err(e)) => {
                    no_socket = ssp_net::out_of_sockets(&e);
                    debug!(%server, error = %e, "dns attempt");
                }
                Err(_) => (timed_out, no_socket) = (true, false),
            }
        }
        Err(if no_socket {
            LookupError::NoSocket
        } else if timed_out {
            LookupError::Timeout
        } else {
            LookupError::Failed
        })
    }
}

/// The configured servers, or those of /etc/resolv.conf.
pub(crate) fn servers(config: &DnsConfig) -> io::Result<Vec<Nameserver>> {
    let (servers, warnings) = listed(config);
    for warning in warnings {
        warn!("{warning}");
    }
    servers
}

/// What is wrong with the servers of /etc/resolv.conf, if `config` names none
/// itself: a warning for each that is not asked, and why `ssp run` would fail.
#[must_use]
pub fn check_nameservers(config: &DnsConfig) -> (Vec<String>, Option<String>) {
    let (servers, warnings) = listed(config);
    (warnings, servers.err().map(|e| e.to_string()))
}

fn listed(config: &DnsConfig) -> (io::Result<Vec<Nameserver>>, Vec<String>) {
    if !config.servers.is_empty() {
        let servers = config.servers.iter().map(|s| s.0.into()).collect();
        return (Ok(servers), Vec::new());
    }
    match std::fs::read(RESOLV_CONF) {
        Ok(text) => listed_in(&String::from_utf8_lossy(&text)),
        Err(e) => {
            let e = io::Error::new(e.kind(), format!("{RESOLV_CONF}: {e}; set dns.servers"));
            (Err(e), Vec::new())
        }
    }
}

/// The servers of a resolv.conf, and a warning for each it lists that is not
/// asked, or cannot be until its interface is there.
fn listed_in(text: &str) -> (io::Result<Vec<Nameserver>>, Vec<String>) {
    let found = ssp_dns::nameservers(text);
    let mut warnings = Vec::new();
    for (server, why) in found.skipped {
        warnings.push(format!("{RESOLV_CONF}: {server} skipped: {why}"));
    }
    for server in &found.servers {
        let link_local =
            matches!(server.addr, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local());
        if link_local && let Err(e) = udp_socket(server) {
            warnings.push(format!("{RESOLV_CONF}: {server} is out of reach now: {e}"));
        }
    }
    let servers = if found.servers.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable nameserver in {RESOLV_CONF}; set dns.servers"),
        ))
    } else {
        Ok(found.servers)
    };
    (servers, warnings)
}

/// A socket that sends to `server` and receives only from it.
fn udp_socket(server: &Nameserver) -> io::Result<std::net::UdpSocket> {
    let local: SocketAddr = if server.addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(local)?;
    socket.connect(address(server, &socket)?)?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Where `socket` reaches `server`, tied to its interface if that is named; a
/// number it cannot be tied to as a name is an index.
fn address(server: &Nameserver, socket: &impl AsFd) -> io::Result<SocketAddr> {
    let mut addr = server.addr;
    if let (Some(name), SocketAddr::V6(v6)) = (&server.interface, &mut addr)
        && let Err(e) = ssp_net::bind_to_interface(socket, name)
    {
        let digits = name.bytes().all(|b| b.is_ascii_digit());
        let index = name.parse::<NonZeroU32>().ok().filter(|_| digits);
        v6.set_scope_id(index.ok_or(e)?.get());
    }
    Ok(addr)
}

/// A query as sent, and what its answer must match.
struct Query<'a> {
    message: [u8; MAX_QUERY_LEN],
    /// How much of `message` is the query.
    len: usize,
    /// Servers that refused its OPT record: asked without for the rest of the
    /// lookup.
    refused_by: Vec<&'a Nameserver>,
    id: u16,
    name: &'a str,
    family: Family,
}

impl<'a> Query<'a> {
    /// Asks one server, again without EDNS if it may not know that.
    async fn ask(&mut self, server: &'a Nameserver) -> io::Result<Answer> {
        if !self.refused_by.contains(&server) {
            let answer = self.send(server, &self.message[..self.len]).await?;
            if !answer.as_ref().is_err_and(|e| e.refuses_edns()) {
                return answer.map_err(io::Error::other);
            }
            self.refused_by.push(server);
        }
        let (message, len) = without_edns(self.message, self.len);
        let answer = self.send(server, &message[..len]).await?;
        answer.map_err(io::Error::other)
    }

    /// Over UDP, then over TCP if the answer was cut short.
    async fn send(
        &self,
        server: &Nameserver,
        message: &[u8],
    ) -> io::Result<Result<Answer, ResponseError>> {
        match self.over_udp(server, message).await? {
            Err(ResponseError::Truncated) => self.over_tcp(server, message).await,
            answer => Ok(answer),
        }
    }

    async fn over_udp(
        &self,
        server: &Nameserver,
        message: &[u8],
    ) -> io::Result<Result<Answer, ResponseError>> {
        let socket = UdpSocket::from_std(udp_socket(server)?)?;
        socket.send(message).await?;
        // One byte over the limit tells a datagram that was cut short.
        let mut buf = [0u8; MAX_RESPONSE + 1];
        loop {
            let n = socket.recv(&mut buf).await?;
            match self.parse(&buf[..n]) {
                // Stray or spoofed: keep listening until the attempt times out.
                Err(ResponseError::Mismatch) => {}
                _ if n > MAX_RESPONSE => return Ok(Err(ResponseError::Truncated)),
                answer => return Ok(answer),
            }
        }
    }

    async fn over_tcp(
        &self,
        server: &Nameserver,
        message: &[u8],
    ) -> io::Result<Result<Answer, ResponseError>> {
        let socket = if server.addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        let addr = address(server, &socket)?;
        let mut stream = socket.connect(addr).await?;
        let len = u16::try_from(message.len()).map_err(io::Error::other)?;
        // One write, so the prefix and the query share a segment; this path
        // already allocates for the answer.
        stream
            .write_all(&[&len.to_be_bytes()[..], message].concat())
            .await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut body).await?;
        Ok(self.parse(&body))
    }

    fn parse(&self, response: &[u8]) -> Result<Answer, ResponseError> {
        parse_response(response, self.id, self.name, self.family)
    }
}

/// The time for the cache, by the runtime's clock, which tests can pause.
fn now() -> std::time::Instant {
    Instant::now().into_std()
}

/// Lowercase without a trailing dot, or the brackets some clients leave
/// around an IPv6 address, as in a URL (RFC 3986 3.2.2); `None` if too long.
fn normalize<'a>(name: &str, buf: &'a mut [u8; 255]) -> Option<&'a str> {
    let name = name
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .filter(|name| name.parse::<Ipv6Addr>().is_ok())
        .unwrap_or_else(|| name.strip_suffix('.').unwrap_or(name));
    let out = buf.get_mut(..name.len())?;
    out.copy_from_slice(name.as_bytes());
    out.make_ascii_lowercase();
    std::str::from_utf8(out).ok()
}

fn found(addrs: Addrs) -> Result<Addrs, LookupError> {
    if addrs.is_empty() {
        Err(LookupError::NotFound)
    } else {
        Ok(addrs)
    }
}

/// The answer for an address sent in place of a name, as some clients do.
fn literal(ip: IpAddr, family: Family) -> Result<Addrs, LookupError> {
    let ip = ip.to_canonical();
    if ip.is_ipv4() == (family == Family::V4) {
        Ok(Arc::from([ip]))
    } else {
        Err(LookupError::NotFound)
    }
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

    /// How the fake server answers queries.
    #[derive(Clone, Copy)]
    enum Mode {
        /// The first so many with 192.0.2.7, the others not at all.
        First(u32),
        /// SERVFAIL.
        Fail,
        /// FORMERR to a query with an OPT record, with the question or without;
        /// 192.0.2.7 to one without.
        NoEdns { question: bool },
        /// NOTIMP, to any query.
        Refuse,
        /// SERVFAIL to a query with an OPT record; 192.0.2.7 to one without.
        FailsEdns,
        /// NOERROR without records.
        NoData,
        /// Truncated over UDP; over TCP FORMERR to a query with an OPT record,
        /// 192.0.2.7 to one without.
        TcpNoEdns,
        /// Truncated over UDP; 192.0.2.7 over TCP.
        Truncated,
        /// 192.0.2.7 with trailing bytes to this length over UDP.
        Padded(usize),
        /// Over UDP, an oversized datagram with another ID, then 192.0.2.7.
        Stray,
    }

    /// The reply to `query` (header, question, perhaps OPT) with `flags` and,
    /// if `a`, one A record for the question name.
    fn reply(query: &[u8], flags: u16, a: bool) -> Vec<u8> {
        let question = &query[12..query.len() - 11 * usize::from(query[11])];
        let mut out = query[..2].to_vec();
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, u8::from(a), 0, 0, 0, 0]);
        out.extend_from_slice(question);
        if a {
            out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        }
        out
    }

    /// FORMERR, with the question or the header alone.
    fn no_edns(query: &[u8], question: bool) -> Vec<u8> {
        let mut out = reply(query, 0x8181, false);
        if !question {
            out.truncate(12);
            out[5] = 0;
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
                if matches!(mode, Mode::First(n) if count.get() > n) {
                    continue;
                }
                let mut out = match mode {
                    Mode::NoEdns { question } if buf[11] == 1 => no_edns(&buf[..n], question),
                    Mode::FailsEdns if buf[11] == 1 => reply(&buf[..n], 0x8182, false),
                    Mode::Fail => reply(&buf[..n], 0x8182, false),
                    Mode::Refuse => reply(&buf[..n], 0x8184, false),
                    Mode::NoData => reply(&buf[..n], 0x8180, false),
                    Mode::Truncated | Mode::TcpNoEdns => reply(&buf[..n], 0x8380, false),
                    _ => reply(&buf[..n], 0x8180, true),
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
                let answer = match mode {
                    Mode::TcpNoEdns if query[11] == 1 => no_edns(&query, true),
                    _ => reply(&query, 0x8180, true),
                };
                let mut framed = u16::try_from(answer.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&answer);
                stream.write_all(&framed).await.unwrap();
            }
        });
        (addr, udp_count, tcp_count)
    }

    /// Runs on a paused clock, which skips ahead whenever all is waiting.
    fn run(test: impl AsyncFnOnce()) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, test());
    }

    const HIT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

    fn resolver(servers: &[SocketAddr]) -> Rc<Resolver> {
        let servers = servers.iter().map(|&addr| addr.into()).collect();
        Rc::new(Resolver::new(&DnsConfig::default(), servers))
    }

    #[test]
    fn what_is_wrong_with_resolv_conf_is_said() {
        let (servers, warnings) =
            listed_in("nameserver fe80::1\nnameserver fe80::2%no-such\nnameserver 2001:db8::1\n");
        assert_eq!(
            format!("{:?}", servers.unwrap()),
            "[[fe80::2%no-such]:53, [2001:db8::1]:53]"
        );
        assert_eq!(
            warnings,
            [
                "/etc/resolv.conf: fe80::1 skipped: a link-local server needs the interface it is on, as in fe80::1%eth0",
                "/etc/resolv.conf: [fe80::2%no-such]:53 is out of reach now: No such device (os error 19)",
            ]
        );
        let (servers, warnings) = listed_in(" nameserver 192.0.2.1\n");
        assert_eq!(
            servers.unwrap_err().to_string(),
            "no usable nameserver in /etc/resolv.conf; set dns.servers"
        );
        assert_eq!(
            warnings,
            ["/etc/resolv.conf: 192.0.2.1 skipped: the line is indented"]
        );
    }

    #[test]
    fn truncated_answers_are_asked_again_over_tcp() {
        run(async || {
            let (addr, udp, tcp) = server(Mode::Truncated).await;
            let addrs = resolver(&[addr])
                .lookup("Big.Test.", Family::V4)
                .await
                .unwrap();
            assert_eq!(*addrs, [HIT]);
            assert_eq!((udp.get(), tcp.get()), (1, 1));
        });
    }

    #[test]
    fn datagrams_cut_short_are_asked_again_over_tcp() {
        for (len, tcp_queries) in [(MAX_RESPONSE, 0), (MAX_RESPONSE + 1, 1), (9000, 1)] {
            run(async || {
                let (addr, udp, tcp) = server(Mode::Padded(len)).await;
                let addrs = resolver(&[addr]).lookup("big.test", Family::V4).await;
                assert_eq!(*addrs.unwrap(), [HIT]);
                assert_eq!((udp.get(), tcp.get()), (1, tcp_queries), "{len}");
            });
        }
    }

    /// One that does not know EDNS says so with FORMERR (RFC 6891 section 7),
    /// often with nothing but the header.
    #[test]
    fn a_server_without_edns_is_asked_again_without() {
        for question in [true, false] {
            run(async || {
                let (addr, udp, tcp) = server(Mode::NoEdns { question }).await;
                let started = Instant::now();
                let addrs = resolver(&[addr]).lookup("a.test", Family::V4).await;
                assert_eq!(*addrs.unwrap(), [HIT]);
                assert_eq!((udp.get(), tcp.get()), (2, 0));
                assert!(started.elapsed() < Duration::from_secs(1));
            });
        }
    }

    #[test]
    fn a_server_that_refuses_edns_over_tcp_is_asked_again_without() {
        run(async || {
            let (addr, udp, tcp) = server(Mode::TcpNoEdns).await;
            let addrs = resolver(&[addr]).lookup("a.test", Family::V4).await;
            assert_eq!(*addrs.unwrap(), [HIT]);
            assert_eq!((udp.get(), tcp.get()), (2, 2));
        });
    }

    /// Not twice in each round: the first refusal holds for the lookup. The
    /// other server is still asked with EDNS: it would answer otherwise.
    #[test]
    fn a_server_that_refuses_either_way_is_asked_four_times() {
        run(async || {
            let (addr, udp, _) = server(Mode::Refuse).await;
            let (other, other_udp, _) = server(Mode::FailsEdns).await;
            let result = resolver(&[addr, other]).lookup("a.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Failed));
            assert_eq!((udp.get(), other_udp.get()), (4, 3));
        });
    }

    #[test]
    fn an_interface_is_named_or_numbered() {
        let on = |interface: &str| {
            let server = Nameserver {
                addr: "[fe80::1]:53".parse().unwrap(),
                interface: Some(interface.into()),
            };
            let socket = std::net::UdpSocket::bind("[::]:0").unwrap();
            address(&server, &socket).map(|addr| addr.to_string()).ok()
        };
        // Tied by its name, the socket needs no index.
        assert_eq!(on("lo").as_deref(), Some("[fe80::1]:53"));
        assert_eq!(on("1").as_deref(), Some("[fe80::1%1]:53"));
        for name in ["no-such", "0", "+1", "4294967296", ""] {
            assert_eq!(on(name), None, "{name:?}");
        }
    }

    #[test]
    fn stray_datagrams_are_ignored() {
        run(async || {
            let (addr, udp, tcp) = server(Mode::Stray).await;
            let addrs = resolver(&[addr]).lookup("a.test", Family::V4).await;
            assert_eq!(*addrs.unwrap(), [HIT]);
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
    fn a_silent_server_is_left_after_two_seconds() {
        run(async || {
            let (silent, silent_count, _) = server(Mode::First(0)).await;
            let (good, _, _) = server(Mode::First(1)).await;
            let started = Instant::now();
            let resolver = resolver(&[silent, good]);
            let addrs = resolver.lookup("a.test", Family::V4).await.unwrap();
            assert_eq!(*addrs, [HIT]);
            assert_eq!(started.elapsed().as_secs(), 2);
            // The good server is silent too now: 2 s each, and what is left
            // of the 5 s for another round.
            let started = Instant::now();
            let result = resolver.lookup("b.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Timeout));
            assert_eq!(started.elapsed().as_secs(), 5);
            assert_eq!(silent_count.get(), 3);
        });
    }

    #[test]
    fn lookups_of_one_name_share_a_query() {
        run(async || {
            let (addr, count, _) = server(Mode::First(u32::MAX)).await;
            let resolver = resolver(&[addr]);
            // A caller that gives up leaves the query to the others.
            let gone = tokio::time::timeout(Duration::ZERO, resolver.lookup("a.test", Family::V4));
            assert!(gone.await.is_err());
            let (a, b) = tokio::join!(
                resolver.lookup("a.test", Family::V4),
                resolver.lookup("A.Test.", Family::V4),
            );
            assert_eq!((&*a.unwrap(), &*b.unwrap()), (&[HIT][..], &[HIT][..]));
            assert_eq!(count.get(), 1);
        });
    }

    #[test]
    fn an_expired_answer_serves_while_it_is_refreshed() {
        run(async || {
            let (addr, count, _) = server(Mode::First(1)).await;
            let resolver = resolver(&[addr]);
            resolver.lookup("a.test", Family::V4).await.unwrap();
            // Past the TTL of 60 s.
            tokio::time::advance(Duration::from_secs(61)).await;
            assert_eq!(resolver.cached("a.test", Family::V4), CacheState::Stale);
            let asked = Instant::now();
            let addrs = resolver.lookup("a.test", Family::V4).await.unwrap();
            assert_eq!(*addrs, [HIT]);
            assert_eq!(asked.elapsed(), Duration::ZERO);
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert_eq!(count.get(), 2);
            // A refresh that fails leaves the answer be until its window ends.
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert!(resolver.lookup("a.test", Family::V4).await.is_ok());
            tokio::time::advance(Duration::from_hours(1)).await;
            let result = resolver.lookup("a.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Timeout));
        });
    }

    #[test]
    fn queries_in_flight_are_bounded() {
        run(async || {
            let (addr, _, _) = server(Mode::First(1)).await;
            let resolver = resolver(&[addr]);
            resolver.lookup("old.test", Family::V4).await.unwrap();
            tokio::time::advance(Duration::from_secs(61)).await;
            for i in 0..MAX_INFLIGHT {
                assert!(resolver.start(&format!("n{i}.test"), Family::V4).is_ok());
            }
            let result = resolver.lookup("more.test", Family::V4).await;
            assert_eq!(result, Err(LookupError::Busy));
            // Neither joining a query nor a stale answer takes a slot.
            assert!(resolver.start("n0.test", Family::V4).is_ok());
            assert!(resolver.lookup("old.test", Family::V4).await.is_ok());
        });
    }

    #[test]
    fn a_flush_forgets_every_answer() {
        run(async || {
            let (addr, count, _) = server(Mode::First(u32::MAX)).await;
            let resolver = resolver(&[addr]);
            for name in ["a.test", "b.test"] {
                resolver.lookup(name, Family::V4).await.unwrap();
            }
            assert_eq!(resolver.flush(), 2);
            assert_eq!(resolver.cached("a.test", Family::V4), CacheState::Miss);
            resolver.lookup("a.test", Family::V4).await.unwrap();
            assert_eq!(count.get(), 3);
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
        run(async || {
            // No server to ask: a query would fail, not find nothing.
            let resolver = resolver(&[]);
            for (name, ip, family, other) in [
                ("192.0.2.1", "192.0.2.1", Family::V4, Family::V6),
                ("192.0.2.1.", "192.0.2.1", Family::V4, Family::V6),
                ("::ffff:192.0.2.1", "192.0.2.1", Family::V4, Family::V6),
                ("2001:DB8::1", "2001:db8::1", Family::V6, Family::V4),
                ("[2001:DB8::1]", "2001:db8::1", Family::V6, Family::V4),
                ("[::ffff:192.0.2.1]", "192.0.2.1", Family::V4, Family::V6),
            ] {
                let addrs = resolver.lookup(name, family).await.unwrap();
                assert_eq!(*addrs, [ip.parse::<IpAddr>().unwrap()], "{name}");
                let none = resolver.lookup(name, other).await;
                assert_eq!(none, Err(LookupError::NotFound), "{name}");
            }
            for name in ["a.test", "[192.0.2.1]", "[2001:db8::1", "2001:db8::1]"] {
                let queried = resolver.lookup(name, Family::V4).await;
                assert_eq!(queried, Err(LookupError::Failed), "{name}");
            }
        });
    }
}
