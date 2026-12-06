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
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::watch,
    time::{Instant, timeout_at},
};
use tracing::debug;

use crate::config::DnsConfig;

/// Distinct names being queried at once; lookups beyond this fail fast
/// instead of piling up tasks and sockets.
const MAX_INFLIGHT: usize = 256;
/// One try at one server; the lookup moves to the next server after it.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
/// UDP receive buffer: room for any answer to an EDNS0 query advertising
/// 1232 bytes. A larger datagram is cut short and fails to parse.
const MAX_RESPONSE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupError {
    /// NXDOMAIN, no address of the family, or not a valid host name.
    NotFound,
    Timeout,
    /// Every server failed (SERVFAIL, REFUSED, unreachable, malformed).
    Failed,
    /// Too many lookups in flight.
    Busy,
    /// Every address is private and `route.block_private` is on.
    Forbidden,
}

impl From<LookupError> for io::Error {
    fn from(e: LookupError) -> Self {
        let (kind, msg) = match e {
            LookupError::NotFound => (io::ErrorKind::NotFound, "no address"),
            LookupError::Timeout => (io::ErrorKind::TimedOut, "dns timed out"),
            LookupError::Failed => (io::ErrorKind::Other, "dns failed"),
            LookupError::Busy => (io::ErrorKind::ResourceBusy, "too many dns lookups"),
            LookupError::Forbidden => (io::ErrorKind::PermissionDenied, "private destination"),
        };
        io::Error::new(kind, msg)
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
            rng: SystemRandom::new(),
        }
    }

    pub(crate) fn servers(&self) -> &[SocketAddr] {
        &self.servers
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
                    debug!(name = %key.0, ?e, "dns lookup failed");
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
        let query = &query[..len];
        let deadline = Instant::now() + self.timeout;
        let mut timed_out = false;
        for &server in self.servers.iter().cycle().take(self.servers.len() * 3) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let attempt = deadline.min(now + ATTEMPT_TIMEOUT);
            match timeout_at(attempt, exchange(server, query, id, name, family)).await {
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

/// One query to one server: UDP, then TCP if the answer was truncated.
async fn exchange(
    server: SocketAddr,
    query: &[u8],
    id: u16,
    name: &str,
    family: Family,
) -> io::Result<Answer> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buf = [0u8; MAX_RESPONSE];
    loop {
        let n = socket.recv(&mut buf).await?;
        match parse_response(&buf[..n], id, name, family) {
            Ok(answer) => return Ok(answer),
            // Stray or spoofed: keep listening until the attempt times out.
            Err(ResponseError::Mismatch) => {}
            Err(ResponseError::Truncated) => break,
            Err(e) => return Err(io::Error::other(e)),
        }
    }
    let mut stream = TcpStream::connect(server).await?;
    let len = u16::try_from(query.len()).map_err(io::Error::other)?;
    let mut framed = [0u8; MAX_QUERY_LEN + 2];
    framed[..2].copy_from_slice(&len.to_be_bytes());
    framed[2..2 + query.len()].copy_from_slice(query);
    stream.write_all(&framed[..2 + query.len()]).await?;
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
