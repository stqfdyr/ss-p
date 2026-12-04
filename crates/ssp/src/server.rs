//! Shared server state, listener setup and the top-level task.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use ss2022::{Salt, replay::SaltPool, udp::HeaderKey};
use ssp_net::TcpOptions;
use tokio::{
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
    time::{Instant, sleep},
};
use tracing::{debug, info, warn};

use ssp_route::{Router, RuleSet};
use tokio_rustls::TlsConnector;

use crate::{
    config::{Config, Remote, parse_set},
    dns::Resolver,
    fetch::{self, Fetched},
    route::FloodGuard,
    stats::Stats,
    tcp, udp,
};

/// How long shutdown waits for open TCP connections to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Interval of the rejected-traffic summary.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

pub(crate) struct Server {
    pub(crate) config: Config,
    pub(crate) header_key: HeaderKey,
    pub(crate) salts: RefCell<SaltPool>,
    pub(crate) stats: Stats,
    pub(crate) tcp_options: TcpOptions,
    pub(crate) resolver: Rc<Resolver>,
    pub(crate) flood: FloodGuard,
    /// Bytes of UDP datagrams held while their routes are decided, across
    /// all sessions; see `udp::MAX_QUEUED_TOTAL`.
    pub(crate) udp_queued: Rc<Cell<usize>>,
    /// Current rules; replaced whole when a remote rule-set updates.
    router: RefCell<Rc<Router>>,
    rng: SystemRandom,
    next_id: Cell<u64>,
}

impl Server {
    fn new(config: Config, dns_servers: Vec<SocketAddr>) -> Self {
        let tcp = &config.tcp;
        let tcp_options = TcpOptions {
            keepalive: tcp.keepalive.nonzero(),
            keepalive_interval: tcp.keepalive_interval.get(),
            keepalive_retries: tcp.keepalive_retries,
        };
        Self {
            header_key: HeaderKey::new(&config.psk),
            salts: RefCell::new(SaltPool::new(config.limits.salt_pool, now())),
            stats: Stats::default(),
            tcp_options,
            resolver: Rc::new(Resolver::new(&config.dns, dns_servers)),
            flood: FloodGuard::default(),
            udp_queued: Rc::default(),
            router: RefCell::new(Rc::new(config.route.router.clone())),
            rng: SystemRandom::new(),
            next_id: Cell::new(1),
            config,
        }
    }

    /// The rules in force; a connection keeps the snapshot it started with.
    pub(crate) fn router(&self) -> Rc<Router> {
        Rc::clone(&self.router.borrow())
    }

    fn set_rule_set(&self, index: usize, set: RuleSet) {
        let mut router = (**self.router.borrow()).clone();
        router.set_rule_set(index, Arc::new(set));
        *self.router.borrow_mut() = Rc::new(router);
    }

    /// Short per-connection ID for log lines.
    pub(crate) fn next_id(&self) -> u64 {
        let id = self.next_id.get();
        self.next_id.set(id.wrapping_add(1));
        id
    }

    pub(crate) fn random_salt(&self) -> io::Result<Salt> {
        let mut bytes = [0u8; 32];
        let len = self.config.psk.method().salt_len();
        self.fill(&mut bytes[..len])?;
        Ok(Salt::new(&bytes[..len]))
    }

    pub(crate) fn random_u64(&self) -> io::Result<u64> {
        let mut bytes = [0u8; 8];
        self.fill(&mut bytes)?;
        Ok(u64::from_ne_bytes(bytes))
    }

    fn fill(&self, buf: &mut [u8]) -> io::Result<()> {
        self.rng
            .fill(buf)
            .map_err(|_| io::Error::other("system random number generator failed"))
    }
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

/// Unix time in seconds, as SIP022 timestamps use.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Aborts a task when dropped.
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sockets bound for every configured address, before serving starts.
#[derive(Debug)]
pub struct Listeners {
    tcp: Vec<std::net::TcpListener>,
    udp: Vec<std::net::UdpSocket>,
}

impl Listeners {
    /// Binds TCP, and UDP when enabled, on every listen address.
    ///
    /// # Errors
    /// Any bind failed.
    pub fn bind(config: &Config) -> io::Result<Self> {
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for &addr in &config.listen {
            tcp.push(
                ssp_net::tcp_listener(addr, config.tcp.fast_open)
                    .map_err(|e| io::Error::new(e.kind(), format!("tcp {addr}: {e}")))?,
            );
            if config.udp.enabled {
                udp.push(
                    ssp_net::udp_socket(addr)
                        .map_err(|e| io::Error::new(e.kind(), format!("udp {addr}: {e}")))?,
                );
            }
        }
        Ok(Self { tcp, udp })
    }

    /// Bound TCP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn tcp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.tcp
            .iter()
            .map(std::net::TcpListener::local_addr)
            .collect()
    }

    /// Bound UDP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn udp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.udp
            .iter()
            .map(std::net::UdpSocket::local_addr)
            .collect()
    }

    /// Serves until `shutdown` resolves, then waits briefly for open connections.
    /// Must run inside a `tokio::task::LocalSet`.
    ///
    /// # Errors
    /// Registering a socket with the runtime failed.
    pub async fn serve(self, config: Config, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let dns_servers = dns_servers(&config)?;
        let server = Rc::new(Server::new(config, dns_servers));
        let mut tasks = Vec::new();
        for listener in self.tcp {
            let listener = TcpListener::from_std(listener)?;
            tasks.push(AbortOnDrop(tokio::task::spawn_local(tcp::accept_loop(
                Rc::clone(&server),
                listener,
            ))));
        }
        for socket in self.udp {
            let socket = Rc::new(UdpSocket::from_std(socket)?);
            tasks.push(AbortOnDrop(tokio::task::spawn_local(udp::serve(
                Rc::clone(&server),
                socket,
            ))));
        }
        tasks.push(AbortOnDrop(tokio::task::spawn_local(summaries(Rc::clone(
            &server,
        )))));
        let remotes = server.config.route.remotes.clone();
        if !remotes.is_empty() {
            let tls = if remotes.iter().any(|r| r.url.https) {
                Some(fetch::tls_connector(fetch::CA_BUNDLE).map_err(io::Error::other)?)
            } else {
                None
            };
            for remote in remotes {
                tasks.push(AbortOnDrop(tokio::task::spawn_local(keep_updated(
                    Rc::clone(&server),
                    remote,
                    tls.clone(),
                ))));
            }
        }
        info!(
            listen = ?server.config.listen,
            method = %server.config.psk.method(),
            udp = server.config.udp.enabled,
            dns = ?server.resolver.servers(),
            "serving"
        );

        shutdown.await;
        drop(tasks);
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while server.stats.tcp_open.get() > 0 && Instant::now() < deadline {
            sleep(Duration::from_millis(50)).await;
        }
        let left = server.stats.tcp_open.get();
        if left > 0 {
            warn!(connections = left, "stopping with connections still open");
        }
        info!("stopped");
        Ok(())
    }
}

/// The configured DNS servers, or those of /etc/resolv.conf.
fn dns_servers(config: &Config) -> io::Result<Vec<SocketAddr>> {
    if !config.dns.servers.is_empty() {
        return Ok(config.dns.servers.iter().map(|s| s.0).collect());
    }
    let text = std::fs::read_to_string(RESOLV_CONF)
        .map_err(|e| io::Error::new(e.kind(), format!("{RESOLV_CONF}: {e}; set dns.servers")))?;
    let servers: Vec<SocketAddr> = ssp_dns::nameservers(&text)
        .into_iter()
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no nameserver in {RESOLV_CONF}; set dns.servers"),
        ));
    }
    Ok(servers)
}

/// Retry delay after a failed download, capped by the update interval.
const RETRY_AFTER: Duration = Duration::from_mins(5);

/// Downloads a remote rule-set when its copy is missing or older than the
/// update interval, then on every interval; a valid download replaces the
/// set in the router and the copy on disk. Failures keep what was there.
async fn keep_updated(server: Rc<Server>, remote: Remote, tls: Option<TlsConnector>) {
    let age = std::fs::metadata(&remote.cache)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok());
    let mut wait = age.map_or(Duration::ZERO, |age| {
        remote.update_interval.saturating_sub(age)
    });
    let mut etag = age
        .and_then(|_| std::fs::read_to_string(&remote.etag).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    loop {
        sleep(wait).await;
        wait = remote.update_interval;
        match fetch::fetch(&server, tls.as_ref(), &remote.url, etag.as_deref()).await {
            Ok(Fetched::NotModified) => {
                debug!(tag = %remote.tag, "rule-set unchanged");
                // Mark the copy fresh so a restart does not download again.
                let _ = std::fs::File::options()
                    .append(true)
                    .open(&remote.cache)
                    .and_then(|f| f.set_modified(SystemTime::now()));
            }
            Ok(Fetched::Body {
                body,
                etag: new_etag,
            }) => match parse_set(&body, remote.binary) {
                Ok(set) => {
                    let rules = set.len();
                    server.set_rule_set(remote.index, set);
                    if let Err(e) = store(&remote, &body, new_etag.as_deref()) {
                        warn!(tag = %remote.tag, error = %e, "rule-set updated but not saved");
                    }
                    etag = new_etag;
                    info!(tag = %remote.tag, rules, bytes = body.len(), "rule-set updated");
                }
                Err(e) => {
                    warn!(tag = %remote.tag, error = %e, "downloaded rule-set is invalid; keeping the old one");
                    wait = RETRY_AFTER.min(remote.update_interval);
                }
            },
            Err(e) => {
                warn!(tag = %remote.tag, url = %remote.url, error = %e, "rule-set download failed");
                wait = RETRY_AFTER.min(remote.update_interval);
            }
        }
    }
}

/// Writes the copy and its `ETag`, each through a temporary file and a rename.
fn store(remote: &Remote, body: &[u8], etag: Option<&str>) -> io::Result<()> {
    if let Some(dir) = remote.cache.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let replace = |path: &std::path::Path, bytes: &[u8]| {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, path)
    };
    replace(&remote.cache, body)?;
    match etag {
        Some(etag) => replace(&remote.etag, etag.as_bytes()),
        None => match std::fs::remove_file(&remote.etag) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

async fn summaries(server: Rc<Server>) {
    loop {
        sleep(SUMMARY_INTERVAL).await;
        let stats = &server.stats;
        let tcp = stats.tcp_rejected.take_summary();
        let udp = stats.udp_rejected.take_summary();
        if tcp.is_some() || udp.is_some() {
            info!(
                tcp = tcp.as_deref().unwrap_or("none"),
                udp = udp.as_deref().unwrap_or("none"),
                "rejected in the last {} min",
                SUMMARY_INTERVAL.as_secs() / 60
            );
        }
    }
}
