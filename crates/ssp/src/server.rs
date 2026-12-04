//! Shared server state, listeners, reloading and the top-level task.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    io,
    net::SocketAddr,
    pin::pin,
    rc::Rc,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use ss2022::{Method, Salt, replay::SaltPool, udp::HeaderKey};
use ssp_net::TcpOptions;
use ssp_route::{Router, RuleSet};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep},
};
use tracing::{info, warn};

use crate::{
    config::Config, dns::Resolver, notify, route::FloodGuard, stats::Stats, tcp, udp, upkeep,
};

/// How long shutdown waits for open TCP connections to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Interval of the rejected-traffic summary.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

/// State kept for the life of the process: counters, replay protection and
/// connection IDs survive reloads.
pub(crate) struct Server {
    pub(crate) salts: RefCell<SaltPool>,
    pub(crate) stats: Stats,
    /// Bytes of UDP datagrams held while their routes are decided, across
    /// all sessions; see `udp::MAX_QUEUED_TOTAL`.
    pub(crate) udp_queued: Rc<Cell<usize>>,
    live: RefCell<Rc<Live>>,
    rng: SystemRandom,
    next_id: Cell<u64>,
}

/// Everything a reload replaces at once. Work that starts takes the
/// generation in force and keeps it until it no longer needs it.
pub(crate) struct Live {
    pub(crate) config: Config,
    pub(crate) header_key: HeaderKey,
    pub(crate) tcp_options: TcpOptions,
    /// Kept across reloads that leave the DNS settings alone, cache included.
    pub(crate) resolver: Rc<Resolver>,
    /// Counts by rule index, so it belongs to one rule list.
    pub(crate) flood: FloodGuard,
    /// Rules with their rule-sets; replaced whole when a set updates.
    router: RefCell<Rc<Router>>,
}

impl Live {
    fn new(mut config: Config, resolver: Rc<Resolver>) -> Self {
        let tcp = &config.tcp;
        let tcp_options = TcpOptions {
            keepalive: tcp.keepalive.nonzero(),
            keepalive_interval: tcp.keepalive_interval.get(),
            keepalive_retries: tcp.keepalive_retries,
        };
        // Taken out so the config does not keep replaced rule-sets alive.
        let router = std::mem::take(&mut config.route.router);
        Self {
            header_key: HeaderKey::new(&config.psk),
            tcp_options,
            resolver,
            flood: FloodGuard::default(),
            router: RefCell::new(Rc::new(router)),
            config,
        }
    }

    /// The rules in force; a decision keeps the snapshot it started with.
    pub(crate) fn router(&self) -> Rc<Router> {
        Rc::clone(&self.router.borrow())
    }

    pub(crate) fn set_rule_set(&self, index: usize, set: RuleSet) {
        let mut router = (**self.router.borrow()).clone();
        router.set_rule_set(index, Arc::new(set));
        *self.router.borrow_mut() = Rc::new(router);
    }
}

impl Server {
    fn new(live: Rc<Live>) -> Self {
        Self {
            salts: RefCell::new(SaltPool::new(live.config.limits.salt_pool, now())),
            stats: Stats::default(),
            udp_queued: Rc::default(),
            live: RefCell::new(live),
            rng: SystemRandom::new(),
            next_id: Cell::new(1),
        }
    }

    /// The configuration generation in force.
    pub(crate) fn live(&self) -> Rc<Live> {
        Rc::clone(&self.live.borrow())
    }

    /// Short per-connection ID for log lines.
    pub(crate) fn next_id(&self) -> u64 {
        let id = self.next_id.get();
        self.next_id.set(id.wrapping_add(1));
        id
    }

    pub(crate) fn random_salt(&self, method: Method) -> io::Result<Salt> {
        let mut bytes = [0u8; 32];
        let len = method.salt_len();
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

type Request = (Config, oneshot::Sender<Result<(), String>>);

/// Hands new configurations to a running server.
#[derive(Debug, Clone)]
pub struct Reloader(mpsc::UnboundedSender<Request>);

/// The serving end of a [`Reloader`].
#[derive(Debug)]
pub struct Reloads(mpsc::UnboundedReceiver<Request>);

/// A connected [`Reloader`] and [`Reloads`].
#[must_use]
pub fn reloader() -> (Reloader, Reloads) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Reloader(tx), Reloads(rx))
}

impl Reloader {
    /// Switches the running server to `config`: all of it, or on error none
    /// of it. Open connections and UDP sessions carry on.
    ///
    /// # Errors
    /// A new listen address could not be bound, no DNS server is known, or
    /// the server is not running.
    pub async fn reload(&self, config: Config) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let stopped = || "server is not running".to_owned();
        self.0.send((config, tx)).map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }
}

/// Sockets bound for every configured address, before serving starts.
#[derive(Debug)]
pub struct Listeners {
    bound: Vec<Bound>,
}

#[derive(Debug)]
struct Bound {
    /// As configured, which reloads compare against.
    addr: SocketAddr,
    tcp: std::net::TcpListener,
    udp: Option<std::net::UdpSocket>,
}

fn bind_tcp(addr: SocketAddr, fast_open: u32) -> io::Result<std::net::TcpListener> {
    ssp_net::tcp_listener(addr, fast_open)
        .map_err(|e| io::Error::new(e.kind(), format!("tcp {addr}: {e}")))
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    ssp_net::udp_socket(addr).map_err(|e| io::Error::new(e.kind(), format!("udp {addr}: {e}")))
}

impl Listeners {
    /// Binds TCP, and UDP when enabled, on every listen address.
    ///
    /// # Errors
    /// Any bind failed.
    pub fn bind(config: &Config) -> io::Result<Self> {
        let bound = config
            .listen
            .iter()
            .map(|&addr| {
                Ok(Bound {
                    addr,
                    tcp: bind_tcp(addr, config.tcp.fast_open)?,
                    udp: config.udp.enabled.then(|| bind_udp(addr)).transpose()?,
                })
            })
            .collect::<io::Result<_>>()?;
        Ok(Self { bound })
    }

    /// Bound TCP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn tcp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.bound.iter().map(|b| b.tcp.local_addr()).collect()
    }

    /// Bound UDP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn udp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.bound
            .iter()
            .filter_map(|b| b.udp.as_ref().map(std::net::UdpSocket::local_addr))
            .collect()
    }

    /// Serves until `shutdown` resolves, applying configurations that arrive
    /// on `reloads`, then waits briefly for open connections. `config` must
    /// be the one these listeners were bound for. Must run inside a
    /// `tokio::task::LocalSet`.
    ///
    /// # Errors
    /// No DNS server is known, or registering a socket with the runtime failed.
    pub async fn serve(
        self,
        config: Config,
        mut reloads: Reloads,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let resolver = Rc::new(Resolver::new(&config.dns, dns_servers(&config)?));
        let tls = upkeep::tls_for(&config)?;
        let live = Rc::new(Live::new(config, resolver));
        let server = Rc::new(Server::new(Rc::clone(&live)));
        let mut running = Running {
            server: Rc::clone(&server),
            slots: Vec::new(),
            upkeep: upkeep::start(&live, tls.as_ref()),
        };
        for bound in self.bound {
            let tcp = Rc::new(TcpListener::from_std(bound.tcp)?);
            let udp = bound.udp.map(UdpSocket::from_std).transpose()?;
            running.open(bound.addr, tcp);
            if let Some(udp) = udp {
                running.open_udp(bound.addr, Rc::new(udp));
            }
        }
        let _summaries = AbortOnDrop(tokio::task::spawn_local(summaries(Rc::clone(&server))));
        info!(
            listen = ?live.config.listen,
            method = %live.config.psk.method(),
            udp = live.config.udp.enabled,
            dns = ?live.resolver.servers(),
            "serving"
        );
        drop(live);
        notify::ready();

        let mut shutdown = pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                Some((config, reply)) = reloads.0.recv() => {
                    let result = running.reload(config).map_err(|e| e.to_string());
                    let _ = reply.send(result);
                }
            }
        }
        notify::stopping();
        drop(running);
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

/// One listen address with its serving tasks.
struct Slot {
    addr: SocketAddr,
    tcp: Rc<TcpListener>,
    _accept: AbortOnDrop,
    udp: Option<AbortOnDrop>,
}

/// The listeners and per-generation tasks of a serving server.
struct Running {
    server: Rc<Server>,
    slots: Vec<Slot>,
    /// Rule-set downloads and file watches for the generation in force.
    upkeep: Vec<AbortOnDrop>,
}

impl Running {
    fn open(&mut self, addr: SocketAddr, tcp: Rc<TcpListener>) {
        let accept =
            tokio::task::spawn_local(tcp::accept_loop(Rc::clone(&self.server), Rc::clone(&tcp)));
        self.slots.push(Slot {
            addr,
            tcp,
            _accept: AbortOnDrop(accept),
            udp: None,
        });
    }

    fn open_udp(&mut self, addr: SocketAddr, socket: Rc<UdpSocket>) {
        let task = tokio::task::spawn_local(udp::serve(Rc::clone(&self.server), socket));
        if let Some(slot) = self.slots.iter_mut().find(|s| s.addr == addr) {
            slot.udp = Some(AbortOnDrop(task));
        }
    }

    /// Everything that can fail (DNS servers, TLS roots, binding new
    /// addresses) happens before anything changes. Closing a listen address
    /// leaves its accepted TCP connections open; its UDP sessions end.
    fn reload(&mut self, config: Config) -> io::Result<()> {
        let old = self.server.live();
        let servers = dns_servers(&config)?;
        let tls = upkeep::tls_for(&config)?;
        let mut new_tcp = Vec::new();
        let mut new_udp = Vec::new();
        for &addr in &config.listen {
            let slot = self.slots.iter().find(|s| s.addr == addr);
            if slot.is_none() {
                let tcp = bind_tcp(addr, config.tcp.fast_open)?;
                new_tcp.push((addr, Rc::new(TcpListener::from_std(tcp)?)));
            }
            if config.udp.enabled && slot.is_none_or(|s| s.udp.is_none()) {
                new_udp.push((addr, Rc::new(UdpSocket::from_std(bind_udp(addr)?)?)));
            }
        }

        let resolver = if old.config.dns == config.dns && *old.resolver.servers() == *servers {
            Rc::clone(&old.resolver)
        } else {
            Rc::new(Resolver::new(&config.dns, servers))
        };
        if old.config.tcp.fast_open != config.tcp.fast_open {
            for slot in &self.slots {
                if let Err(e) = ssp_net::set_fast_open(&*slot.tcp, config.tcp.fast_open) {
                    warn!(listen = %slot.addr, error = %e, "fast_open unchanged on this listener");
                }
            }
        }
        self.server
            .salts
            .borrow_mut()
            .set_capacity(config.limits.salt_pool);
        let live = Rc::new(Live::new(config, resolver));
        *self.server.live.borrow_mut() = Rc::clone(&live);
        drop(old);

        let listen = &live.config.listen;
        self.slots.retain(|s| listen.contains(&s.addr));
        if !live.config.udp.enabled {
            for slot in &mut self.slots {
                slot.udp = None;
            }
        }
        for (addr, tcp) in new_tcp {
            self.open(addr, tcp);
        }
        for (addr, socket) in new_udp {
            self.open_udp(addr, socket);
        }
        self.upkeep = upkeep::start(&live, tls.as_ref());
        info!(
            listen = ?live.config.listen,
            udp = live.config.udp.enabled,
            dns = ?live.resolver.servers(),
            "configuration reloaded"
        );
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
