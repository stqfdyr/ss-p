//! Shared server state, listeners, reloading and the top-level task.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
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
    net::{TcpListener, UdpSocket, UnixListener},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, sleep},
};
use tokio_rustls::TlsConnector;
use tracing::{error, info, warn};

use crate::{
    config::{self, Config, LogLevel},
    conns::Registry,
    control::{self, Control, ReloadStatus},
    dns::Resolver,
    logging, notify,
    route::FloodGuard,
    stats::{self, Stats, Totals},
    tcp, udp,
    upkeep::{self, SetHandle},
};

/// How long shutdown waits for open TCP connections to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// Interval of the `stats` line.
const STATS_INTERVAL: Duration = Duration::from_secs(600);
/// Batch size for random wire salts and UDP session IDs; amortizes `getrandom`
/// syscalls without keeping secret material (only public salts/IDs draw here).
const ENTROPY_POOL_LEN: usize = 4096;

/// Single-threaded batch buffer over `SystemRandom` for public salts and
/// session IDs. Consumed slices and dropped remainders are cleared.
struct EntropyPool {
    rng: SystemRandom,
    buf: Box<[u8; ENTROPY_POOL_LEN]>,
    pos: usize,
}

impl EntropyPool {
    fn new() -> Self {
        Self {
            rng: SystemRandom::new(),
            buf: Box::new([0u8; ENTROPY_POOL_LEN]),
            pos: ENTROPY_POOL_LEN,
        }
    }

    fn fill(&mut self, dst: &mut [u8]) -> io::Result<()> {
        if dst.len() > self.buf.len() {
            return self
                .rng
                .fill(dst)
                .map_err(|_| io::Error::other("system random number generator failed"));
        }
        if self.buf.len() - self.pos < dst.len() {
            self.rng
                .fill(&mut self.buf[..])
                .map_err(|_| io::Error::other("system random number generator failed"))?;
            self.pos = 0;
        }
        let end = self.pos + dst.len();
        dst.copy_from_slice(&self.buf[self.pos..end]);
        self.buf[self.pos..end].fill(0);
        self.pos = end;
        Ok(())
    }
}

impl Drop for EntropyPool {
    fn drop(&mut self) {
        self.buf.fill(0);
    }
}

/// State kept for the life of the process: counters, replay protection and
/// connection IDs survive reloads.
pub(crate) struct Server {
    pub(crate) salts: RefCell<SaltPool>,
    pub(crate) stats: Stats,
    /// UDP sessions of every listener.
    pub(crate) udp: udp::Relay,
    /// Relayed TCP connections and UDP sessions, for `ssp conns`.
    pub(crate) conns: Rc<Registry>,
    live: RefCell<Rc<Live>>,
    pub(crate) started: Instant,
    entropy: RefCell<EntropyPool>,
    next_id: Cell<u64>,
    /// TCP connections not yet authenticated, evictable at the connection limit.
    pub(crate) tcp_pending: crate::tcp::Pending,
    /// Shared scratch buffers borrowed synchronously during TCP polls so idle
    /// connections hold zero user-space transfer buffers.
    pub(crate) tcp_scratch: crate::tcp::Scratch,
    /// The log level in force: the configured one, or one set through the
    /// control socket since the last reload.
    pub(crate) log_level: Cell<LogLevel>,
    pub(crate) reloads: RefCell<ReloadStatus>,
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
    /// Each rule-set's upkeep state, by index in the router; filled when
    /// the generation's upkeep starts.
    pub(crate) sets: RefCell<Vec<SetHandle>>,
}

fn tcp_options(config: &Config) -> TcpOptions {
    let tcp = &config.tcp;
    TcpOptions {
        keepalive: tcp.keepalive.nonzero(),
        keepalive_interval: tcp.keepalive_interval.get(),
        keepalive_retries: tcp.keepalive_retries,
    }
}

impl Live {
    pub(crate) fn new(mut config: Config, resolver: Rc<Resolver>) -> Self {
        let tcp_options = tcp_options(&config);
        // Taken out so the config does not keep replaced rule-sets alive.
        let router = std::mem::take(&mut config.route.router);
        Self {
            header_key: HeaderKey::new(&config.psk),
            tcp_options,
            resolver,
            flood: FloodGuard::default(),
            router: RefCell::new(Rc::new(router)),
            sets: RefCell::new(Vec::new()),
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
    #[cfg(test)]
    pub(crate) fn for_test(live: Rc<Live>) -> Self {
        Self::new(live)
    }

    fn new(live: Rc<Live>) -> Self {
        let level = live.config.log.level;
        Self {
            salts: RefCell::new(SaltPool::new(live.config.limits.salt_pool, now())),
            stats: Stats::default(),
            udp: udp::Relay::new(),
            conns: Rc::default(),
            live: RefCell::new(live),
            started: Instant::now(),
            entropy: RefCell::new(EntropyPool::new()),
            next_id: Cell::new(1),
            tcp_pending: crate::tcp::Pending::default(),
            tcp_scratch: crate::tcp::Scratch::new(),
            log_level: Cell::new(level),
            reloads: RefCell::new(ReloadStatus {
                count: 0,
                last_at: None,
                last_error: None,
            }),
        }
    }

    /// The configuration generation in force.
    pub(crate) fn live(&self) -> Rc<Live> {
        Rc::clone(&self.live.borrow())
    }

    /// Per-connection ID: it tags log lines and is the key `ssp conns`
    /// lists and closes by. TCP connections and UDP sessions share the sequence.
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
        self.entropy.borrow_mut().fill(buf)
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

type Reply = oneshot::Sender<Result<(), String>>;

#[derive(Debug)]
enum Request {
    /// Apply this configuration.
    Apply(Box<Config>, Reply),
    /// Load the file the running configuration came from, and apply it.
    Load(Reply),
}

/// Hands new configurations to a running server.
#[derive(Debug, Clone)]
pub struct Reloader(mpsc::UnboundedSender<Request>);

/// The serving end of a [`Reloader`].
#[derive(Debug)]
pub struct Reloads {
    rx: mpsc::UnboundedReceiver<Request>,
    /// For the control socket's own [`Reloader`].
    tx: mpsc::UnboundedSender<Request>,
}

/// A connected [`Reloader`] and [`Reloads`].
#[must_use]
pub fn reloader() -> (Reloader, Reloads) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Reloader(tx.clone()), Reloads { rx, tx })
}

impl Reloader {
    /// Switches the running server to `config`: all of it, or on error none
    /// of it. Open connections and UDP sessions carry on.
    ///
    /// # Errors
    /// A new listen address could not be bound, no DNS server is known, or
    /// the server is not running.
    pub async fn reload(&self, config: Config) -> Result<(), String> {
        self.send(|reply| Request::Apply(Box::new(config), reply))
            .await
    }

    /// Reads the configuration file again and applies it, as SIGHUP does.
    ///
    /// # Errors
    /// The file is invalid, or as for [`Reloader::reload`].
    pub async fn reload_from_disk(&self) -> Result<(), String> {
        self.send(Request::Load).await
    }

    async fn send(&self, request: impl FnOnce(Reply) -> Request) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let stopped = || "server is not running".to_owned();
        self.0.send(request(tx)).map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }
}

/// Sockets bound for every configured address, before serving starts.
#[derive(Debug)]
pub struct Listeners {
    bound: Vec<Bound>,
    control: Option<(PathBuf, std::os::unix::net::UnixListener)>,
}

#[derive(Debug)]
struct Bound {
    /// As configured, which reloads compare against.
    addr: SocketAddr,
    tcp: std::net::TcpListener,
    udp: Option<std::net::UdpSocket>,
}

fn bind_tcp(
    addr: SocketAddr,
    fast_open: u32,
    options: &TcpOptions,
) -> io::Result<std::net::TcpListener> {
    ssp_net::tcp_listener(addr, fast_open, options)
        .map_err(|e| io::Error::new(e.kind(), format!("tcp {addr}: {e}")))
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    ssp_net::udp_listener(addr).map_err(|e| io::Error::new(e.kind(), format!("udp {addr}: {e}")))
}

impl Listeners {
    /// Binds TCP, and UDP when enabled, on every listen address.
    ///
    /// # Errors
    /// Any bind failed.
    pub fn bind(config: &Config) -> io::Result<Self> {
        let tcp_opts = tcp_options(config);
        let bound = config
            .listen
            .iter()
            .map(|&addr| {
                Ok(Bound {
                    addr,
                    tcp: bind_tcp(addr, config.tcp.fast_open, &tcp_opts)?,
                    udp: config.udp.enabled.then(|| bind_udp(addr)).transpose()?,
                })
            })
            .collect::<io::Result<_>>()?;
        let control = config
            .control
            .as_ref()
            .map(|path| control::bind(path).map(|l| (path.clone(), l)))
            .transpose()?;
        Ok(Self { bound, control })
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
            control: None,
            reloader: Reloader(reloads.tx.clone()),
        };
        for bound in self.bound {
            let tcp = Rc::new(TcpListener::from_std(bound.tcp)?);
            let udp = bound.udp.map(UdpSocket::from_std).transpose()?;
            running.open(bound.addr, tcp);
            if let Some(udp) = udp {
                running.open_udp(bound.addr, Rc::new(udp));
            }
        }
        if let Some((path, listener)) = self.control {
            running.open_control(path, UnixListener::from_std(listener)?);
        }
        let _stats = AbortOnDrop(tokio::task::spawn_local(stats_lines(Rc::clone(&server))));
        let _sweeper = AbortOnDrop(tokio::task::spawn_local(udp::sweep(Rc::clone(&server))));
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
                Some(request) = reloads.rx.recv() => {
                    notify::reloading();
                    let (result, reply) = match request {
                        Request::Apply(config, reply) => (running.reload(*config), reply),
                        Request::Load(reply) => (running.load().await, reply),
                    };
                    if let Err(e) = &result {
                        error!(error = %e, "reload failed, keeping the running configuration");
                    }
                    let mut record = server.reloads.borrow_mut();
                    record.count += u64::from(result.is_ok());
                    record.last_at = Some(now());
                    record.last_error = result.as_ref().err().cloned();
                    drop(record);
                    notify::ready();
                    let _ = reply.send(result);
                }
            }
        }
        notify::stopping();
        // Before the listeners close, so the sessions' records say why.
        server.udp.stop();
        drop(running);
        // Held connections only wait out reject_hold; handshakes may be users.
        server.tcp_pending.abort_held();
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while server.stats.tcp_open.get() > 0 && Instant::now() < deadline {
            sleep(Duration::from_millis(50)).await;
        }
        let left = server.stats.tcp_open.get();
        if left > 0 {
            warn!(connections = left, "stopping with connections still open");
        }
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
    control: Option<Control>,
    /// Handed to the control socket.
    reloader: Reloader,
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

    fn open_control(&mut self, path: PathBuf, listener: UnixListener) {
        // The old socket's file goes first: the new one may have the same path.
        self.control = None;
        self.control = Some(Control::start(
            &self.server,
            path,
            listener,
            self.reloader.clone(),
        ));
    }

    /// Loads the file the running configuration came from, off the runtime
    /// thread, and applies it.
    async fn load(&mut self) -> Result<(), String> {
        let path = self
            .server
            .live()
            .config
            .source
            .clone()
            .ok_or("the running configuration was not loaded from a file")?;
        let config = tokio::task::spawn_blocking(move || Config::load(&path))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let warnings = config.route.warnings.clone();
        self.reload(config)?;
        // In the format the reload may have just switched to.
        for warning in &warnings {
            warn!("{warning}");
        }
        Ok(())
    }

    /// Everything that can fail (DNS servers, TLS roots, binding new
    /// addresses and the control socket) happens before anything changes.
    /// Closing a listen address leaves its accepted TCP connections open;
    /// its UDP sessions end.
    fn reload(&mut self, config: Config) -> Result<(), String> {
        self.prepare(config)
            .map_err(|e| e.to_string())
            .map(|ready| self.commit(ready))
    }

    fn prepare(&self, config: Config) -> io::Result<Prepared> {
        let servers = dns_servers(&config)?;
        let tls = upkeep::tls_for(&config)?;
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for &addr in &config.listen {
            let slot = self.slots.iter().find(|s| s.addr == addr);
            // A listener this reload closes is still open while it binds.
            if let Some(old) =
                self.slots.iter().map(|s| s.addr).find(|&old| {
                    !config.listen.contains(&old) && config::clash(old, addr).is_some()
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "listen {addr} clashes with {old}, which stays open until the reload \
                         succeeds: remove {old} in one reload and add {addr} in the next, or restart"
                    ),
                ));
            }
            if slot.is_none() {
                let listener = bind_tcp(addr, config.tcp.fast_open, &tcp_options(&config))?;
                tcp.push((addr, Rc::new(TcpListener::from_std(listener)?)));
            }
            if config.udp.enabled && slot.is_none_or(|s| s.udp.is_none()) {
                udp.push((addr, Rc::new(UdpSocket::from_std(bind_udp(addr)?)?)));
            }
        }
        let current = self.control.as_ref().map(|c| &c.path);
        let control = match &config.control {
            Some(path) if Some(path) != current => {
                // Same path as before is kept as is; a new one must bind now.
                let listener = control::bind(path)?;
                ControlChange::Open(path.clone(), UnixListener::from_std(listener)?)
            }
            None if current.is_some() => ControlChange::Close,
            _ => ControlChange::Keep,
        };
        Ok(Prepared {
            config,
            servers,
            tls,
            tcp,
            udp,
            control,
        })
    }

    fn commit(&mut self, ready: Prepared) {
        let Prepared {
            config,
            servers,
            tls,
            tcp,
            udp,
            control,
        } = ready;
        let old = self.server.live();
        let resolver = if old.config.dns == config.dns && *old.resolver.servers() == *servers {
            Rc::clone(&old.resolver)
        } else {
            Rc::new(Resolver::new(&config.dns, servers))
        };
        let new_tcp_options = tcp_options(&config);
        if old.tcp_options != new_tcp_options {
            for slot in &self.slots {
                if let Err(e) = ssp_net::configure_tcp_listener(&*slot.tcp, &new_tcp_options) {
                    warn!(listen = %slot.addr, error = %e, "tcp socket options unchanged on this listener");
                }
            }
        }
        if old.config.tcp.fast_open != config.tcp.fast_open {
            for slot in &self.slots {
                if let Err(e) = ssp_net::set_fast_open(&*slot.tcp, config.tcp.fast_open) {
                    warn!(listen = %slot.addr, error = %e, "fast_open unchanged on this listener");
                }
            }
        }
        if old.config.psk.as_bytes() != config.psk.as_bytes() {
            info!("psk changed: clients still on the old key are refused");
        }
        // Also undoes a level set through the control socket.
        if self.server.log_level.get() != config.log.level {
            logging::set_level(config.log.level);
            self.server.log_level.set(config.log.level);
        }
        logging::apply(&config.log);
        drop(old);
        self.server
            .salts
            .borrow_mut()
            .set_capacity(config.limits.salt_pool);
        let live = Rc::new(Live::new(config, resolver));
        *self.server.live.borrow_mut() = Rc::clone(&live);

        let listen = &live.config.listen;
        self.slots.retain(|s| listen.contains(&s.addr));
        if !live.config.udp.enabled {
            for slot in &mut self.slots {
                slot.udp = None;
            }
        }
        for (addr, listener) in tcp {
            self.open(addr, listener);
        }
        for (addr, socket) in udp {
            self.open_udp(addr, socket);
        }
        match control {
            ControlChange::Open(path, listener) => self.open_control(path, listener),
            ControlChange::Close => self.control = None,
            ControlChange::Keep => {}
        }
        self.upkeep = upkeep::start(&live, tls.as_ref());
        info!(
            listen = ?live.config.listen,
            udp = live.config.udp.enabled,
            dns = ?live.resolver.servers(),
            "configuration reloaded"
        );
    }
}

/// What a reload needs, gathered before anything changes.
struct Prepared {
    config: Config,
    servers: Vec<SocketAddr>,
    tls: Option<TlsConnector>,
    /// Listeners for new addresses.
    tcp: Vec<(SocketAddr, Rc<TcpListener>)>,
    udp: Vec<(SocketAddr, Rc<UdpSocket>)>,
    control: ControlChange,
}

enum ControlChange {
    Keep,
    Close,
    Open(PathBuf, UnixListener),
}

/// The configured DNS servers, or those of /etc/resolv.conf.
pub(crate) fn dns_servers(config: &Config) -> io::Result<Vec<SocketAddr>> {
    if !config.dns.servers.is_empty() {
        return Ok(config.dns.servers.iter().map(|s| s.0).collect());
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

/// Logs a `stats` line every interval: what is open, what opened and how
/// much was relayed since the last line, and what was rejected. Quiet while
/// nothing is open and nothing happened.
async fn stats_lines(server: Rc<Server>) {
    let stats = &server.stats;
    let mut last = stats.totals();
    loop {
        sleep(STATS_INTERVAL).await;
        let totals = stats.totals();
        let period = totals.since(last);
        last = totals;
        let tcp_rejected = stats.tcp_rejected.take_summary();
        let udp_rejected = stats.udp_rejected.take_summary();
        let (tcp_open, udp_open) = (stats.tcp_open.get(), stats.udp_sessions.get());
        let idle = tcp_open == 0
            && udp_open == 0
            && period == Totals::default()
            && tcp_rejected.is_none()
            && udp_rejected.is_none();
        if idle {
            continue;
        }
        info!(
            interval_s = STATS_INTERVAL.as_secs(),
            tcp_open,
            tcp_new = period.tcp,
            udp_open,
            udp_new = period.udp,
            up = period.up,
            down = period.down,
            tcp_rejected = tcp_rejected.as_deref().unwrap_or("none"),
            udp_rejected = udp_rejected.as_deref().unwrap_or("none"),
            rss = stats::rss_bytes(),
            "stats"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_pool_refills_clears_and_handles_large_requests() {
        let mut pool = EntropyPool::new();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        pool.fill(&mut a).unwrap();
        pool.fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(pool.buf[..64].iter().all(|&byte| byte == 0));

        // Exhaust across the 4 KiB refill boundary.
        let mut chunk = [0u8; 300];
        for _ in 0..20 {
            pool.fill(&mut chunk).unwrap();
        }
        assert!(pool.buf[..pool.pos].iter().all(|&byte| byte == 0));

        // Larger than pool size bypasses the buffer directly.
        let mut big = vec![0u8; ENTROPY_POOL_LEN + 64];
        pool.fill(&mut big).unwrap();
        assert!(big.iter().any(|&byte| byte != 0));
    }
}
