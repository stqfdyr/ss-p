//! Shared server state, listener setup and the top-level task.

use std::{
    cell::{Cell, RefCell},
    future::Future,
    io,
    net::SocketAddr,
    rc::Rc,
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
use tracing::{info, warn};

use crate::{config::Config, stats::Stats, tcp, udp};

/// How long shutdown waits for open TCP connections to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// Interval of the rejected-traffic summary.
const SUMMARY_INTERVAL: Duration = Duration::from_secs(600);

pub(crate) struct Server {
    pub(crate) config: Config,
    pub(crate) header_key: HeaderKey,
    pub(crate) salts: RefCell<SaltPool>,
    pub(crate) stats: Stats,
    pub(crate) tcp_options: TcpOptions,
    rng: SystemRandom,
    next_id: Cell<u64>,
}

impl Server {
    fn new(config: Config) -> Self {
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
            rng: SystemRandom::new(),
            next_id: Cell::new(1),
            config,
        }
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
        let server = Rc::new(Server::new(config));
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
        info!(
            listen = ?server.config.listen,
            method = %server.config.psk.method(),
            udp = server.config.udp.enabled,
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
