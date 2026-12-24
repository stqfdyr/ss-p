//! What the relays share, for the life of the process.

use std::{
    cell::{Cell, RefCell},
    io,
    rc::Rc,
    time::{SystemTime, UNIX_EPOCH},
};

use ring::rand::{SecureRandom, SystemRandom};
use ss2022::{Method, Salt, replay::SaltPool, udp::HeaderKey};
use ssp_net::TcpOptions;
use tokio::task::JoinHandle;

use crate::{config::Config, conns::Registry, dns::Resolver, stats::Stats};

/// The configuration in force, and what survives its reloads: counters,
/// replay protection and connection IDs.
pub(crate) struct State {
    live: RefCell<Rc<Live>>,
    pub(crate) stats: Stats,
    /// Relayed TCP connections and UDP sessions, for `ssp conns`.
    pub(crate) conns: Rc<Registry>,
    pub(crate) salts: RefCell<SaltPool>,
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
}

impl Live {
    pub(crate) fn new(config: Config, resolver: Rc<Resolver>) -> Self {
        let tcp = &config.tcp;
        let tcp_options = TcpOptions {
            keepalive: tcp.keepalive.nonzero(),
            keepalive_interval: tcp.keepalive_interval.get(),
            keepalive_retries: tcp.keepalive_retries,
        };
        Self {
            header_key: HeaderKey::new(&config.psk),
            tcp_options,
            resolver,
            config,
        }
    }
}

impl State {
    pub(crate) fn new(live: Rc<Live>) -> Self {
        let salts = SaltPool::new(live.config.limits.salt_pool, unix_time());
        Self {
            live: RefCell::new(live),
            stats: Stats::default(),
            conns: Rc::default(),
            salts: RefCell::new(salts),
            rng: SystemRandom::new(),
            next_id: Cell::new(1),
        }
    }

    /// The configuration generation in force.
    pub(crate) fn live(&self) -> Rc<Live> {
        Rc::clone(&self.live.borrow())
    }

    /// Puts a new generation in force.
    pub(crate) fn replace(&self, live: Rc<Live>) {
        self.salts
            .borrow_mut()
            .set_capacity(live.config.limits.salt_pool);
        *self.live.borrow_mut() = live;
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
        self.rng
            .fill(buf)
            .map_err(|_| io::Error::other("system random number generator failed"))
    }
}

/// Unix time in seconds, as SIP022 timestamps use.
pub(crate) fn unix_time() -> u64 {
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
