//! What the relays share, for the life of the process.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use ss2022::{replay::SaltPool, udp::HeaderKey};
use ssp_net::TcpOptions;
use tokio::task::JoinHandle;

use crate::{config::Config, conns::Registry, dns::Resolver, stats::Stats, time::unix_time};

/// The configuration in force, and what survives its reloads: counters,
/// replay protection and connection IDs.
pub(crate) struct State {
    live: RefCell<Rc<Live>>,
    pub(crate) stats: Stats,
    /// Relayed TCP connections and UDP sessions, for `ssp conns`.
    pub(crate) conns: Rc<Registry>,
    pub(crate) salts: RefCell<SaltPool>,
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
}

/// Aborts a task when dropped.
pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}
