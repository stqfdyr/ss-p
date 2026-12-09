//! Open TCP connections and UDP sessions, listed and closed through the
//! control socket (`ssp conns`).

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    net::SocketAddr,
    rc::{Rc, Weak},
};

use ssp_net::Congestion;
use tokio::{task::AbortHandle, time::Instant};

use crate::{
    control::{ConnInfo, Transport},
    target::Target,
};

/// Something `ssp conns` lists and can close.
pub(crate) trait Conn {
    /// How `ssp conns` shows it, listed under `id`.
    fn info(&self, id: u64, now: Instant) -> ConnInfo;
    fn close(&self);
    /// TCP: the congestion control algorithm of the client connection.
    fn congestion(&self) -> Option<Congestion> {
        None
    }
}

/// Every listed connection by ID; entries leave when their [`Registration`] drops.
#[derive(Default)]
pub(crate) struct Registry(RefCell<BTreeMap<u64, Weak<dyn Conn>>>);

impl Registry {
    /// Lists `conn` under `id` for as long as the guard lives.
    pub(crate) fn add(self: &Rc<Self>, id: u64, conn: Weak<dyn Conn>) -> Registration {
        self.0.borrow_mut().insert(id, conn);
        Registration {
            registry: Rc::clone(self),
            id,
        }
    }

    /// Every connection, oldest first.
    pub(crate) fn list(&self) -> Vec<ConnInfo> {
        let now = Instant::now();
        let conns: Vec<(u64, Rc<dyn Conn>)> = self
            .0
            .borrow()
            .iter()
            .filter_map(|(id, c)| c.upgrade().map(|c| (*id, c)))
            .collect();
        conns
            .into_iter()
            .map(|(id, conn)| conn.info(id, now))
            .collect()
    }

    /// Listed connections by congestion control algorithm; those without
    /// one (UDP, or a TCP connection whose algorithm could not be read) are
    /// left out.
    pub(crate) fn congestion(&self) -> BTreeMap<String, usize> {
        // Not borrowed while the upgraded connections drop: a session's
        // drop removes its entry.
        let conns: Vec<Rc<dyn Conn>> = self.0.borrow().values().filter_map(Weak::upgrade).collect();
        let mut counts = BTreeMap::<Congestion, usize>::new();
        for congestion in conns.iter().filter_map(|c| c.congestion()) {
            *counts.entry(congestion).or_default() += 1;
        }
        counts
            .into_iter()
            .map(|(congestion, n)| (congestion.to_string(), n))
            .collect()
    }

    /// Closes the connection with this ID; false when there is none.
    pub(crate) fn close(&self, id: u64) -> bool {
        // Not borrowed while closing: the close removes the entry.
        let conn = self.0.borrow().get(&id).and_then(Weak::upgrade);
        conn.map(|c| c.close()).is_some()
    }
}

/// Removes its entry from the registry when dropped.
pub(crate) struct Registration {
    registry: Rc<Registry>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.registry.0.borrow_mut().remove(&self.id);
    }
}

/// A TCP connection being relayed. Allocated only after authentication so
/// unauthenticated probes never enter the registry or allocate connection state.
pub(crate) struct TcpConn {
    pub(crate) peer: SocketAddr,
    /// Read once on authentication: ssp never changes it (see
    /// [`ssp_net::tcp_congestion`] for who else can).
    congestion: Option<Congestion>,
    /// When it was accepted.
    pub(crate) started: Instant,
    target: Target,
    pub(crate) up: Cell<u64>,
    pub(crate) down: Cell<u64>,
    task: Option<AbortHandle>,
}

impl TcpConn {
    pub(crate) const fn new(
        peer: SocketAddr,
        started: Instant,
        target: Target,
        congestion: Option<Congestion>,
        task: Option<AbortHandle>,
    ) -> Self {
        Self {
            peer,
            congestion,
            started,
            target,
            up: Cell::new(0),
            down: Cell::new(0),
            task,
        }
    }

    /// What the client asked for.
    pub(crate) const fn target(&self) -> &Target {
        &self.target
    }
}

impl Conn for TcpConn {
    fn info(&self, id: u64, now: Instant) -> ConnInfo {
        ConnInfo {
            id,
            transport: Transport::Tcp,
            peer: self.peer,
            target: Some(self.target.to_string()),
            age_secs: now.duration_since(self.started).as_secs(),
            idle_secs: None,
            up: self.up.get(),
            down: self.down.get(),
            session: None,
            congestion: self.congestion.map(|c| c.to_string()),
        }
    }

    fn close(&self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }

    fn congestion(&self) -> Option<Congestion> {
        self.congestion
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;

    impl Conn for Fake {
        fn info(&self, id: u64, _: Instant) -> ConnInfo {
            ConnInfo {
                id,
                transport: Transport::Tcp,
                peer: SocketAddr::from(([192, 0, 2, 1], 1)),
                target: None,
                age_secs: 0,
                idle_secs: None,
                up: 0,
                down: 0,
                session: None,
                congestion: None,
            }
        }
        fn close(&self) {}
    }

    #[test]
    fn entries_leave_with_their_registration() {
        let registry = Rc::new(Registry::default());
        let conn: Rc<dyn Conn> = Rc::new(Fake);
        let registration = registry.add(7, Rc::downgrade(&conn));
        let ids: Vec<u64> = registry.list().iter().map(|c| c.id).collect();
        assert_eq!(ids, [7]);
        assert!(registry.close(7));
        assert!(!registry.close(8));
        drop(registration);
        assert!(registry.0.borrow().is_empty());
        assert_eq!(registry.list(), Vec::<ConnInfo>::new());
    }
}
