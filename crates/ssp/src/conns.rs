//! Open TCP connections and UDP sessions, listed and closed through the
//! control socket (`ssp conns`).

use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::BTreeMap,
    fmt::Write as _,
    net::SocketAddr,
    rc::{Rc, Weak},
};

use tokio::{task::AbortHandle, time::Instant};

use crate::target::Target;

/// Something `ssp conns` lists and can close.
pub(crate) trait Conn {
    /// One line without the ID: kind, peer, destination, age, traffic.
    fn describe(&self, now: Instant) -> String;
    fn close(&self);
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

    /// One line per connection, oldest first.
    pub(crate) fn list(&self) -> String {
        let now = Instant::now();
        let conns: Vec<(u64, Rc<dyn Conn>)> = self
            .0
            .borrow()
            .iter()
            .filter_map(|(id, c)| c.upgrade().map(|c| (*id, c)))
            .collect();
        let mut out = String::new();
        for (id, conn) in conns {
            let _ = writeln!(out, "{id} {}", conn.describe(now));
        }
        out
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

/// A TCP connection being relayed.
pub(crate) struct TcpConn {
    peer: SocketAddr,
    started: Instant,
    target: OnceCell<Target>,
    pub(crate) up: Cell<u64>,
    pub(crate) down: Cell<u64>,
    /// Set right after the connection's task is spawned.
    pub(crate) task: OnceCell<AbortHandle>,
}

impl TcpConn {
    pub(crate) fn new(peer: SocketAddr) -> Self {
        Self {
            peer,
            started: Instant::now(),
            target: OnceCell::new(),
            up: Cell::new(0),
            down: Cell::new(0),
            task: OnceCell::new(),
        }
    }

    pub(crate) fn set_target(&self, target: Target) {
        let _ = self.target.set(target);
    }
}

impl Conn for TcpConn {
    fn describe(&self, now: Instant) -> String {
        let target = self
            .target
            .get()
            .map_or_else(|| "-".to_owned(), ToString::to_string);
        format!(
            "tcp {} -> {target} age={}s up={} down={}",
            self.peer,
            now.duration_since(self.started).as_secs(),
            self.up.get(),
            self.down.get()
        )
    }

    fn close(&self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;

    impl Conn for Fake {
        fn describe(&self, _: Instant) -> String {
            "fake".to_owned()
        }
        fn close(&self) {}
    }

    #[test]
    fn entries_leave_with_their_registration() {
        let registry = Rc::new(Registry::default());
        let conn: Rc<dyn Conn> = Rc::new(Fake);
        let registration = registry.add(7, Rc::downgrade(&conn));
        assert_eq!(registry.list(), "7 fake\n");
        assert!(registry.close(7));
        assert!(!registry.close(8));
        drop(registration);
        assert!(registry.0.borrow().is_empty());
        assert_eq!(registry.list(), "");
    }
}
