//! TCP: accepting connections, the handshake, and what a failed one meets.

mod conn;
mod relay;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    net::SocketAddr,
    rc::{Rc, Weak},
    time::Duration,
};

use ss2022::{
    Method, TAG_LEN,
    tcp::{RequestHead, request_fixed_len},
};
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpListener, TcpStream},
    task::AbortHandle,
    time::{Instant, sleep, timeout_at},
};
use tracing::{debug, warn};

use self::{
    conn::{End, Record, TcpConn},
    relay::{Accepted, ReadAhead, Upload, relay},
};
use crate::{
    dns,
    state::{Live, State},
    stats::{Counted, Reject, Rejection, add},
    target::{Target, unmap},
    time::unix_time,
};

/// Descriptors beside those of connections and UDP sessions: DNS queries, those
/// of a resolver just replaced by a reload too; listeners, control clients, the
/// log, the runtime's own.
pub(crate) const UNCOUNTED_FILES: usize = 2 * dns::MAX_INFLIGHT + 64;

/// Every listener's connections: the shared state, and those that have not
/// authenticated, evictable at the connection limit or where descriptors run
/// short of it.
pub(crate) struct Relay {
    state: Rc<State>,
    pending: Pending,
    /// Descriptors there are for connections and UDP sessions.
    pub(crate) open_files: Cell<usize>,
}

impl Relay {
    pub(crate) fn new(state: Rc<State>, open_files: usize) -> Self {
        Self {
            state,
            pending: Pending::default(),
            open_files: Cell::new(open_files),
        }
    }

    /// Ends the connections not worth waiting for, the server stopping.
    pub(crate) fn stop(&self) {
        self.pending.abort_held();
    }

    /// Evicts as many connections as it takes for one more to leave enough
    /// descriptors to the rest; whether there was any.
    fn spare_files(&self) -> bool {
        let stats = &self.state.stats;
        let pending = self.pending.len();
        // Two each once they have authenticated: the client's and the
        // destination's. An evicted one counts as such until its task has run.
        let authenticated = 2 * stats.tcp_open.get().saturating_sub(pending);
        let used = authenticated + stats.udp_sockets.get();
        let over = (pending + 1).saturating_sub(files_for_pending(self.open_files.get(), used));
        (0..over).take_while(|_| self.evict()).count() > 0
    }

    /// Whether a new connection may come in. At the connection limit one that
    /// has not authenticated makes way for it.
    fn admit(&self, live: &Live, peer: SocketAddr) -> bool {
        let stats = &self.state.stats;
        if stats.tcp_open.get() < live.config.limits.max_connections {
            return true;
        }
        let evicted = self.evict();
        if !evicted {
            stats.tcp_refused(None, peer, Reject::Limit.into(), None);
        }
        evicted
    }

    /// Ends a connection that has not authenticated, if there is one.
    fn evict(&self) -> bool {
        match self.pending.evict() {
            Some(Stage::Handshake) => self.state.stats.tcp_rejected.add(Reject::Limit),
            // Already counted under the reason it was rejected for.
            Some(Stage::Held) => {}
            None => return false,
        }
        true
    }

    /// Serves an admitted connection in a task of its own.
    fn spawn(self: &Rc<Self>, live: Rc<Live>, stream: TcpStream, peer: SocketAddr) {
        // Counted here, not in the task: a backlog drained in one go would
        // otherwise see none of its own connections.
        let open = Counted::new(&self.state.stats.tcp_open);
        let conn = Rc::new(TcpConn::new(self.state.next_id(), peer));
        let task = tokio::task::spawn_local({
            let relay = Rc::clone(self);
            let conn = Rc::clone(&conn);
            async move {
                let _open = open;
                let pending = PendingEntry {
                    pending: &relay.pending,
                    id: conn.id,
                };
                serve(&relay.state, live, &conn, stream, pending).await;
            }
        });
        self.pending.insert(conn.id, task.abort_handle());
        let _ = conn.task.set(task.abort_handle());
    }
}

pub(crate) async fn accept_loop(relay: Rc<Relay>, listener: Rc<TcpListener>) {
    loop {
        if relay.spare_files() {
            // They let go of theirs once their tasks have run.
            tokio::task::yield_now().await;
        }
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!(error = %e, "accept failed");
                // Back off instead of spinning.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        add(&relay.state.stats.tcp_accepted, 1);
        // Until it authenticates, however the connection ends it ends with RST
        // (SIP022 3.1.4, strategy 1); `serve` clears this after the handshake.
        let _ = ssp_net::set_linger_zero(&stream);
        let live = relay.state.live();
        if !relay.admit(&live, peer) {
            continue;
        }
        if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
            debug!(error = %e, "socket options on accepted connection");
        }
        relay.spawn(live, stream, peer);
    }
}

/// How many descriptors connections that have not authenticated may hold, `used`
/// being those of the others and of UDP sessions: all but [`UNCOUNTED_FILES`]
/// of what is left, or half of it where that is little. A new user still gets
/// through a handshake then.
fn files_for_pending(open_files: usize, used: usize) -> usize {
    let left = open_files.saturating_sub(used);
    left - UNCOUNTED_FILES.min(left / 2)
}

/// Connections that have not authenticated, by ID and so by arrival. Evicting
/// them at the connection limit keeps peers without the key from locking users
/// out: they would have to refill every slot within the time an honest
/// handshake takes. Held connections go first, since they can never
/// authenticate.
///
/// An evicted task keeps its socket and its place in `tcp_open` until the
/// runtime next polls it, so one batch of accepts can briefly overshoot the
/// limit by the number it evicted.
#[derive(Default)]
struct Pending {
    handshake: RefCell<BTreeMap<u64, AbortHandle>>,
    /// Those whose handshake failed.
    held: RefCell<BTreeMap<u64, AbortHandle>>,
    /// Whether the server is stopping, and no longer holds any.
    stopping: Cell<bool>,
}

/// Where an evicted connection was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    Held,
}

impl Pending {
    fn len(&self) -> usize {
        self.handshake.borrow().len() + self.held.borrow().len()
    }

    fn insert(&self, id: u64, task: AbortHandle) {
        self.handshake.borrow_mut().insert(id, task);
    }

    /// Aborts the oldest held connection, else the oldest handshake; `None`
    /// when there is neither.
    fn evict(&self) -> Option<Stage> {
        let held = self.held.borrow_mut().pop_first();
        let (task, stage) = match held {
            Some((_, task)) => (task, Stage::Held),
            None => (self.handshake.borrow_mut().pop_first()?.1, Stage::Handshake),
        };
        task.abort();
        Some(stage)
    }

    /// Aborts every held connection, and has none held from now on: they only
    /// wait out `reject_hold`. Handshakes are left to finish, since they may be
    /// users.
    fn abort_held(&self) {
        self.stopping.set(true);
        let held = std::mem::take(&mut *self.held.borrow_mut());
        for task in held.into_values() {
            task.abort();
        }
    }
}

/// A connection's place in [`Pending`], given up when it authenticates or ends.
struct PendingEntry<'a> {
    pending: &'a Pending,
    id: u64,
}

impl PendingEntry<'_> {
    /// The handshake failed; whether to hold the connection.
    fn held(&self) -> bool {
        let task = self.pending.handshake.borrow_mut().remove(&self.id);
        if let Some(task) = task {
            self.pending.held.borrow_mut().insert(self.id, task);
        }
        !self.pending.stopping.get()
    }
}

impl Drop for PendingEntry<'_> {
    fn drop(&mut self) {
        self.pending.handshake.borrow_mut().remove(&self.id);
        self.pending.held.borrow_mut().remove(&self.id);
    }
}

enum Failure {
    /// The peer went away before sending anything: nothing to hide.
    Closed,
    Reject(Rejection),
}

impl From<ss2022::ProtocolError> for Failure {
    fn from(e: ss2022::ProtocolError) -> Self {
        Self::Reject(e.into())
    }
}

async fn serve(
    state: &State,
    live: Rc<Live>,
    conn: &Rc<TcpConn>,
    mut stream: TcpStream,
    pending: PendingEntry<'_>,
) {
    let id = conn.id;
    let reject_hold = live.config.tcp.reject_hold.get();
    let mut received = 0;
    match handshake(state, &live, &mut stream, &mut received).await {
        Ok((target, accepted)) => {
            drop(pending);
            let target = conn.set_target(target);
            if let Err(e) = ssp_net::clear_linger(&stream) {
                debug!(id, error = %e, "tcp linger");
            }
            debug!(id, peer = %unmap(conn.peer), target = %target, "tcp open");
            // Only for listed connections: probes never authenticate.
            match ssp_net::tcp_congestion(&stream) {
                Ok(congestion) => conn.set_congestion(congestion),
                Err(e) => debug!(id, error = %e, "tcp congestion control"),
            }
            let weak: Weak<TcpConn> = Rc::downgrade(conn);
            let _listed = state.conns.add(id, weak);
            let mut record = Record::new(conn);
            record.end = relay(state, live, stream, target, accepted, &mut record)
                .await
                .unwrap_or_else(End::Error);
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(rejection)) => {
            let hold_it = pending.held();
            state
                .stats
                .tcp_refused(Some(id), conn.peer, rejection, Some(received));
            drop(live);
            if hold_it {
                hold(stream, conn.started + reject_hold).await;
            }
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST, by the zero linger `accept_loop` set.
async fn hold(mut stream: TcpStream, until: Instant) {
    let mut sink = [0u8; 1024];
    let _ = timeout_at(until, async {
        while let Ok(n) = stream.read(&mut sink).await {
            if n == 0 {
                break;
            }
        }
    })
    .await;
}

/// `received` counts the bytes read, for the log when the handshake fails.
async fn handshake(
    state: &State,
    live: &Live,
    stream: &mut TcpStream,
    received: &mut usize,
) -> Result<(Target, Accepted), Failure> {
    let deadline = Instant::now() + live.config.tcp.handshake_timeout.get();
    let psk = &live.config.psk;
    let mut fixed = [0u8; request_fixed_len(Method::Aes256Gcm)];
    let fixed = &mut fixed[..request_fixed_len(psk.method())];
    // SIP022 3.1.4: exactly one read for the salt and fixed header.
    let n = match timeout_at(deadline, stream.read(fixed)).await {
        Err(_) => return Err(Failure::Reject(Reject::Timeout.into())),
        Ok(Err(_) | Ok(0)) => return Err(Failure::Closed),
        Ok(Ok(n)) => n,
    };
    *received = n;
    let now = unix_time();
    let head = RequestHead::open(psk, &mut fixed[..n], now)?;
    state
        .salts
        .borrow_mut()
        .check_and_insert(head.salt(), now)?;
    let request_salt = *head.salt();

    let mut ahead = ReadAhead::new();
    let need = head.variable_chunk_len();
    let filled = timeout_at(deadline, ahead.fill(stream, need)).await;
    *received = n + ahead.buffered();
    match filled {
        Err(_) => return Err(Failure::Reject(Reject::Timeout.into())),
        Ok(Err(_) | Ok(false)) => return Err(Failure::Reject(Reject::Malformed.into())),
        Ok(Ok(true)) => {}
    }
    let chunk = ahead.take(need);
    let plain_end = chunk.end - TAG_LEN;
    let (request, reader) = head.open_variable(&mut ahead.buf[chunk])?;
    let target = Target::from(&request.target);
    let initial_payload = plain_end - request.initial_payload.len()..plain_end;
    let accepted = Accepted {
        upload: Upload {
            ahead,
            initial_payload,
            reader,
        },
        request_salt,
    };
    Ok((target, accepted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn some_descriptors_are_always_left_for_a_handshake() {
        // Those of users are never too many for the next one to get in.
        for (open_files, used, pending) in [
            (65_536, 0, 65_536 - UNCOUNTED_FILES),
            (65_536, 60_000, 5536 - UNCOUNTED_FILES),
            (1024, 0, 512),
            (1024, 1000, 12),
            (48, 0, 24),
            (48, 60, 0),
            (usize::MAX, 0, usize::MAX - UNCOUNTED_FILES),
        ] {
            assert_eq!(files_for_pending(open_files, used), pending);
        }
    }

    #[test]
    fn pending_evicts_held_before_handshakes_oldest_first() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let pending = Pending::default();
            let tasks = [0, 1, 2, 3].map(|id| {
                let task = tokio::task::spawn_local(std::future::pending::<()>());
                pending.insert(id, task.abort_handle());
                task
            });
            let entry = |id| PendingEntry {
                pending: &pending,
                id,
            };
            // 1 authenticates and leaves, 2 is held, 0 and 3 are in handshake.
            drop(entry(1));
            let (_e0, e2, e3) = (entry(0), entry(2), entry(3));
            assert!(e2.held());
            assert_eq!(pending.evict(), Some(Stage::Held));
            assert_eq!(pending.evict(), Some(Stage::Handshake));
            // At shutdown only held connections are aborted, and a handshake
            // that fails later is not held.
            assert!(e3.held());
            pending.abort_held();
            assert!(!e3.held());
            assert_eq!(pending.evict(), None);

            let [first, second, third, fourth] = tasks;
            assert!(third.await.unwrap_err().is_cancelled());
            assert!(first.await.unwrap_err().is_cancelled());
            assert!(fourth.await.unwrap_err().is_cancelled());
            assert!(!second.is_finished());
        });
    }
}
