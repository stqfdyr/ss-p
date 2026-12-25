//! TCP: accepting connections, the handshake, and what a failed one meets.

mod conn;
mod relay;

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::{Rc, Weak},
    time::Duration,
};

use ss2022::{
    TAG_LEN,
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
    state::{Live, State},
    stats::{Counted, Reject, Rejection, add},
    target::{Target, unmap},
    time::unix_time,
};

/// Every listener's connections: the shared state, and those that have not
/// authenticated, evictable at the connection limit.
pub(crate) struct Relay {
    state: Rc<State>,
    pending: Pending,
}

impl Relay {
    pub(crate) fn new(state: Rc<State>) -> Self {
        Self {
            state,
            pending: Pending::default(),
        }
    }

    /// Ends the connections not worth waiting for, the server stopping.
    pub(crate) fn stop(&self) {
        self.pending.abort_held();
    }
}

pub(crate) async fn accept_loop(relay: Rc<Relay>, listener: Rc<TcpListener>) {
    let Relay { state, pending } = &*relay;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // EMFILE and friends: back off instead of spinning.
                warn!(error = %e, "accept failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let live = state.live();
        let stats = &state.stats;
        add(&stats.tcp_accepted, 1);
        // Until it authenticates, however the connection ends it ends with RST
        // (SIP022 3.1.4, strategy 1); `serve` clears this after the handshake.
        let _ = ssp_net::set_linger_zero(&stream);
        if stats.tcp_open.get() >= live.config.limits.max_connections {
            match pending.evict() {
                Some(Stage::Handshake) => stats.tcp_rejected.add(Reject::Limit),
                // Already counted under the reason it was rejected for.
                Some(Stage::Held) => {}
                None => {
                    stats.tcp_refused(None, peer, Reject::Limit.into(), None);
                    continue;
                }
            }
        }
        if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
            debug!(error = %e, "socket options on accepted connection");
        }
        // Counted here, not in the task: a backlog drained in one go would
        // otherwise see none of its own connections.
        let open = Counted::new(&stats.tcp_open);
        let key = pending.reserve();
        let conn = Rc::new(TcpConn::new(peer));
        let task = tokio::task::spawn_local({
            let relay = Rc::clone(&relay);
            let conn = Rc::clone(&conn);
            async move {
                let _open = open;
                let pending = PendingEntry {
                    pending: &relay.pending,
                    key,
                };
                serve(&relay.state, live, &conn, stream, pending).await;
            }
        });
        pending.insert(key, task.abort_handle());
        let _ = conn.task.set(task.abort_handle());
    }
}

/// Connections that have not authenticated: in handshake, or held after a
/// failed one. At the connection limit one is evicted to admit a new
/// connection, so peers without the key cannot lock users out by holding
/// every slot: they would have to refill all of them within the time an
/// honest handshake takes. Held connections go first, since they can never
/// authenticate; then the oldest handshake. Authenticated connections are
/// never evicted.
///
/// An evicted task keeps its socket and its place in `tcp_open` until the
/// runtime next polls it, so one batch of accepts can briefly overshoot the
/// limit by the number it evicted.
#[derive(Default)]
struct Pending {
    next: Cell<u64>,
    /// By arrival.
    handshake: RefCell<BTreeMap<u64, AbortHandle>>,
    /// By arrival.
    held: RefCell<BTreeMap<u64, AbortHandle>>,
}

/// Where an evicted connection was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    Held,
}

impl Pending {
    fn reserve(&self) -> u64 {
        let key = self.next.get();
        self.next.set(key + 1);
        key
    }

    fn insert(&self, key: u64, task: AbortHandle) {
        self.handshake.borrow_mut().insert(key, task);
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

    /// Aborts every held connection: they only wait out `reject_hold`.
    /// Handshakes are left to finish, since they may be users.
    fn abort_held(&self) {
        let held = std::mem::take(&mut *self.held.borrow_mut());
        for task in held.into_values() {
            task.abort();
        }
    }
}

/// A connection's place in [`Pending`], given up when it authenticates or ends.
struct PendingEntry<'a> {
    pending: &'a Pending,
    key: u64,
}

impl PendingEntry<'_> {
    fn held(&self) {
        let task = self.pending.handshake.borrow_mut().remove(&self.key);
        if let Some(task) = task {
            self.pending.held.borrow_mut().insert(self.key, task);
        }
    }
}

impl Drop for PendingEntry<'_> {
    fn drop(&mut self) {
        self.pending.handshake.borrow_mut().remove(&self.key);
        self.pending.held.borrow_mut().remove(&self.key);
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
    let id = state.next_id();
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
            let mut record = Record {
                id,
                conn,
                remote: None,
                connect: None,
                end: End::Aborted,
            };
            record.end = relay(state, live, stream, target, accepted, &mut record)
                .await
                .unwrap_or_else(End::Error);
        }
        Err(Failure::Closed) => {}
        Err(Failure::Reject(rejection)) => {
            pending.held();
            state
                .stats
                .tcp_refused(Some(id), conn.peer, rejection, Some(received));
            drop(live);
            hold(stream, conn.started + reject_hold).await;
        }
    }
}

/// SIP022 3.1.4: whatever failed and however many bytes arrived, behave the
/// same: read and discard until the peer closes or the deadline passes, then
/// close with RST.
/// The connection still has the zero linger `accept_loop` set.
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
    let mut fixed = [0u8; 64];
    let fixed = &mut fixed[..request_fixed_len(psk.method())];
    // SIP022 3.1.4: exactly one read for the salt and fixed header.
    let n = match timeout_at(deadline, stream.read(fixed)).await {
        Err(_) => return Err(Failure::Reject(Reject::Timeout.into())),
        Ok(Err(_) | Ok(0)) => return Err(Failure::Closed),
        Ok(Ok(n)) => n,
    };
    *received = n;
    let head = RequestHead::open(psk, &mut fixed[..n], unix_time())?;
    state
        .salts
        .borrow_mut()
        .check_and_insert(head.salt(), unix_time())?;
    let request_salt = *head.salt();

    let mut ahead = ReadAhead::new();
    let need = head.variable_chunk_len();
    let filled = timeout_at(deadline, ahead.fill(stream, need)).await;
    *received = n + ahead.end;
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
    fn pending_evicts_held_before_handshakes_oldest_first() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let pending = Pending::default();
            let mut keys = Vec::new();
            let mut tasks = Vec::new();
            for _ in 0..4 {
                let key = pending.reserve();
                let task = tokio::task::spawn_local(std::future::pending::<()>());
                pending.insert(key, task.abort_handle());
                keys.push(key);
                tasks.push(task);
            }
            let entry = |i: usize| PendingEntry {
                pending: &pending,
                key: keys[i],
            };
            // 1 authenticates and leaves, 2 is held, 0 and 3 are in handshake.
            drop(entry(1));
            let (_e0, e2, e3) = (entry(0), entry(2), entry(3));
            e2.held();
            assert_eq!(pending.evict(), Some(Stage::Held));
            assert_eq!(pending.evict(), Some(Stage::Handshake));
            // At shutdown only held connections are aborted.
            e3.held();
            pending.abort_held();
            assert_eq!(pending.evict(), None);

            let [first, second, third, fourth] = <[_; 4]>::try_from(tasks).unwrap();
            assert!(third.await.unwrap_err().is_cancelled());
            assert!(first.await.unwrap_err().is_cancelled());
            assert!(fourth.await.unwrap_err().is_cancelled());
            assert!(!second.is_finished());
        });
    }
}
