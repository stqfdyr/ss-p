//! TCP: accepting connections, the handshake, and what a failed one meets.

mod conn;
mod deliver;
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
    deliver::{deliver, delivery_limit},
    relay::{Accepted, Cut, ReadAhead, Upload, relay},
};
use crate::{
    dns,
    state::{Live, State},
    stats::{Counted, Reject, Rejection, add},
    target::{Target, unmap},
    time::unix_time,
};

/// Descriptors beside those of listeners, connections and UDP sessions: DNS
/// queries, those of a resolver just replaced by a reload too; control clients,
/// the log, the runtime's own.
pub(crate) const UNCOUNTED_FILES: usize = 2 * dns::MAX_INFLIGHT + 64;

/// Every listener's connections: the shared state, and those that serve no user
/// yet or any more, evictable at the connection limit or where descriptors run
/// short of it.
pub(crate) struct Relay {
    state: Rc<State>,
    pending: Pending,
    /// Descriptors there are for connections and UDP sessions.
    pub(crate) open_files: Cell<usize>,
}

impl Relay {
    pub(crate) fn new(state: Rc<State>) -> Self {
        Self {
            state,
            pending: Pending::default(),
            open_files: Cell::new(usize::MAX),
        }
    }

    /// Ends the connections not worth waiting for, the server stopping.
    pub(crate) fn stop(&self) {
        self.pending.abort_held();
    }

    /// Descriptors left to connections in [`Pending`] and to those yet to come.
    fn files_left(&self) -> usize {
        let stats = &self.state.stats;
        // Two for each that is relayed: the client's and the destination's.
        let tcp = 2 * stats.tcp_relayed.get() + stats.tcp_more_sockets.get();
        let used = tcp + stats.udp_sockets.get();
        self.open_files.get().saturating_sub(used)
    }

    /// Evicts as many connections as it takes for `coming` more to leave enough
    /// descriptors to the rest; whether there was any. Theirs are free once
    /// their tasks have run.
    pub(crate) fn spare_files(&self, coming: usize) -> bool {
        let allowed = files_for_pending(self.files_left());
        let over = (self.pending.len() + coming).saturating_sub(allowed);
        (0..over).take_while(|_| self.evict()).count() > 0
    }

    /// For when descriptors ran out, whatever the count says: evicts as many
    /// connections as that asks for, but at least one; whether there was any.
    pub(crate) fn make_room(&self) -> bool {
        self.spare_files(1) || self.evict()
    }

    /// Evicted connections that still hold their descriptors: until their tasks
    /// have run.
    pub(crate) fn leaving(&self) -> usize {
        let stats = &self.state.stats;
        let staying = self.pending.len() + stats.tcp_relayed.get();
        stats.tcp_open.get().saturating_sub(staying)
    }

    /// Whether those evicted hold half of the descriptors kept for others.
    fn is_short_until_evicted_leave(&self) -> bool {
        let left = self.files_left();
        let leaving = self.leaving();
        leaving > 0 && 2 * leaving >= left - files_for_pending(left)
    }

    /// Whether a new connection may come in, others having been `evicted` for it
    /// or not. At the connection limit one that has not authenticated makes way
    /// for it.
    fn admit(&self, live: &Live, peer: SocketAddr, evicted: bool) -> bool {
        let stats = &self.state.stats;
        let below_limit = stats.tcp_open.get() < live.config.limits.max_connections;
        // Its own descriptor, and its destination's.
        let admitted = self.files_left() >= 2 && (below_limit || evicted || self.evict());
        if !admitted {
            stats.tcp_refused(None, peer, Reject::Limit.into(), None);
        }
        admitted
    }

    /// Ends a connection that serves no user, if there is one.
    fn evict(&self) -> bool {
        match self.pending.evict() {
            Some(Stage::Handshake) => self.state.stats.tcp_rejected.add(Reject::Limit),
            // Already counted under the reason it was rejected for, or told by
            // its record.
            Some(Stage::Held | Stage::Cut) => {}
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
                serve(&relay, live, &conn, stream, pending).await;
            }
        });
        self.pending.insert(conn.id, task.abort_handle());
        let _ = conn.task.set(task.abort_handle());
    }
}

pub(crate) async fn accept_loop(relay: Rc<Relay>, listener: Rc<TcpListener>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                warn!(error = %e, "accept failed");
                if ssp_net::out_of_sockets(&e) {
                    relay.make_room();
                }
                // Back off instead of spinning.
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        add(&relay.state.stats.tcp_accepted, 1);
        // Until the relay has sent a whole response, however the connection
        // ends it ends with RST: a failed handshake looks the same whatever
        // was read (SIP022 3.1.4, strategy 1), and a download that was cut
        // does not pass for a finished one.
        let _ = ssp_net::set_linger_zero(&stream);
        let live = relay.state.live();
        let evicted = relay.spare_files(1);
        if relay.admit(&live, peer, evicted) {
            if let Err(e) = ssp_net::configure_tcp(&stream, &live.tcp_options) {
                debug!(error = %e, "socket options on accepted connection");
            }
            relay.spawn(live, stream, peer);
        }
        if relay.is_short_until_evicted_leave() {
            tokio::task::yield_now().await;
        }
    }
}

/// How many of the descriptors `left` connections that have not authenticated may
/// hold: all but [`UNCOUNTED_FILES`], or half where that is little. A new user
/// still gets through then.
fn files_for_pending(left: usize) -> usize {
    left - UNCOUNTED_FILES.min(left / 2)
}

/// Connections that have not authenticated, and those of relays that were cut
/// short, by ID and so by arrival. Evicting them at the connection limit keeps
/// peers without the key from locking users out: they would have to refill every
/// slot within the time an honest handshake takes. Held connections go first,
/// since they can never authenticate, then those cut short, which only wait for
/// their peers to take what is left.
///
/// An evicted task keeps its socket and its place in `tcp_open` until the
/// runtime next polls it, so one batch of accepts can briefly overshoot the
/// limit by the number it evicted.
#[derive(Default)]
struct Pending {
    handshake: RefCell<BTreeMap<u64, AbortHandle>>,
    /// Those whose handshake failed.
    held: RefCell<BTreeMap<u64, AbortHandle>>,
    /// Those whose relay failed.
    cut: RefCell<BTreeMap<u64, AbortHandle>>,
    /// Whether the server is stopping, and no longer holds any.
    stopping: Cell<bool>,
}

/// Where an evicted connection was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Handshake,
    Held,
    Cut,
}

impl Pending {
    fn len(&self) -> usize {
        [&self.handshake, &self.held, &self.cut]
            .map(|stage| stage.borrow().len())
            .iter()
            .sum()
    }

    fn insert(&self, id: u64, task: AbortHandle) {
        self.handshake.borrow_mut().insert(id, task);
    }

    /// The relay of `conn` failed, and it gives way to others until the entry is
    /// dropped.
    fn cut(&self, conn: &TcpConn) -> PendingEntry<'_> {
        if let Some(task) = conn.task.get() {
            self.cut.borrow_mut().insert(conn.id, task.clone());
        }
        PendingEntry {
            pending: self,
            id: conn.id,
        }
    }

    /// Aborts the oldest held connection, else the oldest cut short, else the
    /// oldest handshake; `None` when there is none.
    fn evict(&self) -> Option<Stage> {
        let (task, stage) = [
            (&self.held, Stage::Held),
            (&self.cut, Stage::Cut),
            (&self.handshake, Stage::Handshake),
        ]
        .into_iter()
        .find_map(|(tasks, stage)| Some((tasks.borrow_mut().pop_first()?.1, stage)))?;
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
        let Pending {
            handshake,
            held,
            cut,
            stopping: _,
        } = self.pending;
        for stage in [handshake, held, cut] {
            stage.borrow_mut().remove(&self.id);
        }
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
    shared: &Rc<Relay>,
    live: Rc<Live>,
    conn: &Rc<TcpConn>,
    mut stream: TcpStream,
    pending: PendingEntry<'_>,
) {
    let state = &shared.state;
    let id = conn.id;
    let reject_hold = live.config.tcp.reject_hold.get();
    let mut received = 0;
    match handshake(state, &live, &mut stream, &mut received).await {
        Ok((target, accepted)) => {
            drop(pending);
            let relayed = Counted::new(&state.stats.tcp_relayed);
            let target = conn.set_target(target);
            debug!(id, peer = %unmap(conn.peer), target = %target, "tcp open");
            // Only for listed connections: probes never authenticate.
            match ssp_net::tcp_congestion(&stream) {
                Ok(congestion) => conn.set_congestion(congestion),
                Err(e) => debug!(id, error = %e, "tcp congestion control"),
            }
            let weak: Weak<TcpConn> = Rc::downgrade(conn);
            let _listed = state.conns.add(id, weak);
            let mut record = Record::new(conn);
            let limit = delivery_limit(&live.config.tcp);
            let relaying = relay(shared, live, stream, target, accepted, &mut record);
            match relaying.await {
                Ok(end) => record.end = end,
                Err(Cut { error, sockets }) => {
                    debug!(id, error = %error, "tcp cut short");
                    record.end = End::Error(error);
                    if let Some(sockets) = sockets {
                        let second = Counted::new(&state.stats.tcp_more_sockets);
                        let _cut = shared.pending.cut(conn);
                        drop(relayed);
                        deliver(sockets, limit, second).await;
                    }
                }
            }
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
    let filled = timeout_at(deadline, ahead.fill(stream, need, || ())).await;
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
    use std::path::Path;

    use base64::Engine as _;
    use ss2022::{Address, Psk, Salt, client::RequestSealer};
    use tokio::{io::AsyncWriteExt as _, time::timeout};

    use super::*;
    use crate::config::Config;

    const PSK: [u8; 16] = [7; 16];

    /// A server on as many listeners, with `open_files` descriptors for its
    /// connections.
    async fn serve_on(listeners: usize, open_files: usize) -> (Rc<Relay>, Vec<SocketAddr>) {
        let key = base64::engine::general_purpose::STANDARD.encode(PSK);
        let text = format!(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"2022-blake3-aes-128-gcm\"\npsk = \"{key}\"\n\
             [dns]\nservers = [\"127.0.0.1:9\"]\n[outbound]\nblock_private = false\n"
        );
        let config = Config::parse(&text, Path::new(".")).unwrap();
        let servers = dns::servers(&config.dns).unwrap();
        let resolver = Rc::new(dns::Resolver::new(&config.dns, servers));
        let state = Rc::new(State::new(Rc::new(Live::new(config, resolver))));
        let relay = Rc::new(Relay::new(state));
        relay.open_files.set(open_files);
        let mut addrs = Vec::new();
        for _ in 0..listeners {
            let listener = Rc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            addrs.push(listener.local_addr().unwrap());
            tokio::task::spawn_local(accept_loop(Rc::clone(&relay), listener));
        }
        (relay, addrs)
    }

    fn run(test: impl AsyncFnOnce()) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, test());
    }

    /// Waits until `relay` has accepted `n` connections in all.
    async fn accepted(relay: &Relay, n: u64) {
        let accepted = &relay.state.stats.tcp_accepted;
        let deadline = Instant::now() + Duration::from_secs(5);
        while accepted.get() < n {
            assert!(Instant::now() < deadline, "{} of {n}", accepted.get());
            sleep(Duration::from_millis(1)).await;
        }
        // And until what that set off is over.
        sleep(Duration::from_millis(50)).await;
    }

    /// A user takes two descriptors, and gets in as long as they are there.
    #[test]
    fn the_last_user_there_is_room_for_gets_in_and_the_next_is_refused() {
        run(async || {
            let (relay, addrs) = serve_on(1, 2).await;
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut request = Vec::new();
            RequestSealer::new(
                &Psk::new(Method::Aes128Gcm, &PSK).unwrap(),
                Salt::new(&[1; 16]),
            )
            .seal_head(
                &Address::Ip(target.local_addr().unwrap()),
                0,
                b"x",
                unix_time(),
                &mut request,
            )
            .unwrap();
            let mut user = TcpStream::connect(addrs[0]).await.unwrap();
            accepted(&relay, 1).await;
            user.write_all(&request).await.unwrap();
            let served = timeout(Duration::from_secs(5), target.accept()).await;
            let _upstream = served.expect("the user was let in").unwrap();

            let stats = &relay.state.stats;
            assert_eq!(stats.tcp_rejected.totals().get("limit"), 0);
            let mut next = TcpStream::connect(addrs[0]).await.unwrap();
            let end = timeout(Duration::from_secs(5), next.read(&mut [0; 1])).await;
            assert!(end.expect("the next one was refused").is_err());
            assert_eq!(stats.tcp_rejected.totals().get("limit"), 1);
            assert_eq!(stats.tcp_open.get(), 1);
        });
    }

    /// Those just evicted no longer hold descriptors the next listener must
    /// make up for.
    #[test]
    fn listeners_do_not_evict_twice_for_one_shortage() {
        run(async || {
            let (relay, addrs) = serve_on(4, usize::MAX).await;
            let mut quiet = Vec::new();
            for _ in 0..40 {
                quiet.push(TcpStream::connect(addrs[0]).await.unwrap());
            }
            accepted(&relay, 40).await;
            // Half of these are for connections that have not authenticated.
            relay.open_files.set(60);
            // All at once, before any of them is accepted.
            let more = addrs.iter().map(|&addr| {
                let stream = std::net::TcpStream::connect(addr).unwrap();
                stream.set_nonblocking(true).unwrap();
                TcpStream::from_std(stream).unwrap()
            });
            quiet.extend(more.collect::<Vec<_>>());
            accepted(&relay, 44).await;
            assert_eq!(relay.pending.len(), 30);
            assert_eq!(relay.state.stats.tcp_rejected.totals().get("limit"), 14);
        });
    }

    #[test]
    fn descriptors_are_counted_and_made_room_for() {
        run(async || {
            let (relay, addrs) = serve_on(1, 40).await;
            let stats = &relay.state.stats;
            let several = |count: &Rc<Cell<usize>>, n: usize| {
                (0..n).map(|_| Counted::new(count)).collect::<Vec<_>>()
            };
            let mut users = several(&stats.tcp_open, 5);
            users.extend(several(&stats.tcp_relayed, 5));
            users.extend(several(&stats.tcp_more_sockets, 3));
            users.extend(several(&stats.udp_sockets, 7));
            assert_eq!(relay.files_left(), 20);

            // Those kept for others are 10, of which evicted ones may hold 4.
            assert!(!relay.is_short_until_evicted_leave());
            let leaving = several(&stats.tcp_open, 4);
            assert!(!relay.is_short_until_evicted_leave());
            let one_more = several(&stats.tcp_open, 1);
            assert_eq!(relay.leaving(), 5);
            assert!(relay.is_short_until_evicted_leave());
            drop((leaving, one_more));
            // Even with none to spare, waiting for nobody is no use.
            relay.open_files.set(0);
            assert!(!relay.is_short_until_evicted_leave());
            relay.open_files.set(40);

            let mut quiet = Vec::new();
            for _ in 0..3 {
                quiet.push(TcpStream::connect(addrs[0]).await.unwrap());
            }
            accepted(&relay, 3).await;
            // The count has room, so only one goes.
            assert!(!relay.spare_files(1));
            assert!(relay.make_room());
            assert_eq!(relay.pending.len(), 2);
            // It has room for two, one of them new, so again only one goes.
            relay.open_files.set(24);
            assert!(relay.make_room());
            assert_eq!(relay.pending.len(), 1);
            assert!(relay.make_room());
            assert!(!relay.make_room());
        });
    }

    /// Only for want of a descriptor does anyone make way for an attempt, and is
    /// there another.
    #[test]
    fn an_attempt_without_a_route_evicts_nobody() {
        run(async || {
            let (relay, addrs) = serve_on(1, 40).await;
            let _quiet = TcpStream::connect(addrs[0]).await.unwrap();
            accepted(&relay, 1).await;
            // connect(2) itself fails: TCP has no way to a broadcast address.
            let nowhere = "255.255.255.255:9".parse().unwrap();
            let limit = Duration::from_secs(5);
            let attempted = tokio::select! {
                biased;
                attempted = relay::attempt(Rc::clone(&relay), nowhere, limit) => attempted,
                () = std::future::ready(()) => panic!("yields to try again"),
            };
            assert!(attempted.is_err());
            assert_eq!(relay.pending.len(), 1);
        });
    }

    #[test]
    fn some_descriptors_are_always_left_for_a_handshake() {
        for (left, pending) in [
            (65_536, 65_536 - UNCOUNTED_FILES),
            (2 * UNCOUNTED_FILES, UNCOUNTED_FILES),
            (1024, 512),
            (3, 2),
            (2, 1),
            (0, 0),
            (usize::MAX, usize::MAX - UNCOUNTED_FILES),
        ] {
            assert_eq!(files_for_pending(left), pending);
        }
    }

    #[test]
    fn pending_evicts_handshakes_last_and_the_oldest_first() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let pending = Pending::default();
            let tasks = [0, 1, 2, 3, 4].map(|id| {
                let task = tokio::task::spawn_local(std::future::pending::<()>());
                pending.insert(id, task.abort_handle());
                task
            });
            let entry = |id| PendingEntry {
                pending: &pending,
                id,
            };
            // 1 and 4 authenticate, 4 is cut short later, 2 is held, 0 and 3 are
            // in handshake.
            let (_e0, e2, e3) = (entry(0), entry(2), entry(3));
            drop((entry(1), entry(4)));
            let conn = |id: usize| {
                let conn = TcpConn::new(id as u64, SocketAddr::from(([127, 0, 0, 1], 1)));
                conn.task.set(tasks[id].abort_handle()).unwrap();
                conn
            };
            let _cut = pending.cut(&conn(4));
            assert!(e2.held());
            assert_eq!(pending.len(), 4);
            assert_eq!(pending.evict(), Some(Stage::Held));
            assert_eq!(pending.evict(), Some(Stage::Cut));
            assert_eq!(pending.evict(), Some(Stage::Handshake));
            // At shutdown only held connections are aborted, and a handshake
            // that fails later is not held.
            let cut = pending.cut(&conn(1));
            assert!(e3.held());
            pending.abort_held();
            assert!(!e3.held());
            assert_eq!(pending.len(), 1);
            drop(cut);
            assert_eq!(pending.evict(), None);

            let [first, second, third, fourth, fifth] = tasks;
            for evicted in [first, third, fourth, fifth] {
                assert!(evicted.await.unwrap_err().is_cancelled());
            }
            assert!(!second.is_finished());
        });
    }
}
