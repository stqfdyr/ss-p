//! UDP: sessions keyed by client session ID (SIP022 3.2).
//!
//! Each client session gets its own server session ID and one outbound
//! socket. A packet only touches session state (replay window, last client
//! address, creation of the session itself) after it fully validated
//! (SIP022 3.2.4). Sessions are server-wide: a packet replayed to another
//! listen address meets the same replay window, and replies leave through
//! the listener the client last sent to. Two timeouts apply: the outbound
//! socket closes after the protocol's idle timeout, while the session and
//! its replay window stay at least 61 seconds after the last client packet.
//! At `max_udp_sessions` a new session evicts the one whose client has been
//! silent longest, once that silence reaches those 61 seconds: replies alone,
//! which anyone can send to an outbound port, never hold a slot against a
//! new client.
//!
//! A destination is routed when a session first sends to it: an address on
//! the spot, a domain once looked up. While the lookup runs, later datagrams
//! to the destination wait in a short queue and go out in order once its
//! address is known. The session remembers the outcome, but for a lookup that
//! failed only for now just `RETRY_AFTER`: then the next datagram asks again.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    rc::{Rc, Weak},
    task::{Context, Waker},
    time::Duration,
};

use ss2022::{
    Address, MAX_TIME_DIFF, TAG_LEN,
    replay::PacketWindow,
    udp::{
        SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet, open_separate_header,
        seal_server_packet, server_prefix_len,
    },
};
use ssp_dns::Family;
use tokio::{
    net::UdpSocket,
    time::{Instant, sleep},
};
use tracing::debug;

use crate::{
    conns::{Conn, Registration},
    control::{ConnInfo, Transport},
    dial::families,
    dns::LookupError,
    logging::{self, access},
    outbound::{self, Strategy},
    server::{AbortOnDrop, Live, Server, now as unix_time},
    stats::{Counted, Reject, Rejection, Stats, Unreached, add},
    target::{Target, for_socket, unmap},
};

/// How long a session is remembered after its last client packet. SIP022
/// 3.2.4 asks for at least 60 s, twice the timestamp tolerance, so that a
/// replay of any packet still within that tolerance meets its window. Wall
/// time is read in whole seconds: a packet stamped 30 s ahead that arrived
/// late in its second still passes 60 s later, hence one more. That second
/// holds only if `last_seen` is read no earlier than the wall clock the
/// timestamp check used (`clocks`), and only while the wall clock does not
/// step back.
const SESSION_KEEP: Duration = Duration::from_secs(2 * MAX_TIME_DIFF + 1);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Destinations one session may have waiting on a lookup at once;
/// packets to further destinations that would wait are dropped, as a
/// congested network would, instead of queueing unbounded tasks.
const MAX_PENDING_ROUTES: usize = 4;
/// Datagrams held for one destination while its address is looked up,
/// beyond the first.
const MAX_QUEUED_PACKETS: usize = 8;
/// Bytes of the datagrams held for one destination, beyond the first.
const MAX_QUEUED_BYTES: usize = 16 * 1024;
/// Routing outcomes one session remembers. A session alternating between a
/// few destinations (DNS to two resolvers, a peer-to-peer socket's peers)
/// would otherwise route every packet anew, a cache lookup for a domain;
/// a longer list makes each miss scan further.
const MEMO_TARGETS: usize = 8;
/// How long a lookup that failed only for now is remembered. Forgotten at
/// once, every datagram to a name that keeps failing would query every
/// server again, or take back its place among `MAX_PENDING_ROUTES` as soon
/// as it left it; remembered for long, the name would stay unreachable after
/// DNS has recovered.
const RETRY_AFTER: Duration = Duration::from_secs(1);
/// Datagram bytes held across all sessions for routes that wait, first
/// packets included. Beyond it such destinations and later datagrams are
/// dropped, so a client cycling destinations while DNS stalls cannot grow
/// memory past this.
const MAX_QUEUED_TOTAL: usize = 8 * 1024 * 1024;
/// Largest UDP payload over IPv4.
const MAX_DATAGRAM: usize = 65_507;
/// Client packets are read whole: this exceeds the largest UDP payload over
/// IPv6 (65 527 bytes).
const RECV_BUF_LEN: usize = 65_536;
/// Prefix of a reply from an IPv6 source, the longest.
const REPLY_PREFIX_MAX: usize = server_prefix_len(
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0)),
    0,
);
const MAX_REPLY_PAYLOAD: usize = MAX_DATAGRAM - REPLY_PREFIX_MAX - TAG_LEN;
const ANY_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
const ANY_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// The sessions of every listener and what their tasks share.
pub(crate) struct Relay {
    sessions: RefCell<HashMap<u64, Rc<Session>>>,
    /// Replay windows of sessions ended early (`ssp conns close`, a listener
    /// closing), kept until `SESSION_KEEP` after their last packet: a
    /// replayed packet must not open a new session (SIP022 3.2.4).
    closed: RefCell<HashMap<u64, Closed>>,
    /// While every session is recent, no eviction can succeed before this.
    full_until: Cell<Option<Instant>>,
    /// The reply buffer every session's reply task shares. It is only
    /// borrowed between readiness and the non-blocking send, never across an
    /// await, so per-session memory stays at a few KiB.
    scratch: RefCell<Box<[u8]>>,
    /// Bytes held by routes that wait, against `MAX_QUEUED_TOTAL`.
    queued: Rc<Cell<usize>>,
    /// Outbound sockets are dual-stack unless the host has no IPv6; probed once.
    dual_stack: bool,
}

struct Closed {
    window: PacketWindow,
    last_seen: Instant,
}

impl Relay {
    pub(crate) fn new() -> Self {
        Self {
            sessions: RefCell::default(),
            closed: RefCell::default(),
            full_until: Cell::new(None),
            scratch: RefCell::new(
                vec![0u8; REPLY_PREFIX_MAX + MAX_REPLY_PAYLOAD + TAG_LEN].into_boxed_slice(),
            ),
            queued: Rc::default(),
            dual_stack: host_is_dual_stack(),
        }
    }

    /// Ends the sessions `ends` picks, for `why`; their replay windows
    /// stay in `closed`.
    fn retire(&self, why: SessionEnd, ends: impl Fn(&Session) -> bool) {
        let mut closed = self.closed.borrow_mut();
        self.sessions.borrow_mut().retain(|&id, session| {
            if !ends(session) {
                return true;
            }
            session.end.set(why);
            closed.insert(
                id,
                Closed {
                    window: session.window.borrow().clone(),
                    last_seen: session.last_seen.get(),
                },
            );
            false
        });
    }

    /// Ends every session, the server stopping.
    pub(crate) fn stop(&self) {
        self.retire(SessionEnd::Stopped, |_| true);
    }

    /// Removes the session whose client has been silent longest, if that is
    /// past `SESSION_KEEP`, to make room for a new one; whether one went.
    fn evict(&self, now: Instant) -> bool {
        if self.full_until.get().is_some_and(|until| now < until) {
            return false;
        }
        let Some((id, last_seen)) = idlest(
            self.sessions
                .borrow()
                .values()
                .map(|s| (s.client_id, s.last_seen.get())),
        ) else {
            return false;
        };
        if client_recent(last_seen, now) {
            // Sessions enter with the present and `last_seen` only moves
            // forward, so none can be evicted sooner.
            self.full_until.set(Some(last_seen + SESSION_KEEP));
            return false;
        }
        let evicted = self.sessions.borrow_mut().remove(&id);
        if let Some(session) = evicted {
            session.end.set(SessionEnd::Evicted);
        }
        true
    }
}

/// Held by the table alone; a task that waits holds it weakly. So a session
/// that leaves the table is gone at once, with its outbound socket and its
/// place in `ssp conns`.
struct Session {
    /// The ID `ssp conns` and the log know it by.
    id: u64,
    client_id: u64,
    key: SessionKey,
    window: RefCell<PacketWindow>,
    server_id: u64,
    server_key: SessionKey,
    next_packet_id: Cell<u64>,
    /// Where replies go: the source of the last valid client packet and the
    /// listener it arrived on.
    client: Cell<SocketAddr>,
    /// Weak: only the listener's own task keeps the address bound.
    listener: RefCell<Weak<UdpSocket>>,
    last_seen: Cell<Instant>,
    outbound: RefCell<Option<Outbound>>,
    /// Destinations waiting on their route, at most `MAX_PENDING_ROUTES`.
    pending: RefCell<Vec<Rc<Pending>>>,
    /// Latest routing outcomes, newest first, at most `MEMO_TARGETS`.
    memo: RefCell<Vec<Memo>>,
    _counted: Counted,
    created: Instant,
    up: Cell<u64>,
    down: Cell<u64>,
    /// Destinations routed, a destination again once `memo` stops answering
    /// for it.
    routed: Cell<u64>,
    end: Cell<SessionEnd>,
    server: Weak<Server>,
    _listed: Registration,
}

/// Why a session ended, as its access record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionEnd {
    /// The server stopped.
    Stopped,
    /// The client stayed silent past `SESSION_KEEP` and the outbound socket
    /// past its idle timeout.
    Idle,
    /// It made room for a new session at `max_udp_sessions`.
    Evicted,
    /// `ssp conns close`.
    Closed,
    /// A reload closed its listener.
    Listener,
}

impl SessionEnd {
    const fn name(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Idle => "idle",
            Self::Evicted => "evicted",
            Self::Closed => "closed",
            Self::Listener => "listener",
        }
    }
}

/// The session's access record, logged as it leaves the table.
impl Drop for Session {
    fn drop(&mut self) {
        access!(
            id = self.id,
            peer = %unmap(self.client.get()),
            session = %format_args!("{:016x}", self.client_id),
            destinations = self.routed.get(),
            up = self.up.get(),
            down = self.down.get(),
            duration_ms = logging::millis(self.created.elapsed()),
            end = self.end.get().name(),
            "udp closed"
        );
    }
}

impl Session {
    /// Closes the outbound socket once idle past its timeout; whether the
    /// session itself stays.
    fn sweep(&self, now: Instant) -> bool {
        let mut outbound = self.outbound.borrow_mut();
        if outbound
            .as_ref()
            .is_some_and(|o| outbound_idle(o.last_active.get(), o.timeout, now))
        {
            *outbound = None;
        }
        let stays = outbound.is_some() || client_recent(self.last_seen.get(), now);
        if !stays {
            self.end.set(SessionEnd::Idle);
        }
        stays
    }

    /// Logs what routing `target` came to, counts a failure and remembers
    /// the outcome.
    fn settled(
        &self,
        stats: &Stats,
        target: Target,
        routed: Result<Route, Passed>,
    ) -> Option<Route> {
        self.routed.set(self.routed.get() + 1);
        let (route, passed) = match routed {
            Ok(route) => (Some(route), None),
            Err(passed) => (None, Some(passed)),
        };
        let why = passed.as_ref().map(Passed::why);
        if let Some(why) = why {
            stats.udp_unreached.add(why.into());
        }
        access!(
            id = self.id,
            peer = %unmap(self.client.get()),
            target = %target,
            remote = route.map(|r| display(r.addr)),
            error = why.map(display),
            "udp routed"
        );
        let until = passed
            .is_some_and(|p| p.transient())
            .then(|| Instant::now() + RETRY_AFTER);
        let memo = Memo {
            target,
            route,
            until,
        };
        remember(&mut self.memo.borrow_mut(), memo);
        route
    }

    /// Sends the datagrams that asked for a route just found. If any fails,
    /// the destination counts as unreached once, as when routing fails; a
    /// full send buffer says nothing about the destination.
    fn send_first<'a>(
        self: &Rc<Self>,
        server: &Rc<Server>,
        route: Route,
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) {
        let mut failed = None;
        for payload in payloads {
            if let Err(e) = self.send(server, route, payload)
                && e.kind() != io::ErrorKind::WouldBlock
            {
                failed = Some(e);
            }
        }
        if let Some(e) = failed {
            server.stats.udp_unreached.add((&e).into());
        }
    }

    /// Sends one datagram to a routed destination, opening the outbound
    /// socket if it is closed. A full send buffer drops the datagram rather
    /// than stalling every session.
    fn send(self: &Rc<Self>, server: &Rc<Server>, route: Route, payload: &[u8]) -> io::Result<()> {
        let mut slot = self.outbound.borrow_mut();
        let outbound = match &mut *slot {
            Some(outbound) => {
                outbound.timeout = outbound.timeout.max(route.timeout);
                outbound
            }
            empty @ None => match self.open_outbound(server, route.timeout) {
                Ok(outbound) => empty.insert(outbound),
                Err(e) => {
                    debug!(id = self.id, error = %e, "udp outbound socket");
                    return Err(e);
                }
            },
        };
        ssp_net::send_to_now(
            &*outbound.socket,
            payload,
            for_socket(route.addr, server.udp.dual_stack),
        )
        .inspect_err(|e| debug!(id = self.id, to = %route.addr, error = %e, "udp send failed"))?;
        add(&server.stats.bytes_up, payload.len());
        add(&self.up, payload.len());
        outbound.last_active.set(Instant::now());
        Ok(())
    }

    fn open_outbound(
        self: &Rc<Self>,
        server: &Rc<Server>,
        timeout: Duration,
    ) -> io::Result<Outbound> {
        let any = if server.udp.dual_stack {
            ANY_V6
        } else {
            ANY_V4
        };
        let socket = Rc::new(UdpSocket::from_std(ssp_net::udp_socket(any)?)?);
        let last_active = Rc::new(Cell::new(Instant::now()));
        let replies = tokio::task::spawn_local(replies(
            Rc::downgrade(server),
            Rc::downgrade(self),
            Rc::clone(&socket),
            Rc::clone(&last_active),
        ));
        Ok(Outbound {
            socket,
            last_active,
            timeout,
            _replies: AbortOnDrop(replies),
        })
    }
}

impl Conn for Session {
    fn info(&self, id: u64, now: Instant) -> ConnInfo {
        ConnInfo {
            id,
            transport: Transport::Udp,
            peer: self.client.get(),
            target: self.memo.borrow().first().map(|m| m.target.to_string()),
            age_secs: now.duration_since(self.created).as_secs(),
            idle_secs: Some(now.duration_since(self.last_seen.get()).as_secs()),
            up: self.up.get(),
            down: self.down.get(),
            session: Some(format!("{:016x}", self.client_id)),
            congestion: None,
        }
    }

    fn close(&self) {
        if let Some(server) = self.server.upgrade() {
            server
                .udp
                .retire(SessionEnd::Closed, |s| std::ptr::eq(s, self));
        }
    }
}

struct Outbound {
    socket: Rc<UdpSocket>,
    last_active: Rc<Cell<Instant>>,
    /// The longest timeout of the destinations sent to since the socket opened.
    timeout: Duration,
    _replies: AbortOnDrop,
}

/// Whether an outbound socket has been idle past its timeout.
fn outbound_idle(last_active: Instant, timeout: Duration, now: Instant) -> bool {
    now.duration_since(last_active) > timeout
}

/// Wall-clock seconds, then the monotonic instant: a `last_seen` taken from
/// the instant never predates the wall reading the timestamp is checked
/// against, which `SESSION_KEEP` relies on.
fn clocks() -> (u64, Instant) {
    let wall = unix_time();
    (wall, Instant::now())
}

/// Whether the client sent within `SESSION_KEEP`, so its session must stay.
fn client_recent(last_seen: Instant, now: Instant) -> bool {
    now.duration_since(last_seen) < SESSION_KEEP
}

/// The session whose client has been silent longest, with its last packet.
fn idlest(sessions: impl Iterator<Item = (u64, Instant)>) -> Option<(u64, Instant)> {
    sessions.min_by_key(|&(_, last_seen)| last_seen)
}

/// Idle timeout of an outbound socket, by destination port: request/response
/// protocols close fast, QUIC keeps its connection alive with its own pings.
fn protocol_timeout(port: u16, default: Duration) -> Duration {
    let short = match port {
        53 | 123 | 3478 | 5349 | 19302 => Duration::from_secs(10),
        443 => Duration::from_secs(30),
        _ => default,
    };
    short.min(default)
}

/// Serves one listener. When it closes, the sessions replying through it end.
pub(crate) async fn serve(server: Rc<Server>, listener: Rc<UdpSocket>) {
    let _closing = Closing {
        server: Rc::clone(&server),
        listener: Rc::clone(&listener),
    };
    let mut buf = vec![0u8; RECV_BUF_LEN];
    loop {
        let (n, from) = match listener.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                debug!(error = %e, "udp receive");
                continue;
            }
        };
        if let Err(rejection) = handle(&server, &listener, &mut buf[..n], from) {
            server.stats.udp_refused(from, rejection, n);
        }
    }
}

/// Ends a closed listener's sessions, which hold its socket and could no
/// longer reply.
struct Closing {
    server: Rc<Server>,
    listener: Rc<UdpSocket>,
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.server.udp.retire(SessionEnd::Listener, |s| {
            std::ptr::eq(s.listener.borrow().as_ptr(), Rc::as_ptr(&self.listener))
        });
    }
}

/// Runs the sweeps for the life of the server.
pub(crate) async fn sweep(server: Rc<Server>) {
    let relay = &server.udp;
    loop {
        sleep(SWEEP_INTERVAL).await;
        let now = Instant::now();
        relay
            .sessions
            .borrow_mut()
            .retain(|_, session| session.sweep(now));
        relay
            .closed
            .borrow_mut()
            .retain(|_, closed| client_recent(closed.last_seen, now));
    }
}

fn handle(
    server: &Rc<Server>,
    listener: &Rc<UdpSocket>,
    packet: &mut [u8],
    from: SocketAddr,
) -> Result<(), Rejection> {
    let relay = &server.udp;
    let live = server.live();
    let (wall, now) = clocks();
    let header = open_separate_header(&live.header_key, packet)?;
    let existing = relay.sessions.borrow().get(&header.session_id).cloned();
    let (session, request) = if let Some(session) = existing {
        if !session.window.borrow().check(header.packet_id) {
            return Err(Reject::Replay.into());
        }
        let request = open_client_packet(&session.key, packet, wall)?;
        if !session.window.borrow_mut().commit(header.packet_id) {
            return Err(Reject::Replay.into());
        }
        (session, request)
    } else {
        let key = SessionKey::new(&live.config.psk, header.session_id);
        let request = open_client_packet(&key, packet, wall)?;
        // A session ended early continues its old window.
        let window = match relay.closed.borrow().get(&header.session_id) {
            Some(closed) => {
                let mut window = closed.window.clone();
                if !window.commit(header.packet_id) {
                    return Err(Reject::Replay.into());
                }
                window
            }
            None => PacketWindow::starting_at(header.packet_id),
        };
        let server_id = server.random_u64().map_err(|_| Reject::Limit)?;
        // Last, so an eviction is never wasted on a session that fails to open.
        if relay.sessions.borrow().len() >= live.config.limits.max_udp_sessions {
            if !relay.evict(now) {
                return Err(Reject::Limit.into());
            }
            server.stats.udp_rejected.add(Reject::Limit);
        }
        relay.closed.borrow_mut().remove(&header.session_id);
        let id = server.next_id();
        let session = Rc::new_cyclic(|me: &Weak<Session>| Session {
            id,
            client_id: header.session_id,
            key,
            window: RefCell::new(window),
            server_id,
            server_key: SessionKey::new(&live.config.psk, server_id),
            next_packet_id: Cell::new(0),
            client: Cell::new(from),
            listener: RefCell::new(Rc::downgrade(listener)),
            last_seen: Cell::new(now),
            outbound: RefCell::new(None),
            pending: RefCell::default(),
            memo: RefCell::new(Vec::with_capacity(MEMO_TARGETS)),
            _counted: Counted::new(&server.stats.udp_sessions),
            created: now,
            up: Cell::new(0),
            down: Cell::new(0),
            routed: Cell::new(0),
            end: Cell::new(SessionEnd::Stopped),
            server: Rc::downgrade(server),
            _listed: server.conns.add(id, me.clone()),
        });
        add(&server.stats.udp_opened, 1);
        relay
            .sessions
            .borrow_mut()
            .insert(header.session_id, Rc::clone(&session));
        debug!(
            id,
            peer = %unmap(from),
            session = %format_args!("{:016x}", header.session_id),
            "udp open"
        );
        (session, request)
    };
    session.client.set(from);
    if !std::ptr::eq(session.listener.borrow().as_ptr(), Rc::as_ptr(listener)) {
        *session.listener.borrow_mut() = Rc::downgrade(listener);
    }
    session.last_seen.set(now);
    forward(server, &session, &request.target, request.payload, now);
    Ok(())
}

fn forward(
    server: &Rc<Server>,
    session: &Rc<Session>,
    target: &Address<'_>,
    payload: &[u8],
    now: Instant,
) {
    if let Some(memo) = recall(&session.memo.borrow(), target, now) {
        if let Some(route) = memo.route {
            // A failure is logged; only a new destination's is counted.
            let _ = session.send(server, route, payload);
        }
        return;
    }
    let (host, port) = match *target {
        Address::Ip(addr) => {
            let addr = unmap(addr);
            let routed = route_ip(&server.live(), addr, server.udp.dual_stack);
            if let Some(route) = session.settled(&server.stats, Target::Ip(addr), routed) {
                session.send_first(server, route, [payload]);
            }
            return;
        }
        Address::Domain(host, port) => (host, port),
    };
    if let Some(pending) = session
        .pending
        .borrow()
        .iter()
        .find(|p| *p.host == *host && p.port == port)
    {
        pending.enqueue(payload);
        return;
    }
    // Checked before the lookup starts: it runs in its own task, which
    // giving up the route would not cancel.
    let queued = &server.udp.queued;
    if let Some(full) = no_room(session, queued, payload.len()) {
        debug!(id = session.id, %target, reason = full, "udp destination dropped");
        return;
    }
    let pending = Rc::new(Pending::new(host, port, payload, Rc::clone(queued)));
    let mut settle = Box::pin(settle(
        Rc::clone(server),
        Rc::downgrade(session),
        Rc::clone(&pending),
    ));
    // Polled once in place: a cached name is settled now, and only one that
    // waits takes up the room checked above.
    if settle
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
    {
        pending.hold();
        session.pending.borrow_mut().push(pending);
        tokio::task::spawn_local(settle);
    }
}

/// Why a new destination may not wait for its route, if it may not.
fn no_room(session: &Session, queued: &Cell<usize>, first: usize) -> Option<&'static str> {
    if session.pending.borrow().len() >= MAX_PENDING_ROUTES {
        Some("too many routes waiting")
    } else if !fits(queued, first) {
        Some("route queue full")
    } else {
        None
    }
}

/// Whether `bytes` more stay within `MAX_QUEUED_TOTAL`.
fn fits(queued: &Cell<usize>, bytes: usize) -> bool {
    queued.get() + bytes <= MAX_QUEUED_TOTAL
}

/// Looks up a new destination and sends what queued for it. A session that
/// ended meanwhile is gone and sends nothing more.
async fn settle(server: Rc<Server>, session: Weak<Session>, pending: Rc<Pending>) {
    let (host, port) = (&pending.host, pending.port);
    let routed = route_domain(&server.live(), host, port, server.udp.dual_stack).await;
    let Some(session) = session.upgrade() else {
        return;
    };
    session
        .pending
        .borrow_mut()
        .retain(|p| !Rc::ptr_eq(p, &pending));
    let target = Target::Domain(host.clone(), port);
    if let Some(route) = session.settled(&server.stats, target, routed) {
        let queue = pending.queue.borrow();
        session.send_first(&server, route, queue.packets.iter().map(|p| &**p));
    }
}

fn is_for(target: &Target, address: &Address<'_>) -> bool {
    match (target, address) {
        (Target::Ip(a), Address::Ip(b)) => *a == unmap(*b),
        (Target::Domain(h, p), Address::Domain(h2, p2)) => **h == **h2 && p == p2,
        _ => false,
    }
}

/// The remembered outcome for `target`, if one still holds.
fn recall<'a>(memo: &'a [Memo], target: &Address<'_>, now: Instant) -> Option<&'a Memo> {
    memo.iter()
        .find(|m| is_for(&m.target, target) && m.until.is_none_or(|until| now < until))
}

/// Puts `new` first in place of an older outcome for its target, forgetting
/// the oldest past `MEMO_TARGETS`.
fn remember(memo: &mut Vec<Memo>, new: Memo) {
    memo.retain(|m| m.target != new.target);
    memo.truncate(MEMO_TARGETS - 1);
    memo.insert(0, new);
}

/// The routing outcome for a destination a session sent to, so packets to
/// the same place skip the lookup.
struct Memo {
    target: Target,
    /// `None`: unreachable; packets are dropped.
    route: Option<Route>,
    /// When it stops holding; `None`: not while the session remembers it.
    until: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Route {
    addr: SocketAddr,
    /// Idle timeout this destination asks of the outbound socket.
    timeout: Duration,
}

impl Route {
    fn new(live: &Live, addr: SocketAddr) -> Self {
        Self {
            addr,
            timeout: protocol_timeout(addr.port(), live.config.udp.timeout.get()),
        }
    }
}

/// A domain destination being looked up.
struct Pending {
    host: Box<str>,
    port: u16,
    queue: RefCell<Queue>,
    /// The server-wide count of queued bytes.
    budget: Rc<Cell<usize>>,
    /// This queue's bytes in `budget`: none until the route has to wait.
    charged: Cell<usize>,
}

struct Queue {
    /// In arrival order; never empty.
    packets: Vec<Box<[u8]>>,
    /// All of `packets`, the first included.
    bytes: usize,
}

impl Pending {
    fn new(host: &str, port: u16, first: &[u8], budget: Rc<Cell<usize>>) -> Self {
        Self {
            host: host.into(),
            port,
            queue: RefCell::new(Queue {
                packets: vec![first.into()],
                bytes: first.len(),
            }),
            budget,
            charged: Cell::new(0),
        }
    }

    /// Charges the first datagram to the server-wide budget, for a route
    /// that waits; the caller has checked that it `fits`.
    fn hold(&self) {
        let bytes = self.queue.borrow().bytes;
        self.budget.set(self.budget.get() + bytes);
        self.charged.set(bytes);
    }

    /// Holds a later datagram; beyond the limits it is dropped.
    fn enqueue(&self, payload: &[u8]) {
        let mut queue = self.queue.borrow_mut();
        let later = queue.bytes - queue.packets[0].len();
        if queue.packets.len() > MAX_QUEUED_PACKETS
            || later + payload.len() > MAX_QUEUED_BYTES
            || !fits(&self.budget, payload.len())
        {
            return;
        }
        self.budget.set(self.budget.get() + payload.len());
        self.charged.set(self.charged.get() + payload.len());
        queue.bytes += payload.len();
        queue.packets.push(payload.into());
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.budget.set(self.budget.get() - self.charged.get());
    }
}

/// Whether outbound sockets can be dual-stack: false on a host without IPv6.
fn host_is_dual_stack() -> bool {
    ssp_net::udp_socket(ANY_V6).is_ok()
}

/// Why a destination gets nothing sent to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Unreachable {
    #[error(transparent)]
    Lookup(LookupError),
    /// Every address found is of a family the socket lacks, or no family
    /// is left to try.
    #[error("no usable address")]
    NoAddress,
}

impl From<Unreachable> for Unreached {
    fn from(why: Unreachable) -> Self {
        match why {
            Unreachable::Lookup(e) => e.into(),
            Unreachable::NoAddress => Self::NoAddress,
        }
    }
}

/// What routing passed over without finding an address to send to: a
/// forbidden address explains the most, then one of a family the socket
/// lacks, then a family whose lookup failed. A forbidden destination reads
/// as it does for TCP.
#[derive(Debug, Default)]
struct Passed {
    /// The more telling of the failed lookups' errors.
    lookup: Option<LookupError>,
    /// An address the socket could reach, refused by `outbound.block_private`.
    forbidden: bool,
    /// An address of a family the socket lacks.
    foreign: bool,
}

impl Passed {
    fn lookup_failed(&mut self, e: LookupError) {
        self.lookup = Some(self.lookup.map_or(e, |first| first.more_telling(e)));
    }

    const fn why(&self) -> Unreachable {
        match self.lookup {
            _ if self.forbidden => Unreachable::Lookup(LookupError::Forbidden),
            Some(e) if !self.foreign => Unreachable::Lookup(e),
            _ => Unreachable::NoAddress,
        }
    }

    /// Whether a family went unanswered for now, whatever the other one
    /// gave: it may yet have a usable address.
    fn transient(&self) -> bool {
        self.lookup.is_some_and(LookupError::is_transient)
    }
}

fn route_ip(live: &Live, addr: SocketAddr, dual_stack: bool) -> Result<Route, Passed> {
    let mut passed = Passed::default();
    let block_private = live.config.outbound.block_private;
    match first_usable([addr.ip()], dual_stack, block_private, &mut passed) {
        Some(_) => Ok(Route::new(live, addr)),
        None => Err(passed),
    }
}

/// The route to a domain's first usable address, family by family in the
/// order `dns.strategy` gives.
async fn route_domain(
    live: &Live,
    host: &str,
    port: u16,
    dual_stack: bool,
) -> Result<Route, Passed> {
    let mut passed = Passed::default();
    let block_private = live.config.outbound.block_private;
    let Some((first, second)) = udp_families(live.config.dns.strategy.0, dual_stack) else {
        return Err(passed);
    };
    for family in [Some(first), second].into_iter().flatten() {
        match live.resolver.lookup(host, family).await {
            Ok(addrs) => {
                let addrs = addrs.iter().copied();
                if let Some(ip) = first_usable(addrs, dual_stack, block_private, &mut passed) {
                    return Ok(Route::new(live, SocketAddr::new(ip, port)));
                }
            }
            Err(e) => passed.lookup_failed(e),
        }
    }
    Err(passed)
}

fn first_usable(
    addrs: impl IntoIterator<Item = IpAddr>,
    dual_stack: bool,
    block_private: bool,
    passed: &mut Passed,
) -> Option<IpAddr> {
    addrs.into_iter().find(|&ip| {
        if !dual_stack && ip.is_ipv6() {
            passed.foreign = true;
            false
        } else if block_private && outbound::is_forbidden(ip) {
            passed.forbidden = true;
            false
        } else {
            true
        }
    })
}

/// Families to try for a UDP domain destination, in order. A socket that is
/// not dual-stack can only reach IPv4.
fn udp_families(strategy: Strategy, dual_stack: bool) -> Option<(Family, Option<Family>)> {
    let (first, second) = families(strategy);
    if dual_stack {
        Some((first, second))
    } else if first == Family::V4 || second == Some(Family::V4) {
        Some((Family::V4, None))
    } else {
        None
    }
}

async fn replies(
    server: Weak<Server>,
    session: Weak<Session>,
    socket: Rc<UdpSocket>,
    last_active: Rc<Cell<Instant>>,
) {
    loop {
        // Fails only once the runtime is shutting down.
        if socket.readable().await.is_err() {
            return;
        }
        let (Some(server), Some(session)) = (server.upgrade(), session.upgrade()) else {
            return;
        };
        let live = server.live();
        let mut buf = server.udp.scratch.borrow_mut();
        // Drain everything queued; try_recv_from clears readiness on WouldBlock.
        loop {
            // One byte more than a reply may carry: a longer datagram is
            // dropped whole instead of relayed truncated.
            let (n, from) = match socket
                .try_recv_from(&mut buf[REPLY_PREFIX_MAX..=REPLY_PREFIX_MAX + MAX_REPLY_PAYLOAD])
            {
                Ok(received) => received,
                Err(e) => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        debug!(id = session.id, error = %e, "udp outbound receive");
                    }
                    break;
                }
            };
            last_active.set(Instant::now());
            if n > MAX_REPLY_PAYLOAD {
                debug!(id = session.id, from = %unmap(from), "udp reply too long: dropped");
                continue;
            }
            let source = unmap(from);
            let start = REPLY_PREFIX_MAX - server_prefix_len(source, 0);
            let packet_id = session.next_packet_id.get();
            session.next_packet_id.set(packet_id.wrapping_add(1));
            let header = ServerPacketHeader {
                separate: SeparateHeader {
                    session_id: session.server_id,
                    packet_id,
                },
                client_session_id: session.client_id,
                source,
                padding_len: 0,
            };
            let frame = &mut buf[start..REPLY_PREFIX_MAX + n + TAG_LEN];
            seal_server_packet(
                &live.header_key,
                &session.server_key,
                &header,
                unix_time(),
                frame,
            );
            let client = session.client.get();
            // A full send buffer drops the datagram, as the network would.
            let Some(listener) = session.listener.borrow().upgrade() else {
                return;
            };
            match ssp_net::send_to_now(&*listener, frame, client) {
                Ok(_) => {
                    add(&server.stats.bytes_down, n);
                    add(&session.down, n);
                }
                Err(e) => debug!(id = session.id, error = %e, "udp reply failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forbidden_address_explains_the_most_then_a_foreign_one() {
        let mut passed = Passed::default();
        assert_eq!(passed.why(), Unreachable::NoAddress);
        passed.lookup = Some(LookupError::NotFound);
        assert_eq!(passed.why(), Unreachable::Lookup(LookupError::NotFound));
        passed.foreign = true;
        assert_eq!(passed.why(), Unreachable::NoAddress);
        passed.forbidden = true;
        assert_eq!(passed.why(), Unreachable::Lookup(LookupError::Forbidden));
        let forbidden = Passed {
            forbidden: true,
            ..Passed::default()
        };
        assert_eq!(forbidden.why().to_string(), "private destination");
    }

    #[test]
    fn a_family_unanswered_for_now_leaves_the_outcome_open() {
        use LookupError::{Busy, Failed, NotFound, Timeout};
        let passed = |errors: &[LookupError]| {
            let mut passed = Passed::default();
            for &e in errors {
                passed.lookup_failed(e);
            }
            passed
        };
        for e in [Timeout, Failed, Busy] {
            for errors in [[e, NotFound], [NotFound, e]] {
                let mut passed = passed(&errors);
                assert_eq!(passed.why(), Unreachable::Lookup(e));
                assert!(passed.transient());
                // The other family's address was private: that is the reason
                // to give, and still not the last word.
                passed.forbidden = true;
                assert_eq!(passed.why(), Unreachable::Lookup(LookupError::Forbidden));
                assert!(passed.transient());
            }
        }
        assert!(!passed(&[NotFound, NotFound]).transient());
        assert!(!passed(&[]).transient());
    }

    #[test]
    fn addresses_are_passed_over_by_family_before_the_guard() {
        let private_v4: IpAddr = "10.0.0.1".parse().unwrap();
        let private_v6: IpAddr = "fd00::1".parse().unwrap();
        let mut passed = Passed::default();
        assert_eq!(
            first_usable([private_v6, private_v4], false, true, &mut passed),
            None
        );
        assert!(passed.foreign && passed.forbidden);
        let mut passed = Passed::default();
        assert_eq!(first_usable([private_v6], false, true, &mut passed), None);
        assert!(passed.foreign && !passed.forbidden);
        let mut passed = Passed::default();
        assert_eq!(
            first_usable([private_v4], true, false, &mut passed),
            Some(private_v4)
        );
        assert!(!passed.foreign && !passed.forbidden);
    }

    /// A pending route that waits, its first datagram charged if it fits.
    fn held(first: &[u8], budget: Rc<Cell<usize>>) -> Option<Pending> {
        fits(&budget, first.len()).then(|| {
            let pending = Pending::new("a.test", 443, first, budget);
            pending.hold();
            pending
        })
    }

    #[test]
    fn an_unheld_route_charges_nothing() {
        let budget = Rc::new(Cell::new(100));
        drop(Pending::new("a.test", 443, &[0; 1200], Rc::clone(&budget)));
        assert_eq!(budget.get(), 100);
    }

    #[test]
    fn queued_bytes_stay_within_the_budget() {
        let budget = Rc::new(Cell::new(MAX_QUEUED_TOTAL - 3000));
        let a = held(&[0; 1200], Rc::clone(&budget)).unwrap();
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 1800);
        a.enqueue(&[0; 1200]);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 600);
        // No room: neither a later datagram nor a new destination is held.
        a.enqueue(&[0; 1200]);
        assert!(held(&[0; 1200], Rc::clone(&budget)).is_none());
        assert_eq!(a.queue.borrow().packets.len(), 2);
        drop(a);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 3000);
    }

    #[test]
    fn per_destination_limits_exclude_the_first_packet() {
        let budget = Rc::new(Cell::new(0));
        let p = held(&vec![0; 60_000], Rc::clone(&budget)).unwrap();
        for _ in 0..20 {
            p.enqueue(&[0; 1000]);
        }
        assert_eq!(p.queue.borrow().packets.len(), 1 + MAX_QUEUED_PACKETS);
        p.enqueue(&[0; 1]);
        assert_eq!(budget.get(), 60_000 + 1000 * MAX_QUEUED_PACKETS);
    }

    #[test]
    fn short_protocols_close_early() {
        let default = Duration::from_secs(300);
        assert_eq!(protocol_timeout(53, default), Duration::from_secs(10));
        assert_eq!(protocol_timeout(443, default), Duration::from_secs(30));
        assert_eq!(protocol_timeout(8080, default), default);
        assert_eq!(
            protocol_timeout(53, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn queued_bytes_stop_exactly_at_the_per_destination_limit() {
        let budget = Rc::new(Cell::new(0));
        let p = held(&[0; 100], Rc::clone(&budget)).unwrap();
        p.enqueue(&[0; MAX_QUEUED_BYTES / 2]);
        p.enqueue(&[0; MAX_QUEUED_BYTES / 2]);
        assert_eq!(p.queue.borrow().packets.len(), 3);
        p.enqueue(&[0; 1]);
        assert_eq!(p.queue.borrow().packets.len(), 3);
        assert_eq!(budget.get(), 100 + MAX_QUEUED_BYTES);
    }

    #[test]
    fn the_server_wide_budget_fills_exactly() {
        let budget = Rc::new(Cell::new(MAX_QUEUED_TOTAL - 1000));
        let p = held(&[0; 500], Rc::clone(&budget)).unwrap();
        p.enqueue(&[0; 499]);
        assert!(held(&[0; 1], Rc::clone(&budget)).is_some());
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 1);
        p.enqueue(&[0; 1]);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL);
        p.enqueue(&[0; 1]);
        assert!(held(&[0; 1], Rc::clone(&budget)).is_none());
        assert_eq!(p.queue.borrow().packets.len(), 3);
    }

    #[test]
    fn limits_are_what_the_docs_say() {
        // 65 507 bytes less the 54-byte prefix of a reply from IPv6, less the tag.
        assert_eq!(REPLY_PREFIX_MAX, 54);
        assert_eq!(MAX_REPLY_PAYLOAD, 65_437);
        assert_eq!(MAX_QUEUED_TOTAL, 8 << 20);
    }

    #[test]
    fn a_forgotten_session_has_no_packet_left_to_replay() {
        // The last packet's timestamp was checked `millis` into wall-clock
        // second `second`, stamped as far ahead as the check allows, and
        // `last_seen` read at that moment (no earlier: `clocks`). Once
        // `client_recent` lets the session go, a replay must fail the check.
        let last_seen = Instant::now();
        let forgotten = SESSION_KEEP;
        assert!(client_recent(
            last_seen,
            last_seen + forgotten - Duration::from_millis(1)
        ));
        assert!(!client_recent(last_seen, last_seen + forgotten));
        let psk = ss2022::Psk::new(ss2022::Method::Aes128Gcm, &[7; 16]).unwrap();
        let header_key = ss2022::udp::HeaderKey::new(&psk);
        let key = SessionKey::new(&psk, 1);
        let second = 1_000_000;
        let sealed = ss2022::client::seal_client_packet(
            &header_key,
            &key,
            SeparateHeader {
                session_id: 1,
                packet_id: 0,
            },
            &Address::Ip(SocketAddr::from(([192, 0, 2, 1], 53))),
            0,
            b"x",
            second + MAX_TIME_DIFF,
        );
        let open_at = |now| {
            let mut packet = sealed.clone();
            open_separate_header(&header_key, &mut packet).unwrap();
            open_client_packet(&key, &mut packet, now).map(|_| ())
        };
        assert!(open_at(second).is_ok());
        for millis in [0, 500, 999] {
            let reading = second + (Duration::from_millis(millis) + forgotten).as_secs();
            assert!(
                matches!(open_at(reading), Err(ss2022::ProtocolError::Timestamp(_))),
                "a packet arriving {millis} ms into its second replays at {reading}"
            );
        }
    }

    #[test]
    fn the_latest_destinations_are_remembered() {
        let ip = |port| Target::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let addr = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let route = |port| {
            Some(Route {
                addr: SocketAddr::from(([192, 0, 2, 1], port)),
                timeout: Duration::from_secs(60),
            })
        };
        let outcome = |port, route| Memo {
            target: ip(port),
            route,
            until: None,
        };
        let now = Instant::now();
        let mut memo = Vec::new();
        let ports = 1..=u16::try_from(MEMO_TARGETS).unwrap() + 1;
        for port in ports.clone() {
            remember(&mut memo, outcome(port, route(port)));
        }
        assert_eq!(memo.len(), MEMO_TARGETS);
        // The oldest is forgotten; the rest answer with their own route.
        assert!(recall(&memo, &addr(1), now).is_none());
        for port in ports.skip(1) {
            let got = recall(&memo, &addr(port), now).unwrap().route.unwrap();
            assert_eq!(got.addr.port(), port);
        }
        // Again: moves to the front, without a duplicate, and may change.
        remember(&mut memo, outcome(5, None));
        assert_eq!(memo.len(), MEMO_TARGETS);
        assert_eq!(memo[0].target, ip(5));
        assert_eq!(recall(&memo, &addr(5), now).unwrap().route, None);
        assert_eq!(memo.iter().filter(|m| m.target == ip(5)).count(), 1);
    }

    #[test]
    fn an_outcome_with_an_end_holds_until_then() {
        let until = Instant::now() + RETRY_AFTER;
        let memo = [Memo {
            target: Target::Domain("example.com".into(), 53),
            route: None,
            until: Some(until),
        }];
        let name = Address::Domain("example.com", 53);
        assert!(recall(&memo, &name, until - Duration::from_millis(1)).is_some());
        assert!(recall(&memo, &name, until).is_none());
    }

    #[test]
    fn a_memo_matches_only_its_destination() {
        let ip = Target::Ip("192.0.2.1:53".parse().unwrap());
        assert!(is_for(
            &ip,
            &Address::Ip("[::ffff:192.0.2.1]:53".parse().unwrap())
        ));
        assert!(!is_for(&ip, &Address::Ip("192.0.2.1:54".parse().unwrap())));
        assert!(!is_for(&ip, &Address::Domain("192.0.2.1", 53)));
        let domain = Target::Domain("example.com".into(), 53);
        assert!(is_for(&domain, &Address::Domain("example.com", 53)));
        assert!(!is_for(&domain, &Address::Domain("example.com", 54)));
        assert!(!is_for(&domain, &Address::Domain("example.org", 53)));
        assert!(!is_for(
            &domain,
            &Address::Ip("192.0.2.1:53".parse().unwrap())
        ));
    }

    #[test]
    fn ipv4_only_sockets_look_up_ipv4_only() {
        use Family::{V4, V6};
        assert_eq!(
            udp_families(Strategy::PreferIpv6, true),
            Some((V6, Some(V4)))
        );
        assert_eq!(udp_families(Strategy::PreferIpv6, false), Some((V4, None)));
        assert_eq!(udp_families(Strategy::PreferIpv4, false), Some((V4, None)));
        assert_eq!(udp_families(Strategy::Ipv4Only, false), Some((V4, None)));
        assert_eq!(udp_families(Strategy::Ipv6Only, false), None);
    }

    #[test]
    fn usable_addresses_follow_the_socket_family_and_block_private() {
        let public4: IpAddr = "8.8.8.8".parse().unwrap();
        let public6: IpAddr = "2001:4860:4860::8888".parse().unwrap();
        let private: IpAddr = "10.0.0.1".parse().unwrap();
        let usable = |ip, dual_stack, block_private| {
            first_usable([ip], dual_stack, block_private, &mut Passed::default()).is_some()
        };
        assert!(usable(public4, false, true));
        assert!(!usable(public6, false, false));
        assert!(usable(public6, true, true));
        assert!(!usable(private, true, true));
        assert!(usable(private, true, false));
    }

    #[test]
    fn sessions_stay_while_recent_and_the_silent_longest_goes_first() {
        let now = Instant::now() + Duration::from_secs(100);
        let ago = |s| now - Duration::from_secs(s);
        assert!(client_recent(ago(60), now));
        assert!(!client_recent(ago(61), now));
        let timeout = Duration::from_secs(10);
        assert!(!outbound_idle(ago(10), timeout, now));
        assert!(outbound_idle(ago(11), timeout, now));
        let sessions = [(1, ago(61)), (2, ago(90)), (3, ago(5))];
        assert_eq!(idlest(sessions.into_iter()), Some((2, ago(90))));
        assert_eq!(idlest(std::iter::empty()), None);
    }
}
