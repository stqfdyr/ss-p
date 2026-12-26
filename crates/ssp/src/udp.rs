//! UDP: sessions keyed by client session ID (SIP022 3.2).
//!
//! Each client session gets its own server session ID and one outbound
//! socket. A packet touches session state (replay window, client address,
//! the session's creation) only once it fully validated (SIP022 3.2.4).
//! Sessions are server-wide: a packet replayed to another listen address
//! meets the same replay window, and replies leave through the listener the
//! client last sent to. The outbound socket closes after the protocol's idle
//! timeout; the session and its replay window stay for `SESSION_KEEP` after
//! the last client packet. At `max_udp_sessions` a new session evicts the
//! one whose client has been silent longest, if for that long: replies,
//! which anyone can send to an outbound port, never hold a slot against a
//! new client.
//!
//! A destination is routed when a session first sends to it: an address on
//! the spot, a domain once looked up. Until then later datagrams to it wait
//! in a short queue, and go out in order. The session remembers the outcome,
//! but a failure, or a domain's address without a route, only for
//! `RETRY_AFTER`.

mod route;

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
        ClientPacket, SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet,
        open_separate_header, seal_server_packet, server_prefix_len,
    },
};
use tokio::{
    net::UdpSocket,
    time::{Instant, sleep},
};
use tracing::debug;

use self::route::{
    Cached, Domain, MEMO_TARGETS, Memo, Passed, Pending, Route, address_of, fails_as_before, fits,
    has_failed, recall, remember, route_cached, route_domain, route_ip, route_soon,
};
use crate::{
    conns::{Conn, Registration},
    logging::{self, access},
    proto::{ConnInfo, Transport},
    random,
    state::{Live, State},
    stats::{Counted, Reject, Rejection, add},
    target::{Target, for_socket, unmap},
    task::AbortOnDrop,
    tcp,
    time::unix_time,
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
/// The same for destinations with an address in hand, which wait but a moment
/// for a newer one; further ones do without.
const MAX_PENDING_REFRESHES: usize = 64;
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
/// What a session relays of its replies before it yields, as one direction of
/// a TCP relay does. The runtime is single-threaded, and anyone can send to an
/// outbound port: replies that come faster than they are relayed would
/// otherwise stop every other connection for as long as they last.
const REPLY_SLICE: usize = 64 * 1024;
/// What a datagram counts for at least: its system calls cost as much as
/// relaying some 2 KiB.
const DATAGRAM_COST: usize = 2 * 1024;
const ANY_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
const ANY_V6: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// The sessions of every listener and what their tasks share.
pub(crate) struct Relay {
    state: Rc<State>,
    /// Its unauthenticated connections leave outbound sockets some descriptors.
    tcp: Rc<tcp::Relay>,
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
    pub(crate) fn new(state: Rc<State>, tcp: Rc<tcp::Relay>) -> Self {
        Self {
            state,
            tcp,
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

    /// Opens a session for its first packet, which has validated under `key`.
    fn admit(
        self: &Rc<Self>,
        live: &Live,
        header: &SeparateHeader,
        key: SessionKey,
        arrival: &Arrival<'_>,
    ) -> Result<Rc<Session>, Reject> {
        let state = &self.state;
        let client_id = header.session_id;
        let window = self.window(header)?;
        let server_id = random::number().map_err(|_| Reject::Random)?;
        // Last, so an eviction is never wasted on a session that fails to open.
        self.make_room(live.config.limits.max_udp_sessions, arrival.now)?;
        self.closed.borrow_mut().remove(&client_id);
        let id = state.next_id();
        let session = Rc::new_cyclic(|me: &Weak<Session>| Session {
            id,
            client_id,
            key,
            window: RefCell::new(window),
            server_id,
            server_key: SessionKey::new(&live.config.psk, server_id),
            next_packet_id: Cell::new(0),
            client: Cell::new(arrival.from),
            listener: RefCell::new(Rc::downgrade(arrival.listener)),
            last_seen: Cell::new(arrival.now),
            outbound: RefCell::new(None),
            pending: RefCell::default(),
            memo: RefCell::new(Vec::with_capacity(MEMO_TARGETS)),
            _counted: Counted::new(&state.stats.udp_sessions),
            created: arrival.now,
            up: Cell::new(0),
            down: Cell::new(0),
            routed: Cell::new(0),
            end: Cell::new(SessionEnd::Stopped),
            relay: Rc::downgrade(self),
            _listed: state.conns.add(id, me.clone()),
        });
        add(&state.stats.udp_opened, 1);
        self.sessions
            .borrow_mut()
            .insert(client_id, Rc::clone(&session));
        debug!(
            id,
            peer = %unmap(arrival.from),
            session = %format_args!("{client_id:016x}"),
            "udp open"
        );
        Ok(session)
    }

    /// The replay window for a new session, the packet of `header` in it. A
    /// session ended early continues its old one.
    fn window(&self, header: &SeparateHeader) -> Result<PacketWindow, Reject> {
        match self.closed.borrow().get(&header.session_id) {
            Some(closed) => {
                let mut window = closed.window.clone();
                if !window.commit(header.packet_id) {
                    return Err(Reject::Replay);
                }
                Ok(window)
            }
            None => Ok(PacketWindow::starting_at(header.packet_id)),
        }
    }

    /// Evicts sessions until fewer than `limit` are open, those whose clients
    /// have been silent longest and past `SESSION_KEEP`: several at once when
    /// a reload has lowered it.
    fn make_room(&self, limit: usize, now: Instant) -> Result<(), Reject> {
        let mut sessions = self.sessions.borrow_mut();
        let excess = (sessions.len() + 1).saturating_sub(limit);
        if excess == 0 {
            return Ok(());
        }
        if self.full_until.get().is_some_and(|until| now < until) {
            return Err(Reject::Limit);
        }
        let seen = sessions.iter().map(|(&id, s)| (s.last_seen.get(), id));
        for (last_seen, id) in earliest(seen.collect(), excess) {
            if client_recent(last_seen, now) {
                // Sessions enter with the present and `last_seen` only moves
                // forward, so none can be evicted sooner.
                self.full_until.set(Some(last_seen + SESSION_KEEP));
                return Err(Reject::Limit);
            }
            if let Some(session) = sessions.remove(&id) {
                session.end.set(SessionEnd::Evicted);
            }
            self.state.stats.udp_rejected.add(Reject::Limit);
        }
        Ok(())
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
    /// Destinations waiting on their route, at most `MAX_PENDING_ROUTES` and
    /// `MAX_PENDING_REFRESHES`.
    pending: RefCell<Vec<Rc<Pending>>>,
    /// Latest routing outcomes, last used first, at most `MEMO_TARGETS` of a kind.
    memo: RefCell<Vec<Memo>>,
    _counted: Counted,
    created: Instant,
    up: Cell<u64>,
    down: Cell<u64>,
    /// Destinations routed, a destination again once `memo` stops answering
    /// for it.
    routed: Cell<u64>,
    end: Cell<SessionEnd>,
    relay: Weak<Relay>,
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

    /// Checks a further packet against the window and opens it; only one that
    /// validates is recorded.
    fn open<'a>(
        &self,
        header: &SeparateHeader,
        packet: &'a mut [u8],
        wall: u64,
    ) -> Result<ClientPacket<'a>, Rejection> {
        if !self.window.borrow().check(header.packet_id) {
            return Err(Reject::Replay.into());
        }
        let request = open_client_packet(&self.key, packet, wall)?;
        if !self.window.borrow_mut().commit(header.packet_id) {
            return Err(Reject::Replay.into());
        }
        Ok(request)
    }

    /// Replies go to where the last valid packet came from (SIP022 3.2.4).
    fn heard(&self, arrival: &Arrival<'_>) {
        self.client.set(arrival.from);
        self.last_seen.set(arrival.now);
        let mut listener = self.listener.borrow_mut();
        if !std::ptr::eq(listener.as_ptr(), Rc::as_ptr(arrival.listener)) {
            *listener = Rc::downgrade(arrival.listener);
        }
    }

    /// Logs what routing `target` came to, counts a failure, remembers the
    /// outcome and sends the datagrams that waited for it.
    fn settled<'a>(
        self: &Rc<Self>,
        relay: &Rc<Relay>,
        target: Target,
        routed: &Result<Route, Passed>,
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) {
        self.routed.set(self.routed.get() + 1);
        let why = routed.as_ref().err().map(Passed::why);
        if let Some(why) = why {
            relay.state.stats.udp_unreached.add(why.into());
        }
        let mut memos = self.memo.borrow_mut();
        let new = Memo::new(target, routed);
        let (memo, taken) = remember(&mut memos, new, Instant::now());
        let route = memo.route.filter(|_| routed.is_ok());
        access!(
            id = self.id,
            peer = %unmap(self.client.get()),
            target = %memo.target,
            remote = route.map(|r| display(r.addr)),
            error = why.map(display),
            "udp routed"
        );
        drop(memos);
        // What waited for a domain that keeps its address had failed to go
        // there, and later datagrams may have got through.
        if let Some(route) = taken {
            self.send_first(relay, route, payloads);
        }
    }

    /// The same for an outcome that took no waiting. A failure that is still the
    /// same has been logged and counted.
    fn settled_at_once(
        self: &Rc<Self>,
        relay: &Rc<Relay>,
        target: &Address<'_>,
        routed: &Result<Route, Passed>,
        payload: &[u8],
    ) {
        let again = fails_as_before(&mut self.memo.borrow_mut(), target, routed, Instant::now());
        if !again {
            self.settled(relay, target.into(), routed, [payload]);
        }
    }

    /// Sends the datagrams that waited for a route. If any fails, the
    /// destination counts as unreached once, as when routing fails; a full
    /// send buffer says nothing about the destination.
    fn send_first<'a>(
        self: &Rc<Self>,
        relay: &Rc<Relay>,
        route: Route,
        payloads: impl IntoIterator<Item = &'a [u8]>,
    ) {
        let mut failed = None;
        for payload in payloads {
            if let Err(e) = self.send(relay, route, payload)
                && e.kind() != io::ErrorKind::WouldBlock
            {
                failed = Some(e);
            }
        }
        if let Some(e) = failed {
            relay.state.stats.udp_unreached.add((&e).into());
        }
    }

    /// Sends one datagram to a routed destination, opening the outbound
    /// socket if it is closed. A full send buffer drops the datagram rather
    /// than stalling every session.
    fn send(self: &Rc<Self>, relay: &Rc<Relay>, route: Route, payload: &[u8]) -> io::Result<()> {
        let mut slot = self.outbound.borrow_mut();
        let outbound = match &mut *slot {
            Some(outbound) => {
                outbound.timeout = outbound.timeout.max(route.timeout);
                outbound
            }
            empty @ None => match self.open_outbound(relay, route.timeout) {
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
            for_socket(route.addr, relay.dual_stack),
        )
        .inspect_err(|e| debug!(id = self.id, to = %route.addr, error = %e, "udp send failed"))?;
        add(&relay.state.stats.bytes_up, payload.len());
        add(&self.up, payload.len());
        outbound.last_active.set(Instant::now());
        Ok(())
    }

    fn open_outbound(
        self: &Rc<Self>,
        relay: &Rc<Relay>,
        timeout: Duration,
    ) -> io::Result<Outbound> {
        let any = if relay.dual_stack { ANY_V6 } else { ANY_V4 };
        let socket = ssp_net::udp_socket(any).inspect_err(|e| {
            if ssp_net::out_of_sockets(e) {
                // For the client's next datagram.
                relay.tcp.make_room();
            }
        })?;
        let socket = Rc::new(UdpSocket::from_std(socket)?);
        let counted = Counted::new(&relay.state.stats.udp_sockets);
        // As many for the next one.
        relay.tcp.spare_files(0);
        let last_active = Rc::new(Cell::new(Instant::now()));
        let replies = tokio::task::spawn_local(replies(
            Rc::downgrade(relay),
            Rc::downgrade(self),
            Rc::clone(&socket),
            Rc::clone(&last_active),
        ));
        Ok(Outbound {
            socket,
            last_active,
            timeout,
            _replies: AbortOnDrop(replies),
            _counted: counted,
        })
    }

    /// Seals the `n` bytes from `source` that `buf` holds after
    /// `REPLY_PREFIX_MAX`; returns the packet, which starts within that prefix.
    fn seal_reply<'a>(
        &self,
        live: &Live,
        source: SocketAddr,
        buf: &'a mut [u8],
        n: usize,
    ) -> &'a [u8] {
        let packet_id = self.next_packet_id.get();
        self.next_packet_id.set(packet_id.wrapping_add(1));
        let header = ServerPacketHeader {
            separate: SeparateHeader {
                session_id: self.server_id,
                packet_id,
            },
            client_session_id: self.client_id,
            source,
            padding_len: 0,
        };
        let start = REPLY_PREFIX_MAX - server_prefix_len(source, 0);
        let packet = &mut buf[start..REPLY_PREFIX_MAX + n + TAG_LEN];
        seal_server_packet(
            &live.header_key,
            &self.server_key,
            &header,
            unix_time(),
            packet,
        );
        packet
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
        if let Some(relay) = self.relay.upgrade() {
            relay.retire(SessionEnd::Closed, |s| std::ptr::eq(s, self));
        }
    }
}

struct Outbound {
    socket: Rc<UdpSocket>,
    last_active: Rc<Cell<Instant>>,
    /// The longest timeout of the destinations sent to since the socket opened.
    timeout: Duration,
    _replies: AbortOnDrop,
    _counted: Counted,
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

/// The first `n` of `seen`, in order.
fn earliest(mut seen: Vec<(Instant, u64)>, n: usize) -> Vec<(Instant, u64)> {
    if n < seen.len() {
        seen.select_nth_unstable(n);
        seen.truncate(n);
    }
    seen.sort_unstable();
    seen
}

/// Serves one listener. When it closes, the sessions replying through it end.
pub(crate) async fn serve(relay: Rc<Relay>, listener: Rc<UdpSocket>) {
    let _closing = Closing {
        relay: Rc::clone(&relay),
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
        if let Err(rejection) = handle(&relay, &listener, &mut buf[..n], from) {
            relay.state.stats.udp_refused(from, rejection, n);
        }
    }
}

/// Ends a closed listener's sessions, which hold its socket and could no
/// longer reply.
struct Closing {
    relay: Rc<Relay>,
    listener: Rc<UdpSocket>,
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.relay.retire(SessionEnd::Listener, |s| {
            std::ptr::eq(s.listener.borrow().as_ptr(), Rc::as_ptr(&self.listener))
        });
    }
}

/// Runs the sweeps for the life of the server.
pub(crate) async fn sweep(relay: Rc<Relay>) {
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
    relay: &Rc<Relay>,
    listener: &Rc<UdpSocket>,
    packet: &mut [u8],
    from: SocketAddr,
) -> Result<(), Rejection> {
    let live = relay.state.live();
    let (wall, now) = clocks();
    let header = open_separate_header(&live.header_key, packet)?;
    let arrival = Arrival {
        listener,
        from,
        now,
    };
    let existing = relay.sessions.borrow().get(&header.session_id).cloned();
    let (session, request) = if let Some(session) = existing {
        let request = session.open(&header, packet, wall)?;
        session.heard(&arrival);
        (session, request)
    } else {
        let key = SessionKey::new(&live.config.psk, header.session_id);
        let request = open_client_packet(&key, packet, wall)?;
        (relay.admit(&live, &header, key, &arrival)?, request)
    };
    forward(relay, &session, &request.target, request.payload, now);
    Ok(())
}

/// How a client packet came in.
struct Arrival<'a> {
    listener: &'a Rc<UdpSocket>,
    from: SocketAddr,
    now: Instant,
}

/// Sends a datagram where its destination is known to be, or routes it.
fn forward(
    relay: &Rc<Relay>,
    session: &Rc<Session>,
    target: &Address<'_>,
    payload: &[u8],
    now: Instant,
) {
    if let Some(known) = recall(&mut session.memo.borrow_mut(), target, now) {
        let Some(route) = known.route else {
            return;
        };
        // A failure is logged; only a new destination's is counted.
        let sent = session.send(relay, route, payload);
        if !known.is_given_up(sent, now) {
            return;
        }
    }
    match *target {
        Address::Ip(addr) => {
            let routed = route_ip(&relay.state.live(), unmap(addr), relay.dual_stack);
            session.settled_at_once(relay, target, &routed, payload);
        }
        Address::Domain(host, port) => look_up(relay, session, host, port, payload),
    }
}

/// Queues a datagram for a domain being looked up, starting the lookup with
/// the first.
fn look_up(relay: &Rc<Relay>, session: &Rc<Session>, host: &str, port: u16, payload: &[u8]) {
    if let Some(pending) = session
        .pending
        .borrow()
        .iter()
        .find(|p| *p.host == *host && p.port == port)
    {
        pending.enqueue(payload);
        return;
    }
    let settled = |routed: &Result<Route, Passed>| {
        session.settled_at_once(relay, &Address::Domain(host, port), routed, payload);
    };
    // Its address, if it has one, was given up.
    let lost = address_of(&session.memo.borrow(), host, port);
    let domain = Domain { host, port, lost };
    let in_hand = match route_cached(&relay.state.live(), domain, relay.dual_stack) {
        Some(Cached::Known(routed)) => return settled(&routed),
        Some(Cached::InHand(route)) => Some(route),
        None => None,
    };
    // Checked before the lookup starts: it runs in its own task, which
    // giving up the route would not cancel.
    let queued = &relay.queued;
    let again = has_failed(&session.memo.borrow(), host, port);
    if let Some(reason) = no_room(session, queued, payload.len(), again, in_hand.is_some()) {
        if let Some(route) = in_hand {
            return settled(&Ok(route));
        }
        debug!(
            id = session.id,
            target = %format_args!("{host}:{port}"),
            reason,
            "udp destination dropped"
        );
        return;
    }
    let budget = Rc::clone(queued);
    let pending = Rc::new(Pending::new(host, port, payload, budget, in_hand.is_some()));
    let mut settle = Box::pin(settle(
        Rc::clone(relay),
        Rc::downgrade(session),
        Rc::clone(&pending),
        lost,
    ));
    // Polled once in place: one whose query failed or went unanswered a moment
    // ago is settled now and takes no place.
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

/// Why a destination may not wait for its route, if it may not. One that failed
/// before leaves the last place free: names that keep failing would otherwise
/// hold every place, one lookup after another, and keep new ones out.
fn no_room(
    session: &Session,
    queued: &Cell<usize>,
    first: usize,
    again: bool,
    in_hand: bool,
) -> Option<&'static str> {
    let places = if in_hand {
        MAX_PENDING_REFRESHES
    } else {
        MAX_PENDING_ROUTES
    };
    let pending = session.pending.borrow();
    let taken = pending.iter().filter(|p| p.in_hand == in_hand);
    if taken.count() >= places - usize::from(again) {
        Some("too many routes waiting")
    } else if !fits(queued, first) {
        Some("route queue full")
    } else {
        None
    }
}

/// Looks up a new destination and sends what queued for it. A session that
/// ended meanwhile is gone and sends nothing more.
async fn settle(
    relay: Rc<Relay>,
    session: Weak<Session>,
    pending: Rc<Pending>,
    lost: Option<SocketAddr>,
) {
    let (host, port) = (&pending.host, pending.port);
    let domain = Domain { host, port, lost };
    let (live, dual_stack) = (relay.state.live(), relay.dual_stack);
    let routed = if pending.in_hand {
        route_soon(&live, domain, dual_stack).await
    } else {
        route_domain(&live, domain, dual_stack).await
    };
    drop(live);
    let Some(session) = session.upgrade() else {
        return;
    };
    if routed.as_ref().is_err_and(Passed::lacked_socket) {
        // For the client's next datagram.
        relay.tcp.make_room();
    }
    session
        .pending
        .borrow_mut()
        .retain(|p| !Rc::ptr_eq(p, &pending));
    let queue = pending.queue.borrow();
    let waited = queue.packets.iter().map(|p| &**p);
    if pending.in_hand && routed.as_ref().is_err_and(Passed::unanswered) {
        // The address in hand is gone and the other family unanswered: a name
        // to wait for like others, if there is a place.
        for payload in waited {
            look_up(&relay, &session, host, port, payload);
        }
        return;
    }
    let target = Target::Domain(host.clone(), port);
    session.settled(&relay, target, &routed, waited);
}

/// Whether outbound sockets can be dual-stack: false on a host without IPv6.
fn host_is_dual_stack() -> bool {
    ssp_net::udp_socket(ANY_V6).is_ok()
}

/// Relays what comes back to a session's outbound socket.
async fn replies(
    relay: Weak<Relay>,
    session: Weak<Session>,
    socket: Rc<UdpSocket>,
    last_active: Rc<Cell<Instant>>,
) {
    loop {
        // Fails only once the runtime is shutting down.
        if socket.readable().await.is_err() {
            return;
        }
        let (Some(relay), Some(session)) = (relay.upgrade(), session.upgrade()) else {
            return;
        };
        let Some(listener) = session.listener.borrow().upgrade() else {
            return;
        };
        let more = relay_replies(&relay, &session, &listener, &socket, &last_active);
        drop((relay, session, listener));
        if more {
            tokio::task::yield_now().await;
        }
    }
}

/// Relays the replies `socket` holds, some `REPLY_SLICE` at most; whether it
/// may hold more.
fn relay_replies(
    relay: &Relay,
    session: &Session,
    listener: &UdpSocket,
    socket: &UdpSocket,
    last_active: &Cell<Instant>,
) -> bool {
    let live = relay.state.live();
    let mut buf = relay.scratch.borrow_mut();
    let mut relayed = 0;
    while relayed < REPLY_SLICE {
        // One byte more than a reply may carry: a longer datagram is dropped
        // whole instead of relayed truncated.
        let room = REPLY_PREFIX_MAX..=REPLY_PREFIX_MAX + MAX_REPLY_PAYLOAD;
        // Clears readiness on WouldBlock.
        let (n, from) = match socket.try_recv_from(&mut buf[room]) {
            Ok(received) => received,
            Err(e) => {
                if e.kind() != io::ErrorKind::WouldBlock {
                    debug!(id = session.id, error = %e, "udp outbound receive");
                }
                return false;
            }
        };
        relayed += n.max(DATAGRAM_COST);
        last_active.set(Instant::now());
        let source = unmap(from);
        if n > MAX_REPLY_PAYLOAD {
            debug!(id = session.id, from = %source, "udp reply too long: dropped");
            continue;
        }
        let packet = session.seal_reply(&live, source, &mut buf, n);
        // A full send buffer drops the datagram, as the network would.
        match ssp_net::send_to_now(listener, packet, session.client.get()) {
            Ok(_) => {
                add(&relay.state.stats.bytes_down, n);
                add(&session.down, n);
            }
            Err(e) => debug!(id = session.id, error = %e, "udp reply failed"),
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_carries_up_to_65437_bytes() {
        // 65 507 bytes less the 54-byte prefix of a reply from IPv6, less the tag.
        assert_eq!(REPLY_PREFIX_MAX, 54);
        assert_eq!(MAX_REPLY_PAYLOAD, 65_437);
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
    fn sessions_stay_while_recent_and_the_silent_longest_goes_first() {
        let now = Instant::now() + Duration::from_secs(100);
        let ago = |s| now - Duration::from_secs(s);
        assert!(client_recent(ago(60), now));
        assert!(!client_recent(ago(61), now));
        let timeout = Duration::from_secs(10);
        assert!(!outbound_idle(ago(10), timeout, now));
        assert!(outbound_idle(ago(11), timeout, now));
        let seen = vec![(ago(61), 1), (ago(90), 2), (ago(5), 3), (ago(70), 4)];
        assert_eq!(earliest(seen.clone(), 1), [(ago(90), 2)]);
        assert_eq!(earliest(seen.clone(), 2), [(ago(90), 2), (ago(70), 4)]);
        assert_eq!(earliest(seen, 4).len(), 4);
    }
}
