//! UDP: sessions keyed by client session ID (SIP022 3.2).
//!
//! Each client session gets its own server session ID and one outbound
//! socket. A packet only touches session state (replay window, last client
//! address, creation of the session itself) after it fully validated
//! (SIP022 3.2.4). Two timeouts apply: the outbound socket closes after the
//! protocol's idle timeout, while the session and its replay window stay at
//! least 60 seconds after the last client packet.
//!
//! While a destination's route is being decided, later datagrams to it wait
//! in a short queue and go out in order once it is known; a `sniff` rule
//! reads them too, since a QUIC `ClientHello` can span several.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    rc::{Rc, Weak},
    time::Duration,
};

use ss2022::{
    Address, TAG_LEN,
    replay::PacketWindow,
    udp::{
        SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet, open_separate_header,
        seal_server_packet, server_prefix_len,
    },
};
use ssp_dns::Family;
use ssp_route::{Network, Protocol, QuicProgress, QuicSniffer, Sniff, Sniffer, Strategy};
use tokio::{
    net::UdpSocket,
    sync::Notify,
    time::{Instant, sleep, timeout_at},
};
use tracing::debug;

use crate::{
    conns::{Conn, Registration},
    route::{self, Sniffed, Verdict},
    server::{AbortOnDrop, Live, Server, now},
    stats::{Counted, Reject, add},
    target::{Target, for_socket, unmap},
};

/// SIP022 3.2.4: sessions are remembered at least this long after the last client packet.
const SESSION_KEEP: Duration = Duration::from_secs(60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// Destinations one session may be routing at once; packets to further
/// destinations are dropped, as a congested network would, instead of
/// queueing unbounded tasks.
const MAX_PENDING_ROUTES: usize = 4;
/// Datagrams held for one destination while its route is decided, beyond
/// the first. Real QUIC `ClientHello`s span at most three.
const MAX_QUEUED_PACKETS: usize = 8;
const MAX_QUEUED_BYTES: usize = 16 * 1024;
/// Datagram bytes held across all sessions, first packets included. Beyond
/// it new destinations and later datagrams are dropped, so a client cycling
/// destinations while DNS stalls cannot grow memory past this (plus sniffer
/// buffers, which only hold CRYPTO data taken from these datagrams).
pub(crate) const MAX_QUEUED_TOTAL: usize = 8 * 1024 * 1024;
/// Largest UDP payload over IPv4.
const MAX_DATAGRAM: usize = 65_507;
/// Prefix of a reply from an IPv6 source, the longest.
const REPLY_PREFIX_MAX: usize = server_prefix_len(
    &Address::Ip(SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::UNSPECIFIED,
        0,
        0,
        0,
    ))),
    0,
);
const MAX_REPLY_PAYLOAD: usize = MAX_DATAGRAM - REPLY_PREFIX_MAX - TAG_LEN;

type Sessions = RefCell<HashMap<u64, Rc<Session>>>;
/// One reply buffer per listener, shared by every session's reply task. It is
/// only borrowed between readiness and the non-blocking send, never across an
/// await, so per-session memory stays at a few KiB.
type Scratch = Rc<RefCell<Box<[u8]>>>;

struct Session {
    client_id: u64,
    key: SessionKey,
    window: RefCell<PacketWindow>,
    server_id: u64,
    server_key: SessionKey,
    next_packet_id: Cell<u64>,
    /// Where replies go: the source of the last valid client packet.
    client: Cell<SocketAddr>,
    last_seen: Cell<Instant>,
    outbound: RefCell<Option<Outbound>>,
    /// Destinations being routed, at most `MAX_PENDING_ROUTES`.
    pending: RefCell<Vec<Rc<Pending>>>,
    memo: RefCell<Option<Memo>>,
    _counted: Counted,
    created: Instant,
    up: Cell<u64>,
    down: Cell<u64>,
    /// The table holding this session, for `ssp conns close`.
    table: Weak<Sessions>,
    _listed: Registration,
}

impl Conn for Session {
    fn describe(&self, now: Instant) -> String {
        let target = self
            .memo
            .borrow()
            .as_ref()
            .map_or_else(|| "-".to_owned(), |m| m.target.to_string());
        format!(
            "udp {} -> {target} age={}s idle={}s up={} down={} session={:016x}",
            self.client.get(),
            now.duration_since(self.created).as_secs(),
            now.duration_since(self.last_seen.get()).as_secs(),
            self.up.get(),
            self.down.get(),
            self.client_id
        )
    }

    fn close(&self) {
        if let Some(table) = self.table.upgrade() {
            table.borrow_mut().remove(&self.client_id);
        }
    }
}

struct Outbound {
    socket: Rc<UdpSocket>,
    dual_stack: bool,
    last_active: Rc<Cell<Instant>>,
    timeout: Duration,
    _replies: AbortOnDrop,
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

pub(crate) async fn serve(server: Rc<Server>, listener: Rc<UdpSocket>) {
    let sessions: Rc<Sessions> = Rc::default();
    let _sweeper = AbortOnDrop(tokio::task::spawn_local(sweep(Rc::clone(&sessions))));
    let scratch: Scratch = Rc::new(RefCell::new(
        vec![0u8; REPLY_PREFIX_MAX + MAX_REPLY_PAYLOAD + TAG_LEN].into_boxed_slice(),
    ));
    let mut buf = vec![0u8; 65_536];
    loop {
        let (n, from) = match listener.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                debug!(error = %e, "udp receive");
                continue;
            }
        };
        if let Err(reason) = handle(&server, &listener, &sessions, &scratch, &mut buf[..n], from) {
            server.stats.udp_rejected.add(reason);
            debug!("udp {from} rejected: {}", reason.name());
        }
    }
}

fn handle(
    server: &Rc<Server>,
    listener: &Rc<UdpSocket>,
    sessions: &Rc<Sessions>,
    scratch: &Scratch,
    packet: &mut [u8],
    from: SocketAddr,
) -> Result<(), Reject> {
    let live = server.live();
    let header = open_separate_header(&live.header_key, packet)?;
    let existing = sessions.borrow().get(&header.session_id).cloned();
    let (session, request) = if let Some(session) = existing {
        if !session.window.borrow().check(header.packet_id) {
            return Err(Reject::Replay);
        }
        let request = open_client_packet(&session.key, packet, now())?;
        session.window.borrow_mut().commit(header.packet_id);
        (session, request)
    } else {
        if server.stats.udp_sessions.get() >= live.config.limits.max_udp_sessions {
            return Err(Reject::Limit);
        }
        let key = SessionKey::new(&live.config.psk, header.session_id);
        let request = open_client_packet(&key, packet, now())?;
        let server_id = server.random_u64().map_err(|_| Reject::Limit)?;
        let mut window = PacketWindow::new();
        window.commit(header.packet_id);
        let id = server.next_id();
        let session = Rc::new_cyclic(|me: &Weak<Session>| Session {
            client_id: header.session_id,
            key,
            window: RefCell::new(window),
            server_id,
            server_key: SessionKey::new(&live.config.psk, server_id),
            next_packet_id: Cell::new(0),
            client: Cell::new(from),
            last_seen: Cell::new(Instant::now()),
            outbound: RefCell::new(None),
            pending: RefCell::default(),
            memo: RefCell::new(None),
            _counted: Counted::new(&server.stats.udp_sessions),
            created: Instant::now(),
            up: Cell::new(0),
            down: Cell::new(0),
            table: Rc::downgrade(sessions),
            _listed: server.conns.add(id, me.clone()),
        });
        sessions
            .borrow_mut()
            .insert(header.session_id, Rc::clone(&session));
        debug!("udp session {:016x} from {from}", header.session_id);
        (session, request)
    };
    session.client.set(from);
    session.last_seen.set(Instant::now());
    forward(
        server,
        &live,
        listener,
        scratch,
        &session,
        request.target,
        request.payload,
    );
    Ok(())
}

fn forward(
    server: &Rc<Server>,
    live: &Live,
    listener: &Rc<UdpSocket>,
    scratch: &Scratch,
    session: &Rc<Session>,
    target: Address<'_>,
    payload: &[u8],
) {
    let timeout = protocol_timeout(target.port(), live.config.udp.timeout.get());
    if let Err(e) = ensure_outbound(server, listener, scratch, session, timeout) {
        debug!(error = %e, "udp outbound socket");
        return;
    }
    if let Some(memo) = session.memo.borrow().as_ref()
        && is_for(&memo.target, &target)
    {
        if let Some(addr) = memo.addr {
            send(server, session, addr, payload);
        }
        return;
    }
    if let Some(pending) = session
        .pending
        .borrow()
        .iter()
        .find(|p| is_for(&p.target, &target))
    {
        pending.enqueue(payload);
        return;
    }
    if session.pending.borrow().len() >= MAX_PENDING_ROUTES {
        return;
    }
    let Some(pending) = Pending::new(
        Target::from(&target),
        payload,
        Rc::clone(&server.udp_queued),
    ) else {
        return;
    };
    let pending = Rc::new(pending);
    session.pending.borrow_mut().push(Rc::clone(&pending));
    let server = Rc::clone(server);
    let session = Rc::clone(session);
    tokio::task::spawn_local(async move {
        let addr = route_destination(&server.live(), &session, &pending).await;
        session
            .pending
            .borrow_mut()
            .retain(|p| !Rc::ptr_eq(p, &pending));
        let target = &pending.target;
        if addr.is_none() {
            debug!("udp {:016x} to {target}: not sent", session.client_id);
        }
        *session.memo.borrow_mut() = Some(Memo {
            target: target.clone(),
            addr,
        });
        if let Some(addr) = addr {
            for packet in &pending.queue.borrow().packets {
                send(&server, &session, addr, packet);
            }
        }
    });
}

fn is_for(target: &Target, address: &Address<'_>) -> bool {
    match (target, address) {
        (Target::Ip(a), Address::Ip(b)) => *a == unmap(*b),
        (Target::Domain(h, p), Address::Domain(h2, p2)) => **h == **h2 && p == p2,
        _ => false,
    }
}

/// The routing outcome for a session's latest destination, so packets to the
/// same place skip the rules and the resolver.
struct Memo {
    target: Target,
    /// `None`: blocked, rejected or unresolvable; packets are dropped.
    addr: Option<SocketAddr>,
}

/// A destination whose route is being decided.
struct Pending {
    target: Target,
    queue: RefCell<Queue>,
    /// Signalled when a datagram is queued, for a sniff waiting on more.
    arrived: Notify,
    quic: RefCell<QuicState>,
    /// The server-wide count of queued bytes, charged for this queue.
    budget: Rc<Cell<usize>>,
}

struct Queue {
    /// In arrival order; never empty.
    packets: Vec<Box<[u8]>>,
    /// All of `packets`, the first included.
    bytes: usize,
}

struct QuicState {
    sniffer: QuicSniffer,
    /// Queued datagrams already fed to `sniffer`.
    fed: usize,
    progress: QuicProgress,
    /// A sniff already waited its full timeout; later ones do not wait again.
    timed_out: bool,
}

impl Pending {
    /// `None` when the server-wide budget has no room for `first`.
    fn new(target: Target, first: &[u8], budget: Rc<Cell<usize>>) -> Option<Self> {
        let used = budget.get();
        if used + first.len() > MAX_QUEUED_TOTAL {
            return None;
        }
        budget.set(used + first.len());
        Some(Self {
            target,
            queue: RefCell::new(Queue {
                packets: vec![first.into()],
                bytes: first.len(),
            }),
            arrived: Notify::new(),
            quic: RefCell::new(QuicState {
                sniffer: QuicSniffer::new(),
                fed: 0,
                progress: QuicProgress::NeedMore,
                timed_out: false,
            }),
            budget,
        })
    }

    /// Holds a later datagram; beyond the limits it is dropped.
    fn enqueue(&self, payload: &[u8]) {
        let mut queue = self.queue.borrow_mut();
        let later = queue.bytes - queue.packets[0].len();
        let used = self.budget.get();
        if queue.packets.len() > MAX_QUEUED_PACKETS
            || later + payload.len() > MAX_QUEUED_BYTES
            || used + payload.len() > MAX_QUEUED_TOTAL
        {
            return;
        }
        self.budget.set(used + payload.len());
        queue.bytes += payload.len();
        queue.packets.push(payload.into());
        self.arrived.notify_one();
    }

    /// A `sniff` rule for UDP: QUIC is the only datagram protocol recognized.
    /// Waits up to the rule's timeout for the rest of a `ClientHello`; one
    /// that never completes still counts as QUIC, without a host.
    async fn sniff(&self, rule: &Sniff) -> Option<Sniffed> {
        if !rule.sniffers.is_empty() && !rule.sniffers.contains(&Sniffer::Quic) {
            return None;
        }
        let deadline = Instant::now() + rule.timeout.unwrap_or(route::SNIFF_TIMEOUT);
        loop {
            {
                let mut quic = self.quic.borrow_mut();
                let quic = &mut *quic;
                let queue = self.queue.borrow();
                while quic.progress == QuicProgress::NeedMore
                    && let Some(packet) = queue.packets.get(quic.fed)
                {
                    quic.fed += 1;
                    quic.progress = quic.sniffer.push(packet);
                }
                match &quic.progress {
                    QuicProgress::NotQuic => return None,
                    QuicProgress::Done(host) => return Some((Protocol::Quic, host.clone())),
                    QuicProgress::NeedMore if quic.timed_out => {
                        return Some((Protocol::Quic, None));
                    }
                    QuicProgress::NeedMore => {}
                }
            }
            if timeout_at(deadline, self.arrived.notified()).await.is_err() {
                self.quic.borrow_mut().timed_out = true;
                return Some((Protocol::Quic, None));
            }
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let bytes = self.queue.get_mut().bytes;
        self.budget.set(self.budget.get() - bytes);
    }
}

/// Runs the rules and picks the address to send to.
async fn route_destination(
    live: &Live,
    session: &Session,
    pending: &Pending,
) -> Option<SocketAddr> {
    let sniff = async |rule: &Sniff| pending.sniff(rule).await;
    let Verdict::Direct(plan) = route::decide(
        live,
        Network::Udp,
        session.client.get(),
        &pending.target,
        sniff,
        None,
    )
    .await
    else {
        return None;
    };
    let dual_stack = {
        let mut outbound = session.outbound.borrow_mut();
        let outbound = outbound.as_mut()?;
        if let Some(timeout) = plan.udp_timeout {
            outbound.timeout = timeout;
        }
        outbound.dual_stack
    };
    let block_private = live.config.route.block_private;
    let usable =
        |ip: &IpAddr| (dual_stack || ip.is_ipv4()) && !(block_private && route::is_forbidden(*ip));
    let port = plan.target.port();
    let ip = match (&plan.target, &plan.resolved) {
        (Target::Ip(addr), _) => Some(addr.ip()).filter(usable),
        (Target::Domain(..), Some(addrs)) => addrs.iter().copied().find(usable),
        (Target::Domain(host, _), None) => {
            let (first, second) = udp_families(plan.strategy, dual_stack)?;
            let resolver = &live.resolver;
            let mut found = resolver
                .lookup(host, first)
                .await
                .ok()
                .and_then(|a| a.iter().copied().find(usable));
            if found.is_none()
                && let Some(second) = second
            {
                found = resolver
                    .lookup(host, second)
                    .await
                    .ok()
                    .and_then(|a| a.iter().copied().find(usable));
            }
            found
        }
    };
    ip.map(|ip| SocketAddr::new(ip, port))
}

/// Families to try for a UDP domain destination, in order. A socket that is
/// not dual-stack can only reach IPv4.
fn udp_families(strategy: Strategy, dual_stack: bool) -> Option<(Family, Option<Family>)> {
    let (first, second) = crate::dial::families(strategy);
    if dual_stack {
        Some((first, second))
    } else if first == Family::V4 || second == Some(Family::V4) {
        Some((Family::V4, None))
    } else {
        None
    }
}

fn send(server: &Server, session: &Session, addr: SocketAddr, payload: &[u8]) {
    let outbound = session.outbound.borrow();
    let Some(outbound) = outbound.as_ref() else {
        return;
    };
    // UDP may drop; a full send buffer drops this datagram rather than stalling every session.
    match ssp_net::send_to_now(
        &*outbound.socket,
        payload,
        for_socket(addr, outbound.dual_stack),
    ) {
        Ok(_) => {
            add(&server.stats.bytes_up, payload.len());
            add(&session.up, payload.len());
            outbound.last_active.set(Instant::now());
        }
        Err(e) => debug!(error = %e, "udp send to {addr}"),
    }
}

fn ensure_outbound(
    server: &Rc<Server>,
    listener: &Rc<UdpSocket>,
    scratch: &Scratch,
    session: &Rc<Session>,
    timeout: Duration,
) -> io::Result<()> {
    if session.outbound.borrow().is_some() {
        return Ok(());
    }
    let (socket, dual_stack) =
        match ssp_net::udp_socket("[::]:0".parse().map_err(io::Error::other)?) {
            Ok(socket) => (socket, true),
            Err(_) => (
                ssp_net::udp_socket("0.0.0.0:0".parse().map_err(io::Error::other)?)?,
                false,
            ),
        };
    let socket = Rc::new(UdpSocket::from_std(socket)?);
    let last_active = Rc::new(Cell::new(Instant::now()));
    let replies = tokio::task::spawn_local(replies(
        Rc::clone(server),
        Rc::clone(listener),
        Rc::clone(scratch),
        Rc::downgrade(session),
        Rc::clone(&socket),
        Rc::clone(&last_active),
    ));
    *session.outbound.borrow_mut() = Some(Outbound {
        socket,
        dual_stack,
        last_active,
        timeout,
        _replies: AbortOnDrop(replies),
    });
    Ok(())
}

async fn replies(
    server: Rc<Server>,
    listener: Rc<UdpSocket>,
    scratch: Scratch,
    session: Weak<Session>,
    socket: Rc<UdpSocket>,
    last_active: Rc<Cell<Instant>>,
) {
    loop {
        if let Err(e) = socket.readable().await {
            debug!(error = %e, "udp outbound readiness");
            continue;
        }
        let Some(session) = session.upgrade() else {
            return;
        };
        let live = server.live();
        let mut buf = scratch.borrow_mut();
        // Drain everything queued; try_recv_from clears readiness on WouldBlock.
        loop {
            let (n, from) = match socket
                .try_recv_from(&mut buf[REPLY_PREFIX_MAX..REPLY_PREFIX_MAX + MAX_REPLY_PAYLOAD])
            {
                Ok(received) => received,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    debug!(error = %e, "udp outbound receive");
                    break;
                }
            };
            last_active.set(Instant::now());
            let source = Address::Ip(unmap(from));
            let start = REPLY_PREFIX_MAX - server_prefix_len(&source, 0);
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
            seal_server_packet(&live.header_key, &session.server_key, &header, now(), frame);
            let client = session.client.get();
            // A full send buffer drops the datagram, as the network would.
            match ssp_net::send_to_now(&*listener, frame, client) {
                Ok(_) => {
                    add(&server.stats.bytes_down, n);
                    add(&session.down, n);
                }
                Err(e) => debug!(error = %e, "udp reply to {client}"),
            }
        }
    }
}

async fn sweep(sessions: Rc<Sessions>) {
    loop {
        sleep(SWEEP_INTERVAL).await;
        let now = Instant::now();
        let mut sessions = sessions.borrow_mut();
        sessions.retain(|_, session| {
            let mut outbound = session.outbound.borrow_mut();
            if outbound
                .as_ref()
                .is_some_and(|o| now.duration_since(o.last_active.get()) > o.timeout)
            {
                *outbound = None;
            }
            outbound.is_some() || now.duration_since(session.last_seen.get()) < SESSION_KEEP
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_bytes_stay_within_the_budget() {
        let budget = Rc::new(Cell::new(MAX_QUEUED_TOTAL - 3000));
        let target = || Target::Ip("192.0.2.1:443".parse().unwrap());
        let a = Pending::new(target(), &[0; 1200], Rc::clone(&budget)).unwrap();
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 1800);
        a.enqueue(&[0; 1200]);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 600);
        // No room: neither a later datagram nor a new destination is held.
        a.enqueue(&[0; 1200]);
        assert!(Pending::new(target(), &[0; 1200], Rc::clone(&budget)).is_none());
        assert_eq!(a.queue.borrow().packets.len(), 2);
        drop(a);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 3000);
    }

    #[test]
    fn per_destination_limits_exclude_the_first_packet() {
        let budget = Rc::new(Cell::new(0));
        let target = Target::Ip("192.0.2.1:443".parse().unwrap());
        let p = Pending::new(target, &vec![0; 60_000], Rc::clone(&budget)).unwrap();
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
}
