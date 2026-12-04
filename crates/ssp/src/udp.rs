//! UDP: sessions keyed by client session ID (SIP022 3.2).
//!
//! Each client session gets its own server session ID and one outbound
//! socket. A packet only touches session state (replay window, last client
//! address, creation of the session itself) after it fully validated
//! (SIP022 3.2.4). Two timeouts apply: the outbound socket closes after the
//! protocol's idle timeout, while the session and its replay window stay at
//! least 60 seconds after the last client packet.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    io,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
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
use tokio::{
    net::{UdpSocket, lookup_host},
    time::{Instant, sleep},
};
use tracing::debug;

use crate::{
    server::{AbortOnDrop, Server, now},
    stats::{Reject, add},
    target::{for_socket, unmap},
};

/// SIP022 3.2.4: sessions are remembered at least this long after the last client packet.
const SESSION_KEEP: Duration = Duration::from_secs(60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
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
    /// Last resolved domain target; real DNS caching arrives with the resolver.
    resolved: RefCell<Option<(Box<str>, u16, SocketAddr)>>,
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
    let _sweeper = AbortOnDrop(tokio::task::spawn_local(sweep(
        Rc::clone(&server),
        Rc::clone(&sessions),
    )));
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
    let header = open_separate_header(&server.header_key, packet)?;
    let existing = sessions.borrow().get(&header.session_id).cloned();
    let (session, request) = if let Some(session) = existing {
        if !session.window.borrow().check(header.packet_id) {
            return Err(Reject::Replay);
        }
        let request = open_client_packet(&session.key, packet, now())?;
        session.window.borrow_mut().commit(header.packet_id);
        (session, request)
    } else {
        if sessions.borrow().len() >= server.config.limits.max_udp_sessions {
            return Err(Reject::Limit);
        }
        let key = SessionKey::new(&server.config.psk, header.session_id);
        let request = open_client_packet(&key, packet, now())?;
        let server_id = server.random_u64().map_err(|_| Reject::Limit)?;
        let mut window = PacketWindow::new();
        window.commit(header.packet_id);
        let session = Rc::new(Session {
            client_id: header.session_id,
            key,
            window: RefCell::new(window),
            server_id,
            server_key: SessionKey::new(&server.config.psk, server_id),
            next_packet_id: Cell::new(0),
            client: Cell::new(from),
            last_seen: Cell::new(Instant::now()),
            outbound: RefCell::new(None),
            resolved: RefCell::new(None),
        });
        sessions
            .borrow_mut()
            .insert(header.session_id, Rc::clone(&session));
        server.stats.udp_sessions.set(sessions.borrow().len());
        debug!("udp session {:016x} from {from}", header.session_id);
        (session, request)
    };
    session.client.set(from);
    session.last_seen.set(Instant::now());
    forward(
        server,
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
    listener: &Rc<UdpSocket>,
    scratch: &Scratch,
    session: &Rc<Session>,
    target: Address<'_>,
    payload: &[u8],
) {
    if let Err(e) = ensure_outbound(server, listener, scratch, session, target.port()) {
        debug!(error = %e, "udp outbound socket");
        return;
    }
    let addr = match target {
        Address::Ip(addr) => unmap(addr),
        Address::Domain(host, port) => {
            let cached = session
                .resolved
                .borrow()
                .as_ref()
                .filter(|(h, p, _)| **h == *host && *p == port)
                .map(|&(_, _, addr)| addr);
            if let Some(addr) = cached {
                addr
            } else {
                let host: Box<str> = host.into();
                let payload = payload.to_vec();
                let server = Rc::clone(server);
                let session = Rc::clone(session);
                tokio::task::spawn_local(async move {
                    let Ok(Some(addr)) = lookup_host((&*host, port)).await.map(|mut a| a.next())
                    else {
                        debug!("udp resolve {host} failed");
                        return;
                    };
                    *session.resolved.borrow_mut() = Some((host, port, addr));
                    send(&server, &session, addr, &payload);
                });
                return;
            }
        }
    };
    send(server, session, addr, payload);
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
    port: u16,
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
        timeout: protocol_timeout(port, server.config.udp.timeout.get()),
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
            seal_server_packet(
                &server.header_key,
                &session.server_key,
                &header,
                now(),
                frame,
            );
            let client = session.client.get();
            // A full send buffer drops the datagram, as the network would.
            match ssp_net::send_to_now(&*listener, frame, client) {
                Ok(_) => add(&server.stats.bytes_down, n),
                Err(e) => debug!(error = %e, "udp reply to {client}"),
            }
        }
    }
}

async fn sweep(server: Rc<Server>, sessions: Rc<Sessions>) {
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
        server.stats.udp_sessions.set(sessions.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
