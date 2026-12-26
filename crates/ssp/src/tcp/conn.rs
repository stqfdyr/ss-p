//! What `ssp conns` and the access log tell of a connection.

use std::{
    cell::{Cell, OnceCell},
    io,
    net::SocketAddr,
    time::Duration,
};

use ssp_net::Congestion;
use tokio::{task::AbortHandle, time::Instant};

use crate::{
    conns::Conn,
    logging::{self, access},
    proto::{ConnInfo, Transport},
    target::{Target, unmap},
};

/// A TCP connection being relayed.
pub(super) struct TcpConn {
    pub(super) id: u64,
    pub(super) peer: SocketAddr,
    /// Read once on authentication: ssp never changes it (see
    /// [`ssp_net::tcp_congestion`] for who else can).
    congestion: OnceCell<Congestion>,
    /// When it was accepted.
    pub(super) started: Instant,
    target: OnceCell<Target>,
    pub(super) up: Cell<u64>,
    pub(super) down: Cell<u64>,
    /// What broke one direction while the other went on. However the relay ended
    /// after that, this is what ended it.
    pub(super) broken: OnceCell<io::Error>,
    /// Set right after the connection's task is spawned.
    pub(super) task: OnceCell<AbortHandle>,
}

impl TcpConn {
    pub(super) fn new(id: u64, peer: SocketAddr) -> Self {
        Self {
            id,
            peer,
            congestion: OnceCell::new(),
            started: Instant::now(),
            target: OnceCell::new(),
            up: Cell::new(0),
            down: Cell::new(0),
            broken: OnceCell::new(),
            task: OnceCell::new(),
        }
    }

    /// Records the destination, and gives it back; only the first counts.
    pub(super) fn set_target(&self, target: Target) -> &Target {
        self.target.get_or_init(|| target)
    }

    /// What the client asked for, once the handshake has told.
    pub(super) fn target(&self) -> Option<&Target> {
        self.target.get()
    }

    pub(super) fn set_congestion(&self, congestion: Congestion) {
        let _ = self.congestion.set(congestion);
    }
}

impl Conn for TcpConn {
    fn info(&self, id: u64, now: Instant) -> ConnInfo {
        ConnInfo {
            id,
            transport: Transport::Tcp,
            peer: self.peer,
            target: self.target.get().map(ToString::to_string),
            age_secs: now.duration_since(self.started).as_secs(),
            idle_secs: None,
            up: self.up.get(),
            down: self.down.get(),
            session: None,
            congestion: self.congestion.get().map(ToString::to_string),
        }
    }

    fn close(&self) {
        if let Some(task) = self.task.get() {
            task.abort();
        }
    }

    fn congestion(&self) -> Option<Congestion> {
        self.congestion.get().copied()
    }
}

/// The access record of an authenticated connection: filled in as the
/// connection goes and logged once when it drops, however it ends, an
/// abort (`ssp conns close`, the server stopping) included.
pub(super) struct Record<'a> {
    pub(super) conn: &'a TcpConn,
    /// The destination's address, once connected.
    pub(super) remote: Option<SocketAddr>,
    /// From the dial's start to connected or given up, lookup included.
    pub(super) connect: Option<Duration>,
    pub(super) end: End,
}

impl<'a> Record<'a> {
    pub(super) const fn new(conn: &'a TcpConn) -> Self {
        Self {
            conn,
            remote: None,
            connect: None,
            end: End::Aborted,
        }
    }
}

/// How a relayed connection ended.
#[derive(Debug)]
pub(super) enum End {
    /// `ssp conns close`, or the server stopping, before anything else ended it.
    Aborted,
    /// Both directions finished.
    Eof,
    /// No traffic for `idle_timeout`, or for `half_close_timeout` after
    /// one direction finished or the client was gone; for ten times that where
    /// a peer has yet to take what was sent to it.
    Idle,
    /// The destination could not be reached: its lookup or every connect
    /// attempt failed.
    Dial(io::Error),
    /// Either side failed while relaying.
    Error(io::Error),
}

impl End {
    const fn name(&self) -> &'static str {
        match self {
            Self::Aborted => "aborted",
            Self::Eof => "eof",
            Self::Idle => "idle",
            Self::Dial(_) => "dial",
            Self::Error(_) => "error",
        }
    }

    const fn error(&self) -> Option<&io::Error> {
        match self {
            Self::Dial(e) | Self::Error(e) => Some(e),
            _ => None,
        }
    }
}

impl Drop for Record<'_> {
    fn drop(&mut self) {
        let conn = self.conn;
        let (end, error) = match conn.broken.get() {
            Some(e) => ("error", Some(e)),
            None => (self.end.name(), self.end.error()),
        };
        access!(
            id = conn.id,
            peer = %unmap(conn.peer),
            target = conn.target().map(display),
            remote = self.remote.map(display),
            connect_ms = self.connect.map(logging::millis),
            up = conn.up.get(),
            down = conn.down.get(),
            duration_ms = logging::millis(conn.started.elapsed()),
            end,
            error = error.map(display),
            "tcp closed"
        );
    }
}
