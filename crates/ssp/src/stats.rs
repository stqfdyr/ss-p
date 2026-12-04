//! Counters, and the periodic summary of rejected traffic.
//!
//! Probes and replays are routine on the open internet, so each one is only
//! logged at debug level; operators see one summary line per interval.

use std::{cell::Cell, rc::Rc};

use ss2022::ProtocolError;

/// Why a TCP handshake or UDP packet was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reject {
    /// Too short, or a header that does not fit.
    Malformed,
    Auth,
    Timestamp,
    Replay,
    /// Authenticated but invalid: header type, padding, address.
    Header,
    Timeout,
    /// A configured limit was reached.
    Limit,
}

impl Reject {
    const ALL: [Self; 7] = [
        Self::Malformed,
        Self::Auth,
        Self::Timestamp,
        Self::Replay,
        Self::Header,
        Self::Timeout,
        Self::Limit,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Auth => "auth",
            Self::Timestamp => "timestamp",
            Self::Replay => "replay",
            Self::Header => "header",
            Self::Timeout => "timeout",
            Self::Limit => "limit",
        }
    }
}

impl From<ProtocolError> for Reject {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::Auth => Self::Auth,
            ProtocolError::Timestamp(_) => Self::Timestamp,
            ProtocolError::Replay => Self::Replay,
            ProtocolError::ReplayPoolFull => Self::Limit,
            ProtocolError::Truncated | ProtocolError::Length => Self::Malformed,
            _ => Self::Header,
        }
    }
}

/// Rejections by reason: since the last summary, and since start.
#[derive(Debug, Default)]
pub(crate) struct Counter {
    window: [Cell<u64>; Reject::ALL.len()],
    total: [Cell<u64>; Reject::ALL.len()],
}

impl Counter {
    pub(crate) fn add(&self, reason: Reject) {
        for cells in [&self.window, &self.total] {
            let cell = &cells[reason as usize];
            cell.set(cell.get().wrapping_add(1));
        }
    }

    /// `name=count` for each non-zero reason since the last call, and
    /// resets; `None` when all are zero.
    pub(crate) fn take_summary(&self) -> Option<String> {
        let out = format_counts(&self.window);
        for cell in &self.window {
            cell.set(0);
        }
        (!out.is_empty()).then_some(out)
    }

    /// `name=count` for each non-zero reason since start, or `none`.
    pub(crate) fn totals(&self) -> String {
        let out = format_counts(&self.total);
        if out.is_empty() { "none".into() } else { out }
    }
}

fn format_counts(cells: &[Cell<u64>; Reject::ALL.len()]) -> String {
    let mut out = String::new();
    for reason in Reject::ALL {
        let n = cells[reason as usize].get();
        if n > 0 {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(reason.name());
            out.push('=');
            out.push_str(&n.to_string());
        }
    }
    out
}

/// Counts one live UDP session until dropped.
#[derive(Debug)]
pub(crate) struct Counted(Rc<Cell<usize>>);

impl Counted {
    pub(crate) fn new(count: &Rc<Cell<usize>>) -> Self {
        count.set(count.get() + 1);
        Self(Rc::clone(count))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub(crate) tcp_open: Cell<usize>,
    pub(crate) tcp_accepted: Cell<u64>,
    pub(crate) tcp_rejected: Counter,
    /// Across all listeners; each session holds a [`Counted`].
    pub(crate) udp_sessions: Rc<Cell<usize>>,
    pub(crate) udp_rejected: Counter,
    pub(crate) bytes_up: Cell<u64>,
    pub(crate) bytes_down: Cell<u64>,
}

pub(crate) fn add(cell: &Cell<u64>, n: usize) {
    cell.set(cell.get().wrapping_add(n as u64));
}
