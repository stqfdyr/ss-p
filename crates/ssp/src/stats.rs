//! Counters, and the periodic summary of rejected traffic.
//!
//! Probes and replays are routine on the open internet, so each one is only
//! logged at debug level; operators see one summary line per interval.

use std::cell::Cell;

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

#[derive(Debug, Default)]
pub(crate) struct Counter([Cell<u64>; Reject::ALL.len()]);

impl Counter {
    pub(crate) fn add(&self, reason: Reject) {
        let cell = &self.0[reason as usize];
        cell.set(cell.get() + 1);
    }

    /// `name=count` for each non-zero reason, and resets; `None` when all are zero.
    pub(crate) fn take_summary(&self) -> Option<String> {
        let mut out = String::new();
        for reason in Reject::ALL {
            let n = self.0[reason as usize].replace(0);
            if n > 0 {
                if !out.is_empty() {
                    out.push(' ');
                }
                out.push_str(reason.name());
                out.push('=');
                out.push_str(&n.to_string());
            }
        }
        (!out.is_empty()).then_some(out)
    }
}

#[derive(Debug, Default)]
pub(crate) struct Stats {
    pub(crate) tcp_open: Cell<usize>,
    pub(crate) tcp_accepted: Cell<u64>,
    pub(crate) tcp_rejected: Counter,
    pub(crate) udp_sessions: Cell<usize>,
    pub(crate) udp_rejected: Counter,
    pub(crate) bytes_up: Cell<u64>,
    pub(crate) bytes_down: Cell<u64>,
}

pub(crate) fn add(cell: &Cell<u64>, n: usize) {
    cell.set(cell.get().wrapping_add(n as u64));
}
