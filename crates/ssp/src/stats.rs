//! Counters, and what the periodic `stats` line reports of them.
//!
//! Probes and replays are routine on the open internet, so each one is only
//! logged at debug level; operators see them counted in the `stats` line.

use std::{cell::Cell, rc::Rc};

use ss2022::ProtocolError;

use crate::control::Counts;

/// Declares [`Reject`] from one list, so `ALL` (whose order the counter
/// arrays index by) and the names cannot drift from the variants.
macro_rules! reasons {
    ($($(#[doc = $doc:literal])* $variant:ident => $name:literal,)+) => {
        /// Why a TCP handshake or UDP packet was refused.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Reject {
            $($(#[doc = $doc])* $variant,)+
        }

        impl Reject {
            /// Every reason, in declaration order: `ALL[r as usize] == r`.
            const ALL: [Self; [$($name),+].len()] = [$(Self::$variant),+];

            pub(crate) const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }
        }
    };
}

reasons! {
    /// Too short, or a header that does not fit.
    Malformed => "malformed",
    Auth => "auth",
    Timestamp => "timestamp",
    Replay => "replay",
    /// Authenticated but invalid: header type, padding, address.
    Header => "header",
    Timeout => "timeout",
    /// A configured limit was reached.
    Limit => "limit",
}

impl From<ProtocolError> for Reject {
    fn from(e: ProtocolError) -> Self {
        match e {
            ProtocolError::Auth => Self::Auth,
            ProtocolError::Timestamp(_) => Self::Timestamp,
            ProtocolError::Replay => Self::Replay,
            ProtocolError::ReplayPoolFull => Self::Limit,
            ProtocolError::Truncated | ProtocolError::Length => Self::Malformed,
            ProtocolError::HeaderType(_)
            | ProtocolError::Address
            | ProtocolError::Padding(_)
            | ProtocolError::EmptyHeader
            // The server never opens a response, and a request stream would
            // need 2^64 chunks to run out of nonces.
            | ProtocolError::RequestSalt
            | ProtocolError::NonceExhausted => Self::Header,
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

    /// Every reason with its count since start.
    pub(crate) fn totals(&self) -> Counts {
        Counts(
            Reject::ALL
                .into_iter()
                .map(|r| (r.name().to_owned(), self.total[r as usize].get()))
                .collect(),
        )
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
    /// Sessions opened since start.
    pub(crate) udp_opened: Cell<u64>,
    pub(crate) udp_rejected: Counter,
    pub(crate) bytes_up: Cell<u64>,
    pub(crate) bytes_down: Cell<u64>,
}

impl Stats {
    pub(crate) fn totals(&self) -> Totals {
        Totals {
            tcp: self.tcp_accepted.get(),
            udp: self.udp_opened.get(),
            up: self.bytes_up.get(),
            down: self.bytes_down.get(),
        }
    }
}

/// Running totals since start, whose differences a `stats` line reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    /// TCP connections accepted, probes included.
    pub(crate) tcp: u64,
    /// UDP sessions opened.
    pub(crate) udp: u64,
    pub(crate) up: u64,
    pub(crate) down: u64,
}

impl Totals {
    /// What happened between `earlier` and these; the counters wrap.
    pub(crate) const fn since(self, earlier: Self) -> Self {
        Self {
            tcp: self.tcp.wrapping_sub(earlier.tcp),
            udp: self.udp.wrapping_sub(earlier.udp),
            up: self.up.wrapping_sub(earlier.up),
            down: self.down.wrapping_sub(earlier.down),
        }
    }
}

pub(crate) fn add(cell: &Cell<u64>, n: usize) {
    cell.set(cell.get().wrapping_add(n as u64));
}

/// This process's resident memory: `VmRSS` in /proc/self/status.
pub(crate) fn rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kib = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .trim()
        .strip_suffix("kB")?
        .trim()
        .parse::<u64>()
        .ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_errors_map_to_their_reason() {
        let cases = [
            (ProtocolError::Auth, Reject::Auth),
            (ProtocolError::Timestamp(-31), Reject::Timestamp),
            (ProtocolError::Replay, Reject::Replay),
            (ProtocolError::ReplayPoolFull, Reject::Limit),
            (ProtocolError::Truncated, Reject::Malformed),
            (ProtocolError::Length, Reject::Malformed),
            (ProtocolError::HeaderType(1), Reject::Header),
            (ProtocolError::Address, Reject::Header),
            (ProtocolError::Padding(901), Reject::Header),
            (ProtocolError::EmptyHeader, Reject::Header),
        ];
        for (error, reason) in cases {
            assert_eq!(Reject::from(error), reason, "{error}");
        }
    }

    #[test]
    fn all_lists_every_reason_at_its_index() {
        for (i, reason) in Reject::ALL.into_iter().enumerate() {
            assert_eq!(reason as usize, i);
        }
    }

    #[test]
    fn summaries_count_since_the_last_and_totals_since_start() {
        let counter = Counter::default();
        assert_eq!(counter.take_summary(), None);
        assert_eq!(counter.totals().to_string(), "none");
        counter.add(Reject::Limit);
        counter.add(Reject::Auth);
        counter.add(Reject::Auth);
        assert_eq!(counter.take_summary().as_deref(), Some("auth=2 limit=1"));
        assert_eq!(counter.take_summary(), None);
        counter.add(Reject::Malformed);
        assert_eq!(counter.take_summary().as_deref(), Some("malformed=1"));
        assert_eq!(counter.totals().to_string(), "malformed=1 auth=2 limit=1");
        assert_eq!(counter.totals().get("auth"), 2);
        assert_eq!(counter.totals().0.len(), Reject::ALL.len());
    }

    #[test]
    fn totals_differ_across_a_wrap() {
        let earlier = Totals {
            tcp: u64::MAX,
            udp: 3,
            up: 10,
            down: 0,
        };
        let later = Totals {
            tcp: 1,
            udp: 3,
            up: 15,
            down: 7,
        };
        let period = later.since(earlier);
        assert_eq!(
            period,
            Totals {
                tcp: 2,
                udp: 0,
                up: 5,
                down: 7
            }
        );
        assert_eq!(later.since(later), Totals::default());
    }

    #[test]
    fn rss_is_read() {
        assert!(rss_bytes().is_some_and(|b| b > 0));
    }

    #[test]
    fn counted_tracks_live_sessions() {
        let count = Rc::new(Cell::new(0));
        let a = Counted::new(&count);
        let b = Counted::new(&count);
        assert_eq!(count.get(), 2);
        drop(a);
        assert_eq!(count.get(), 1);
        drop(b);
        assert_eq!(count.get(), 0);
    }
}
