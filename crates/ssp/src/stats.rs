//! Counters, what the periodic `stats` line reports of them, and the
//! rejection lines.
//!
//! Probes and replays are routine on the open internet: every rejection is
//! counted, but at info only the first [`REJECT_LINES`] of each
//! [`REJECT_WINDOW`] get a line of their own, so a scan cannot flood the log.

use std::{cell::Cell, net::SocketAddr, rc::Rc, time::Duration};

use ss2022::ProtocolError;
use tokio::time::Instant;
use tracing::{Level, info};

use crate::{control::Counts, target::unmap};

/// Rejection lines logged per [`REJECT_WINDOW`], for TCP and for UDP each:
/// spoofed UDP sources cannot crowd out the TCP lines.
const REJECT_LINES: u32 = 20;
const REJECT_WINDOW: Duration = Duration::from_secs(60);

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

/// A refusal: its reason, and for a timestamp out of range by how much.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rejection {
    pub(crate) reason: Reject,
    /// The client's timestamp minus the server's, in seconds. A client whose
    /// clock is off is off by about the same each time; a replay is behind
    /// by how long ago it was recorded.
    pub(crate) skew: Option<i64>,
}

impl From<Reject> for Rejection {
    fn from(reason: Reject) -> Self {
        Self { reason, skew: None }
    }
}

impl From<ProtocolError> for Rejection {
    fn from(e: ProtocolError) -> Self {
        let skew = match e {
            ProtocolError::Timestamp(skew) => Some(skew),
            _ => None,
        };
        Self {
            reason: e.into(),
            skew,
        }
    }
}

/// Which rejections get a line: the first [`REJECT_LINES`] of each window,
/// the window starting at the first rejection after the last one ended.
#[derive(Debug, Default)]
struct RejectLines {
    window: Cell<Option<Instant>>,
    logged: Cell<u32>,
    /// Rejections left out since the last line.
    skipped: Cell<u64>,
}

impl RejectLines {
    /// `Some` when a rejection now gets a line, with how many were left out
    /// since the last one.
    fn line(&self) -> Option<u64> {
        // Debug is for finding out why a client is refused: every line.
        if tracing::enabled!(Level::DEBUG) {
            return Some(self.skipped.replace(0));
        }
        // A line the level filters out must not spend the budget.
        if !tracing::enabled!(Level::INFO) {
            return None;
        }
        self.admit(Instant::now())
    }

    /// `Some` when the rejection at `now` gets a line, with how many were
    /// left out since the last one.
    fn admit(&self, now: Instant) -> Option<u64> {
        if self
            .window
            .get()
            .is_none_or(|start| now.duration_since(start) >= REJECT_WINDOW)
        {
            self.window.set(Some(now));
            self.logged.set(0);
        }
        if self.logged.get() >= REJECT_LINES {
            self.skipped.set(self.skipped.get().saturating_add(1));
            return None;
        }
        self.logged.set(self.logged.get() + 1);
        Some(self.skipped.replace(0))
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
    tcp_lines: RejectLines,
    udp_lines: RejectLines,
}

impl Stats {
    /// Counts a refused TCP connection and, within the line budget, logs it:
    /// `bytes` is what the handshake read before the decision (it reads the
    /// fixed header in one read of at most its length), none for a connection
    /// refused at accept.
    pub(crate) fn tcp_refused(
        &self,
        id: Option<u64>,
        peer: SocketAddr,
        rejection: Rejection,
        bytes: Option<usize>,
    ) {
        self.tcp_rejected.add(rejection.reason);
        if let Some(skipped) = self.tcp_lines.line() {
            let unlogged = (skipped > 0).then_some(skipped);
            info!(
                id,
                peer = %unmap(peer),
                reason = rejection.reason.name(),
                bytes,
                skew_s = rejection.skew,
                unlogged,
                "tcp rejected"
            );
        }
    }

    /// Counts a refused UDP packet of `bytes` and, within the line budget,
    /// logs it.
    pub(crate) fn udp_refused(&self, peer: SocketAddr, rejection: Rejection, bytes: usize) {
        self.udp_rejected.add(rejection.reason);
        if let Some(skipped) = self.udp_lines.line() {
            let unlogged = (skipped > 0).then_some(skipped);
            info!(
                peer = %unmap(peer),
                reason = rejection.reason.name(),
                bytes,
                skew_s = rejection.skew,
                unlogged,
                "udp rejected"
            );
        }
    }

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
    fn only_timestamps_carry_a_skew() {
        assert_eq!(
            Rejection::from(ProtocolError::Timestamp(-1834)),
            Rejection {
                reason: Reject::Timestamp,
                skew: Some(-1834)
            }
        );
        assert_eq!(Rejection::from(ProtocolError::Auth).skew, None);
        assert_eq!(Rejection::from(Reject::Timeout).skew, None);
    }

    #[test]
    fn filtered_rejections_spend_no_line_budget() {
        let stats = Stats::default();
        let peer = "192.0.2.1:1".parse().unwrap();
        let warn = tracing_subscriber::fmt()
            .with_max_level(Level::WARN)
            .with_writer(std::io::sink)
            .finish();
        tracing::subscriber::with_default(warn, || {
            for _ in 0..=REJECT_LINES {
                stats.udp_refused(peer, Reject::Auth.into(), 1);
            }
        });
        assert_eq!(
            stats.udp_rejected.totals().get("auth"),
            u64::from(REJECT_LINES) + 1
        );
        assert_eq!(stats.udp_lines.admit(Instant::now()), Some(0));
    }

    /// What a subscriber writes, kept for the test to read.
    #[derive(Clone, Default)]
    struct Written(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Written {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl tracing_subscriber::fmt::MakeWriter<'_> for Written {
        type Writer = Self;

        fn make_writer(&self) -> Self {
            self.clone()
        }
    }

    /// Logs at `level` into what it returns, on this thread, until the guard
    /// goes.
    fn capture(level: Level) -> (Written, tracing::subscriber::DefaultGuard) {
        let written = Written::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .without_time()
            .with_writer(written.clone())
            .finish();
        (written, tracing::subscriber::set_default(subscriber))
    }

    impl Written {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rejection_lines_keep_to_the_budget_and_report_what_it_left_out() {
        let (written, _default) = capture(Level::INFO);
        let stats = Stats::default();
        let peer = "192.0.2.1:1".parse().unwrap();
        let over = REJECT_LINES + 2;
        // TCP and UDP each have a budget: one cannot crowd out the other.
        for _ in 0..over {
            stats.udp_refused(peer, Reject::Auth.into(), 1);
            stats.tcp_refused(Some(7), peer, Reject::Auth.into(), Some(1));
        }
        tokio::time::advance(REJECT_WINDOW).await;
        stats.tcp_refused(Some(8), peer, Reject::Auth.into(), Some(1));
        stats.udp_refused(peer, Reject::Auth.into(), 1);

        let text = written.text();
        let lines: Vec<&str> = text.lines().collect();
        let budget = 2 * REJECT_LINES as usize;
        assert_eq!(lines.len(), budget + 2, "{text}");
        let reported: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.contains("unlogged"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(reported, [budget, budget + 1], "{text}");
        assert!(lines[budget].contains("tcp rejected"), "{text}");
        assert!(lines[budget + 1].contains("udp rejected"), "{text}");
        assert!(
            reported.iter().all(|&i| lines[i].ends_with("unlogged=2")),
            "{text}"
        );
    }

    #[test]
    fn at_debug_every_rejection_gets_a_line() {
        let (written, _default) = capture(Level::DEBUG);
        let stats = Stats::default();
        let peer = "192.0.2.1:1".parse().unwrap();
        for _ in 0..REJECT_LINES + 2 {
            stats.udp_refused(peer, Reject::Auth.into(), 1);
        }
        let text = written.text();
        assert_eq!(text.lines().count(), REJECT_LINES as usize + 2, "{text}");
        assert!(!text.contains("unlogged"), "{text}");
    }

    #[test]
    fn rejection_lines_are_budgeted_per_window() {
        let lines = RejectLines::default();
        let start = Instant::now();
        for _ in 0..REJECT_LINES {
            assert_eq!(lines.admit(start), Some(0));
        }
        assert_eq!(lines.admit(start), None);
        assert_eq!(lines.admit(start + REJECT_WINDOW / 2), None);
        // The window runs from its first rejection, not from the last.
        let next = start + REJECT_WINDOW;
        assert_eq!(lines.admit(next), Some(2));
        assert_eq!(lines.admit(next), Some(0));
        for _ in 2..REJECT_LINES {
            assert_eq!(lines.admit(next), Some(0));
        }
        assert_eq!(
            lines.admit(next + REJECT_WINDOW - Duration::from_nanos(1)),
            None
        );
        // A quiet spell ends the window: the next rejection opens a fresh one.
        let later = next + 10 * REJECT_WINDOW;
        assert_eq!(lines.admit(later), Some(1));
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
