//! Counters, what the periodic `stats` line reports of them, and the
//! rejection lines.
//!
//! Probes and replays are routine on the open internet: every rejection is
//! counted, but at info only the first [`REJECT_LINES`] of each
//! [`REJECT_WINDOW`] get a line of their own, so a scan cannot flood the log.

use std::{cell::Cell, io, marker::PhantomData, net::SocketAddr, rc::Rc, time::Duration};

use ss2022::ProtocolError;
use tokio::time::{Instant, sleep};
use tracing::{Level, info};

use crate::{dns::LookupError, proto::Counts, target::unmap};

/// Interval of the `stats` line.
const STATS_INTERVAL: Duration = Duration::from_secs(600);

/// Rejection lines logged per [`REJECT_WINDOW`], for TCP and for UDP each:
/// spoofed UDP sources cannot crowd out the TCP lines.
const REJECT_LINES: u32 = 20;
const REJECT_WINDOW: Duration = Duration::from_secs(60);

/// What a [`Counter`] counts by.
pub(crate) trait Reason: Copy + 'static {
    /// Every reason, in declaration order: `ALL[r.index()] == r`.
    const ALL: &'static [Self];

    fn index(self) -> usize;

    fn name(self) -> &'static str;
}

/// Declares a [`Reason`] from one list, so `ALL` (whose order the counters
/// index by) and the names cannot drift from the variants.
macro_rules! reasons {
    (
        $(#[doc = $enum_doc:literal])* $reason:ident:
        $($(#[doc = $doc:literal])* $variant:ident => $name:literal,)+
    ) => {
        $(#[doc = $enum_doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum $reason {
            $($(#[doc = $doc])* $variant,)+
        }

        impl Reason for $reason {
            const ALL: &'static [Self] = &[$(Self::$variant),+];

            fn index(self) -> usize {
                self as usize
            }

            fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                }
            }
        }
    };
}

reasons! {
    /// Why a TCP handshake or UDP packet was refused.
    Reject:
    /// Too short, or a header that does not fit.
    Malformed => "malformed",
    Auth => "auth",
    Timestamp => "timestamp",
    Replay => "replay",
    /// This and the next three authenticated: the peer has the key and breaks
    /// the protocol.
    HeaderType => "header_type",
    Address => "address",
    /// Longer than the protocol allows.
    Padding => "padding",
    /// Neither padding nor payload in a request header.
    EmptyHeader => "empty_header",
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
            ProtocolError::HeaderType(_) => Self::HeaderType,
            ProtocolError::Address => Self::Address,
            ProtocolError::Padding(_) => Self::Padding,
            ProtocolError::EmptyHeader => Self::EmptyHeader,
            ProtocolError::Truncated
            | ProtocolError::Length
            // The server never opens a response, and a request stream would
            // need 2^64 chunks to run out of nonces.
            | ProtocolError::RequestSalt
            | ProtocolError::NonceExhausted => Self::Malformed,
        }
    }
}

reasons! {
    /// Why an authenticated client's destination could not be reached.
    Unreached:
    /// The name does not resolve, or to no address of a usable family.
    NoAddress => "no_address",
    /// The lookup went unanswered: timed out, failed, or too many in flight.
    Dns => "dns",
    /// Refused by `outbound.block_private`.
    Private => "private",
    /// No answer to the connection attempt.
    Timeout => "timeout",
    Refused => "refused",
    /// The network or the host is unreachable from here.
    NoRoute => "no_route",
    /// Includes errors with several causes: `EADDRNOTAVAIL` is IPv6 switched
    /// off or no local port left, `EACCES` a prohibited route or a firewall.
    Other => "other",
}

impl From<LookupError> for Unreached {
    fn from(e: LookupError) -> Self {
        match e {
            LookupError::NotFound => Self::NoAddress,
            LookupError::Timeout | LookupError::Failed | LookupError::Busy => Self::Dns,
            LookupError::Forbidden => Self::Private,
        }
    }
}

/// A failed dial: a [`LookupError`] inside, or what connecting gave.
impl From<&io::Error> for Unreached {
    fn from(e: &io::Error) -> Self {
        if let Some(lookup) = e.get_ref().and_then(|e| e.downcast_ref::<LookupError>()) {
            return (*lookup).into();
        }
        match e.kind() {
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::ConnectionRefused => Self::Refused,
            io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown => Self::NoRoute,
            _ => Self::Other,
        }
    }
}

reasons! {
    /// How long a connection to a destination took to make, its lookup
    /// included: under the time in the name, and not under the one before.
    /// The names sort from fast to slow, which `ssp log stats` relies on.
    ConnectTime:
    Under100Ms => "<0.1s",
    /// Up to `tcp.fallback_delay` as it is by default: no second attempt yet.
    Under300Ms => "<0.3s",
    Under1S => "<1s",
    /// Where a lost SYN shows if only the kernel resends it, after 1 s.
    Under2S => "<2s",
    /// 2 s or more: a lost DNS query costs that much.
    Longer => ">2s",
}

impl From<Duration> for ConnectTime {
    fn from(took: Duration) -> Self {
        match took.as_millis() {
            0..100 => Self::Under100Ms,
            100..300 => Self::Under300Ms,
            300..1000 => Self::Under1S,
            1000..2000 => Self::Under2S,
            _ => Self::Longer,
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

/// Counts by reason: since the last summary, and since start.
#[derive(Debug)]
pub(crate) struct Counter<R> {
    /// One per reason, in the order of `R::ALL`.
    tallies: Box<[Tally]>,
    reason: PhantomData<R>,
}

#[derive(Debug, Default)]
struct Tally {
    window: Cell<u64>,
    total: Cell<u64>,
}

impl<R: Reason> Default for Counter<R> {
    fn default() -> Self {
        Self {
            tallies: R::ALL.iter().map(|_| Tally::default()).collect(),
            reason: PhantomData,
        }
    }
}

impl<R: Reason> Counter<R> {
    pub(crate) fn add(&self, reason: R) {
        let tally = &self.tallies[reason.index()];
        for cell in [&tally.window, &tally.total] {
            cell.set(cell.get().wrapping_add(1));
        }
    }

    /// `name=count` for each non-zero reason since the last call, and
    /// resets; `None` when all are zero.
    fn take_summary(&self) -> Option<String> {
        let counts = self.counts(|tally| tally.window.replace(0));
        counts
            .0
            .iter()
            .any(|(_, n)| *n > 0)
            .then(|| counts.to_string())
    }

    /// Every reason with its count since start.
    pub(crate) fn totals(&self) -> Counts {
        self.counts(|tally| tally.total.get())
    }

    fn counts(&self, read: impl Fn(&Tally) -> u64) -> Counts {
        Counts(
            R::ALL
                .iter()
                .zip(&self.tallies)
                .map(|(r, tally)| (r.name().to_owned(), read(tally)))
                .collect(),
        )
    }
}

/// Counts one open TCP connection or UDP session until dropped.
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
    /// Each connection holds a [`Counted`] for its whole life, handshake and
    /// hold included.
    pub(crate) tcp_open: Rc<Cell<usize>>,
    pub(crate) tcp_accepted: Cell<u64>,
    pub(crate) tcp_rejected: Counter<Reject>,
    /// One per connection whose dial failed.
    pub(crate) tcp_unreached: Counter<Unreached>,
    /// One per connection whose dial succeeded.
    pub(crate) tcp_connect: Counter<ConnectTime>,
    /// Across all listeners; each session holds a [`Counted`].
    pub(crate) udp_sessions: Rc<Cell<usize>>,
    /// Sessions opened since start.
    pub(crate) udp_opened: Cell<u64>,
    pub(crate) udp_rejected: Counter<Reject>,
    /// One per destination that could not be routed or first sent to, however
    /// many datagrams it drops while the session remembers it.
    pub(crate) udp_unreached: Counter<Unreached>,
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

    /// Logs a `stats` line every interval: what is open, what opened and how
    /// much was relayed since the last line, how long destinations took to
    /// connect to, what was rejected and what could not be reached. Quiet while
    /// nothing is open and nothing happened.
    pub(crate) async fn log_lines(&self) {
        let mut last = self.totals();
        loop {
            sleep(STATS_INTERVAL).await;
            let totals = self.totals();
            let period = totals.since(last);
            last = totals;
            let tcp_rejected = self.tcp_rejected.take_summary();
            let udp_rejected = self.udp_rejected.take_summary();
            let tcp_unreached = self.tcp_unreached.take_summary();
            let udp_unreached = self.udp_unreached.take_summary();
            let tcp_connect = self.tcp_connect.take_summary();
            let (tcp_open, udp_open) = (self.tcp_open.get(), self.udp_sessions.get());
            let idle = tcp_open == 0
                && udp_open == 0
                && period == Totals::default()
                && tcp_rejected.is_none()
                && udp_rejected.is_none()
                && tcp_unreached.is_none()
                && udp_unreached.is_none()
                && tcp_connect.is_none();
            if idle {
                continue;
            }
            info!(
                interval_s = STATS_INTERVAL.as_secs(),
                tcp_open,
                tcp_new = period.tcp,
                udp_open,
                udp_new = period.udp,
                up = period.up,
                down = period.down,
                tcp_connect = tcp_connect.as_deref().unwrap_or("none"),
                tcp_rejected = tcp_rejected.as_deref().unwrap_or("none"),
                udp_rejected = udp_rejected.as_deref().unwrap_or("none"),
                tcp_unreached = tcp_unreached.as_deref().unwrap_or("none"),
                udp_unreached = udp_unreached.as_deref().unwrap_or("none"),
                rss = rss_bytes(),
                "stats"
            );
        }
    }

    fn totals(&self) -> Totals {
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
struct Totals {
    /// TCP connections accepted, probes included.
    tcp: u64,
    /// UDP sessions opened.
    udp: u64,
    up: u64,
    down: u64,
}

impl Totals {
    /// What happened between `earlier` and these; the counters wrap.
    const fn since(self, earlier: Self) -> Self {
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
            (ProtocolError::HeaderType(1), Reject::HeaderType),
            (ProtocolError::Address, Reject::Address),
            (ProtocolError::Padding(901), Reject::Padding),
            (ProtocolError::EmptyHeader, Reject::EmptyHeader),
        ];
        for (error, reason) in cases {
            assert_eq!(Reject::from(error), reason, "{error}");
        }
    }

    #[test]
    fn dial_errors_map_to_their_reason() {
        let lookups = [
            (LookupError::NotFound, Unreached::NoAddress),
            (LookupError::Timeout, Unreached::Dns),
            (LookupError::Failed, Unreached::Dns),
            (LookupError::Busy, Unreached::Dns),
            (LookupError::Forbidden, Unreached::Private),
        ];
        for (error, reason) in lookups {
            assert_eq!(Unreached::from(&io::Error::from(error)), reason, "{error}");
        }
        let connects = [
            (io::ErrorKind::TimedOut, Unreached::Timeout),
            (io::ErrorKind::ConnectionRefused, Unreached::Refused),
            (io::ErrorKind::NetworkUnreachable, Unreached::NoRoute),
            (io::ErrorKind::HostUnreachable, Unreached::NoRoute),
            (io::ErrorKind::NetworkDown, Unreached::NoRoute),
            (io::ErrorKind::AddrNotAvailable, Unreached::Other),
            (io::ErrorKind::ConnectionReset, Unreached::Other),
        ];
        for (kind, reason) in connects {
            // With a message inside, as `connect_one` makes its timeout.
            assert_eq!(Unreached::from(&io::Error::new(kind, "x")), reason);
            assert_eq!(Unreached::from(&io::Error::from(kind)), reason);
        }
    }

    #[test]
    fn connect_times_fall_in_the_range_their_name_bounds() {
        let cases = [
            (0, "<0.1s"),
            (99, "<0.1s"),
            (100, "<0.3s"),
            (299, "<0.3s"),
            (300, "<1s"),
            (999, "<1s"),
            (1000, "<2s"),
            (1999, "<2s"),
            (2000, ">2s"),
            (60_000, ">2s"),
        ];
        for (ms, name) in cases {
            let took = Duration::from_millis(ms);
            assert_eq!(ConnectTime::from(took).name(), name, "{ms} ms");
        }
        assert!(ConnectTime::ALL.is_sorted_by_key(|t| t.name()));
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
        fn check<R: Reason>() {
            for (i, reason) in R::ALL.iter().enumerate() {
                assert_eq!(reason.index(), i, "{}", reason.name());
            }
        }
        check::<Reject>();
        check::<Unreached>();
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
