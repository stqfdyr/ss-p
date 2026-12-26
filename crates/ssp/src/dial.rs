//! Outbound TCP: Happy Eyeballs (RFC 8305) over the resolver.
//!
//! Both families are looked up at once. Connecting starts as soon as the
//! preferred family answers, or 50 ms after the other one did; if that came
//! from the cache, 50 ms after the preferred one was asked for. Attempts
//! alternate families and start every `fallback_delay`, or sooner when one
//! fails, but at least [`MIN_ATTEMPT_DELAY`] apart; the first connection wins
//! and the rest are dropped. One that cannot even send a SYN, for want of a
//! route perhaps, does not count: the next address follows at once.
//!
//! When no connection is made, the error is that of the last attempt to fail,
//! unless that only lacked a route, or of the lookups: see [`reason`].
//!
//! Once every address in hand has had a first attempt, each one still waiting
//! gets a second, oldest first, each `fallback_delay` after the attempt
//! before it. The kernel resends a lost SYN only after 1 s (RFC 6298); a
//! second attempt sends a fresh one sooner. RFC 8305 only moves on to other
//! addresses, which a target with one address does not have. Second attempts
//! keep their own pace: neither do they hold back an address from a late
//! lookup, nor does a failure, which hurries the next address, hurry them.
//! An address has failed once its first attempt has; a second one still open
//! is not waited for.
//! IP targets get a single attempt.

use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::pin,
    rc::Rc,
    task::Poll,
    time::Duration,
};

use tokio::{
    net::TcpStream,
    task::{JoinError, JoinSet},
    time::{Instant, sleep_until, timeout},
};

use crate::{
    config::{Config, MIN_ATTEMPT_DELAY},
    dns::{Addrs, LookupError, Resolver},
    outbound::{is_forbidden, unreached},
    proto::CacheState,
    stats::Unreached,
};

/// RFC 8305 Resolution Delay: wait this long for the preferred family once
/// the other one has answered.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// Connects to `name:port`, attempts beginning as in [`begin`]. Lookups are bounded
/// by the resolver's own timeout.
pub(crate) async fn dial_name<B, C>(
    resolver: &Rc<Resolver>,
    config: &Config,
    name: &str,
    port: u16,
    begin: impl Fn(SocketAddr) -> B,
) -> io::Result<TcpStream>
where
    B: Future<Output = io::Result<C>> + 'static,
    C: Future<Output = io::Result<TcpStream>> + 'static,
{
    let (preferred, other) = config.dns.strategy.families();
    let block_private = config.outbound.block_private;
    let lookup = |family| async move {
        let in_hand = resolver.cached(name, family) != CacheState::Miss;
        let (addrs, error) = match resolver.lookup(name, family).await {
            Ok(addrs) => guard(block_private, addrs),
            Err(e) => (Addrs::default(), Some(e)),
        };
        // An address in hand all along waits for the preferred family from when
        // that was asked for, if only by another connection.
        let asked = resolver.asked_at(name, preferred).filter(|_| in_hand);
        (addrs, error, asked.unwrap_or_else(Instant::now))
    };
    race(
        lookup(preferred),
        other.map(lookup),
        port,
        config.tcp.fallback_delay.get(),
        begin,
    )
    .await
}

/// Drops forbidden addresses when the guard is on; the error is that there were
/// any.
fn guard(block_private: bool, addrs: Addrs) -> (Addrs, Option<LookupError>) {
    if !block_private || !addrs.iter().any(|ip| is_forbidden(*ip)) {
        return (addrs, None);
    }
    let kept = addrs
        .iter()
        .copied()
        .filter(|ip| !is_forbidden(*ip))
        .collect();
    (kept, Some(LookupError::Forbidden))
}

/// Begins an attempt to connect to `addr`, failing if that sends no SYN. What it
/// returns waits for the answer, until `limit` from now.
pub(crate) async fn begin(
    addr: SocketAddr,
    limit: Duration,
) -> io::Result<impl Future<Output = io::Result<TcpStream>>> {
    let mut connecting = Box::pin(async move {
        timeout(limit, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out"))
            })?
    });
    // The first poll calls connect(2), which does not wait.
    match poll_fn(|cx| Poll::Ready(connecting.as_mut().poll(cx))).await {
        Poll::Ready(Err(e)) => Err(e),
        first => Ok(async move {
            match first {
                Poll::Ready(connected) => connected,
                Poll::Pending => connecting.await,
            }
        }),
    }
}

/// What a lookup came to: the addresses, what else there is to say, and since
/// when the other lookup may keep it waiting.
type Found = (Addrs, Option<LookupError>, Instant);

/// Runs the attempts [`Schedule`] calls for, generic over lookups and connects.
async fn race<L1, L2, B, C, S>(
    preferred: L1,
    other: Option<L2>,
    port: u16,
    fallback_delay: Duration,
    begin: impl Fn(SocketAddr) -> B,
) -> io::Result<S>
where
    L1: Future<Output = Found>,
    L2: Future<Output = Found>,
    B: Future<Output = io::Result<C>> + 'static,
    C: Future<Output = io::Result<S>> + 'static,
    S: 'static,
{
    let mut schedule = Schedule::new(port, fallback_delay, other.is_some());
    let mut preferred = pin!(preferred);
    let mut other = pin!(async move {
        match other {
            Some(lookup) => lookup.await,
            None => std::future::pending().await,
        }
    });
    let mut beginning = JoinSet::new();
    let mut open = JoinSet::new();
    let mut failures = Vec::new();
    loop {
        let until = match schedule.next(Instant::now()) {
            Step::Start(attempt) => {
                // In a task of its own: `begin` may have ended others for their
                // descriptors, which are free once those have run.
                let connecting = begin(attempt.addr);
                beginning.spawn_local(async move { (attempt, connecting.await, Instant::now()) });
                continue;
            }
            Step::Wait(until) => until,
            Step::GiveUp(lookup) => return Err(reason(failures, lookup)),
        };
        tokio::select! {
            // In this order, so that the preferred family's query goes out
            // first (RFC 8305 section 3).
            biased;
            found = &mut preferred, if schedule.looking[PREFERRED] => {
                schedule.answered(PREFERRED, found);
            }
            found = &mut other, if schedule.looking[OTHER] => {
                schedule.answered(OTHER, found);
            }
            Some(joined) = beginning.join_next() => match finished(joined) {
                (attempt, Ok(connecting), at) => {
                    schedule.sent(attempt, at);
                    open.spawn_local(async move { (attempt, connecting.await) });
                }
                (attempt, Err(e), at) => {
                    schedule.not_sent(attempt, at);
                    failures.push(Failure::before_syn(attempt.addr, e));
                }
            },
            Some(joined) = open.join_next() => match finished(joined) {
                (_, Ok(stream)) => return Ok(stream),
                (attempt, Err(e)) => {
                    schedule.failed(attempt);
                    failures.push(Failure::after_syn(attempt.addr, e));
                }
            },
            () = sleep_until(until.unwrap_or_else(Instant::now)), if until.is_some() => {}
        }
    }
}

/// What an attempt's task came to. Nothing cancels one, so without an outcome it
/// panicked; a release build has aborted by now.
fn finished<T>(joined: Result<T, JoinError>) -> T {
    joined.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
}

/// An attempt that failed.
pub(crate) struct Failure {
    addr: SocketAddr,
    /// Whether its SYN went out.
    sent: bool,
    error: io::Error,
}

impl Failure {
    pub(crate) const fn before_syn(addr: SocketAddr, error: io::Error) -> Self {
        let sent = false;
        Self { addr, sent, error }
    }

    const fn after_syn(addr: SocketAddr, error: io::Error) -> Self {
        let sent = true;
        Self { addr, sent, error }
    }
}

/// The error to report where the attempts all failed, as `failures` has it in
/// that order, and the lookups' error is `lookup`. In this order, and of equals
/// the last: an attempt's failure that is not for want of a route; a router's
/// word that there is none, which still tells of an address that was found; then,
/// as for UDP, a lookup that went wrong; that the host has no route, perhaps to
/// the whole family; that there is no address.
pub(crate) fn reason(failures: Vec<Failure>, lookup: LookupError) -> io::Error {
    const HERE: u8 = 0;
    const BEYOND: u8 = 1;
    const OTHERWISE: u8 = 2;
    let ranked = failures.into_iter().map(|Failure { addr, sent, error }| {
        let rank = match unreached(&error, addr) {
            Unreached::NoRoute if sent => BEYOND,
            Unreached::NoRoute => HERE,
            _ => OTHERWISE,
        };
        (rank, error)
    });
    match ranked.max_by_key(|&(rank, _)| rank) {
        // Whichever error the system had for it.
        Some((HERE, e)) if lookup == LookupError::NotFound => {
            io::Error::new(io::ErrorKind::NetworkUnreachable, e)
        }
        Some((HERE, _)) | None => lookup.into(),
        Some((_, e)) => e,
    }
}

/// Index of a family in [`Schedule`].
const PREFERRED: usize = 0;
const OTHER: usize = 1;

/// Which address to attempt, and when. It connects to nothing and reads no
/// clock: [`race`] tells it what happened and does what it says.
struct Schedule {
    port: u16,
    fallback_delay: Duration,
    /// Per family: whether its lookup is still out.
    looking: [bool; 2],
    /// Per family: why its lookup gave no address, or fewer than there are.
    lookup_errors: [Option<LookupError>; 2],
    /// Per family: addresses without an attempt yet.
    queues: [VecDeque<SocketAddr>; 2],
    /// The family to take the next address from, if it has one.
    turn: usize,
    /// When attempts may begin; not known before a lookup answers.
    open_at: Option<Instant>,
    /// Whether an attempt has started that has yet to send its SYN; no other
    /// starts meanwhile.
    beginning: bool,
    /// When a SYN was last sent.
    sent_at: Option<Instant>,
    /// When the next first attempt is due: a fallback delay after the last one;
    /// `None` when that does not hold it back.
    next_at: Option<Instant>,
    /// Addresses to attempt a second time, oldest first: their first attempt
    /// is still open.
    retries: VecDeque<SocketAddr>,
    /// When the next second attempt is due: a fallback delay after the last SYN
    /// of either kind, or second attempt that sent none. A failure, which
    /// hurries first attempts, does not hurry these.
    retry_at: Option<Instant>,
    /// Addresses whose first attempt is open. The rest have failed, or had none.
    open: Vec<SocketAddr>,
}

#[derive(Clone, Copy)]
struct Attempt {
    addr: SocketAddr,
    second: bool,
}

/// What to do next.
enum Step {
    Start(Attempt),
    /// Nothing before this time, or, without one, before something happens.
    Wait(Option<Instant>),
    /// No address is left and no lookup is out. The error is the lookups',
    /// for when no attempt has a better one.
    GiveUp(LookupError),
}

impl Schedule {
    fn new(port: u16, fallback_delay: Duration, both: bool) -> Self {
        Self {
            port,
            fallback_delay,
            looking: [true, both],
            lookup_errors: [None; 2],
            queues: [VecDeque::new(), VecDeque::new()],
            turn: PREFERRED,
            open_at: None,
            beginning: false,
            sent_at: None,
            next_at: None,
            retries: VecDeque::new(),
            retry_at: None,
            open: Vec::new(),
        }
    }

    /// The lookup of `family` ended.
    fn answered(&mut self, family: usize, (addrs, error, at): Found) {
        self.looking[family] = false;
        self.lookup_errors[family] = error;
        let port = self.port;
        self.queues[family].extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port)));
        if !self.looking[PREFERRED] {
            self.open_at = Some(at);
        } else if !addrs.is_empty() {
            self.open_at = Some(at + RESOLUTION_DELAY);
        }
    }

    /// The attempt just started, `attempt`, sent its SYN then.
    fn sent(&mut self, attempt: Attempt, at: Instant) {
        self.beginning = false;
        self.sent_at = Some(at);
        self.retry_at = Some(at + self.fallback_delay);
        if !attempt.second {
            self.next_at = self.retry_at;
            self.open.push(attempt.addr);
            self.retries.push_back(attempt.addr);
        }
    }

    /// The attempt just started, `attempt`, failed then, without sending
    /// anything.
    fn not_sent(&mut self, attempt: Attempt, at: Instant) {
        self.beginning = false;
        // Whatever is wrong may pass before the next address is up for its own.
        if attempt.second {
            self.retry_at = Some(at + self.fallback_delay);
        }
    }

    /// An attempt failed after its SYN.
    fn failed(&mut self, Attempt { addr, second }: Attempt) {
        // A second attempt to an address that had failed says nothing new.
        if !self.open.contains(&addr) {
            return;
        }
        // The next first attempt does not wait out the fallback delay.
        self.next_at = None;
        if !second {
            self.open.retain(|&a| a != addr);
            self.retries.retain(|&a| a != addr);
        }
    }

    fn next(&mut self, now: Instant) -> Step {
        if self.beginning {
            return Step::Wait(None);
        }
        let due = |at: Option<Instant>| at.is_some_and(|at| now >= at);
        if self.queues.iter().any(|q| !q.is_empty()) {
            if !due(self.open_at) {
                return Step::Wait(self.open_at);
            }
            let earliest = self.sent_at.map(|at| at + MIN_ATTEMPT_DELAY);
            let at = self.next_at.max(earliest);
            if at.is_some_and(|at| now < at) {
                return Step::Wait(at);
            }
            if let Some(addr) = self.take_first() {
                return self.start(addr, false);
            }
        }
        if due(self.retry_at)
            && let Some(addr) = self.retries.pop_front()
        {
            return self.start(addr, true);
        }
        if self.open.is_empty() && self.looking == [false; 2] {
            return Step::GiveUp(self.lookup_error());
        }
        Step::Wait(self.retry_at.filter(|_| !self.retries.is_empty()))
    }

    /// The next address without an attempt, the families taking turns.
    fn take_first(&mut self) -> Option<SocketAddr> {
        let family = if self.queues[self.turn].is_empty() {
            1 - self.turn
        } else {
            self.turn
        };
        self.turn = 1 - family;
        self.queues[family].pop_front()
    }

    fn start(&mut self, addr: SocketAddr, second: bool) -> Step {
        self.beginning = true;
        Step::Start(Attempt { addr, second })
    }

    fn lookup_error(&self) -> LookupError {
        self.lookup_errors
            .into_iter()
            .flatten()
            .reduce(LookupError::more_telling)
            .unwrap_or(LookupError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
    };

    use tokio::time::sleep;

    use super::*;

    fn v6(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    fn v4(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    async fn after(ms: u64, r: Result<Vec<IpAddr>, LookupError>) -> Found {
        sleep(Duration::from_millis(ms)).await;
        let (addrs, error) = match r {
            Ok(addrs) => (addrs.into(), None),
            Err(e) => (Addrs::default(), Some(e)),
        };
        (addrs, error, Instant::now())
    }

    type Answer = (u64, Result<Vec<IpAddr>, LookupError>);

    /// Runs `race` with a 100 ms fallback delay where connecting to an
    /// address takes `delay(addr)` ms and succeeds if `ok(addr)`, sending no
    /// SYN if it takes none; returns the winner and the attempt order.
    async fn run(
        preferred: Answer,
        other: Answer,
        delay: fn(IpAddr) -> u64,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>) {
        run_with(100, preferred, other, move |ip, _| delay(ip), ok).await
    }

    /// `run` with the fallback delay in ms, and `delay` also given how many
    /// attempts to the address came before.
    async fn run_with(
        fallback_ms: u64,
        preferred: Answer,
        other: Answer,
        delay: impl Fn(IpAddr, usize) -> u64 + Copy + 'static,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>) {
        let order = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&order);
        let result = race(
            after(preferred.0, preferred.1),
            Some(after(other.0, other.1)),
            1,
            Duration::from_millis(fallback_ms),
            move |addr: SocketAddr| {
                let before = log.borrow().iter().filter(|&&ip| ip == addr.ip()).count();
                log.borrow_mut().push(addr.ip());
                async move {
                    let ms = delay(addr.ip(), before);
                    if ms == 0 {
                        return Err(io::ErrorKind::NetworkUnreachable.into());
                    }
                    Ok(async move {
                        sleep(Duration::from_millis(ms)).await;
                        if ok(addr.ip()) {
                            Ok(addr.ip())
                        } else {
                            Err(io::ErrorKind::ConnectionRefused.into())
                        }
                    })
                }
            },
        )
        .await;
        let order = order.borrow().clone();
        (result, order)
    }

    fn local<F: Future>(f: F) -> F::Output {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&rt, f)
    }

    #[test]
    fn preferred_family_first_then_alternate() {
        let (won, order) = local(run(
            (0, Ok(vec![v6(1), v6(2)])),
            (0, Ok(vec![v4(1)])),
            |_| 10,
            |ip| ip == v4(1),
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);
    }

    #[test]
    fn families_keep_taking_turns() {
        let (won, order) = local(run(
            (0, Ok(vec![v6(1), v6(2), v6(3)])),
            (0, Ok(vec![v4(1), v4(2)])),
            |_| 10,
            |ip| ip == v6(3),
        ));
        assert_eq!(won.unwrap(), v6(3));
        assert_eq!(order, [v6(1), v4(1), v6(2), v4(2), v6(3)]);
    }

    #[test]
    fn slow_attempt_is_overtaken_after_fallback_delay() {
        let (won, order) = local(run(
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip| if ip == v6(1) { 1000 } else { 10 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);
    }

    #[test]
    fn other_family_waits_the_resolution_delay() {
        // AAAA answers 20 ms after A: still inside the 50 ms delay, so IPv6 goes first.
        let (won, order) = local(run(
            (20, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_| 5,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v6(1)]);
        // AAAA takes 300 ms: IPv4 starts after 50 ms and wins.
        let (won, order) = local(run(
            (300, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_| 5,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v4(1)]);
    }

    #[test]
    fn failures_move_on_and_report_the_last_error() {
        let (won, order) = local(run(
            (0, Ok(vec![v6(1), v6(2)])),
            (0, Err(LookupError::NotFound)),
            |_| 1,
            |ip| ip == v6(2),
        ));
        assert_eq!(won.unwrap(), v6(2));
        assert_eq!(order, [v6(1), v6(2)]);
        let (won, _) = local(run(
            (0, Err(LookupError::Timeout)),
            (0, Err(LookupError::NotFound)),
            |_| 1,
            |_| true,
        ));
        assert_eq!(won.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let (won, order) = local(run(
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_| 1,
            |_| false,
        ));
        assert_eq!(won.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(order.len(), 2);
    }

    #[test]
    fn a_family_without_addresses_hides_no_other_error() {
        use LookupError::{Forbidden, NotFound, Timeout};
        let kind = |preferred, other| {
            let (won, _) = local(run(preferred, other, |_| 10, |_| false));
            won.unwrap_err().kind()
        };
        for (error, reported) in [
            (Forbidden, io::ErrorKind::PermissionDenied),
            (Timeout, io::ErrorKind::TimedOut),
        ] {
            // Whichever family it is, and whichever answers first.
            for (a, b) in [(0, 5), (5, 0)] {
                assert_eq!(kind((a, Err(NotFound)), (b, Err(error))), reported);
                assert_eq!(kind((a, Err(error)), (b, Err(NotFound))), reported);
            }
        }
        // IPv4 is refused at 60 ms, long before the AAAA lookup ends.
        let refused = kind((200, Err(NotFound)), (0, Ok(vec![v4(1)])));
        assert_eq!(refused, io::ErrorKind::ConnectionRefused);
    }

    /// The first attempt to each address loses its SYN: it would connect
    /// only after a long retransmission; a second attempt connects at once.
    fn first_syn_lost(_: IpAddr, before: usize) -> u64 {
        if before == 0 { 1000 } else { 5 }
    }

    /// `run_with`, also timing it on the paused clock.
    fn timed(
        fallback_ms: u64,
        preferred: Answer,
        other: Answer,
        delay: impl Fn(IpAddr, usize) -> u64 + Copy + 'static,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>, Duration) {
        local(async move {
            let started = Instant::now();
            let (won, order) = run_with(fallback_ms, preferred, other, delay, ok).await;
            (won, order, started.elapsed())
        })
    }

    #[test]
    fn a_lone_address_is_tried_again_after_the_fallback_delay() {
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Err(LookupError::NotFound)),
            first_syn_lost,
            |_| true,
        );
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v6(1), v6(1)]);
        assert_eq!(took, Duration::from_millis(105));
    }

    #[test]
    fn a_second_attempt_does_not_hold_back_a_late_address() {
        // v6(1) never answers in time. Its second attempt at 100 ms leaves
        // the schedule alone: v4(1), looked up at 150 ms, starts at once.
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (150, Ok(vec![v4(1)])),
            |ip, _| if ip == v6(1) { 1000 } else { 5 },
            |_| true,
        );
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v6(1), v4(1)]);
        assert_eq!(took, Duration::from_millis(155));
    }

    #[test]
    fn a_slow_lookup_does_not_hold_back_a_second_attempt() {
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (2000, Ok(vec![v4(1)])),
            first_syn_lost,
            |_| true,
        );
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v6(1), v6(1)]);
        assert_eq!(took, Duration::from_millis(105));
    }

    #[test]
    fn a_failure_does_not_hurry_a_second_attempt() {
        // v4(1) starts at 100 ms; v6(1) is refused at 150 ms. v4(1)'s second
        // attempt still waits for 200 ms.
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip, before| match (ip == v6(1), before) {
                (true, _) => 150,
                (false, 0) => 1000,
                (false, _) => 5,
            },
            |ip| ip == v4(1),
        );
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1), v4(1)]);
        assert_eq!(took, Duration::from_millis(205));
    }

    #[test]
    fn second_attempts_come_after_every_address_oldest_first() {
        let (won, order) = local(run_with(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            first_syn_lost,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v6(1), v4(1), v6(1)]);
    }

    #[test]
    fn a_failed_address_is_not_tried_again() {
        // v6(1) is refused at once; v4(1) hangs: only v4(1) gets a second try.
        let (won, order) = local(run_with(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip, before| if ip == v4(1) && before == 0 { 1000 } else { 5 },
            |ip| ip == v4(1),
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1), v4(1)]);
        // Both refused: one attempt each, then the error.
        let (won, order) = local(run_with(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_, _| 1,
            |_| false,
        ));
        assert_eq!(won.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(order, [v6(1), v4(1)]);
    }

    #[test]
    fn attempts_start_ten_ms_apart_unless_nothing_was_sent() {
        // How long until v4(1) wins, 5 ms after its attempt began, when each
        // attempt to v6(1) takes `v6_ms` to fail and v4(1) is found at
        // `found` ms.
        let took = |v6_ms: fn(usize) -> u64, found| {
            let (won, _, took) = timed(
                100,
                (0, Ok(vec![v6(1)])),
                (found, Ok(vec![v4(1)])),
                move |ip, before| if ip == v6(1) { v6_ms(before) } else { 5 },
                |ip| ip == v4(1),
            );
            assert_eq!(won.unwrap(), v4(1));
            took.as_millis()
        };
        // Refused after 1 ms, 9 ms, 10 ms and 30 ms.
        assert_eq!(took(|_| 1, 0), 15);
        assert_eq!(took(|_| 9, 0), 15);
        assert_eq!(took(|_| 10, 0), 15);
        assert_eq!(took(|_| 30, 0), 35);
        // No route: connect(2) fails.
        assert_eq!(took(|_| 0, 0), 5);
        // Found 1 ms after the second attempt to v6(1), which began at 100 ms
        // and hangs or, the route gone by then, sends nothing.
        assert_eq!(took(|_| 1000, 101), 115);
        assert_eq!(took(|before| if before == 0 { 1000 } else { 0 }, 101), 106);
    }

    #[test]
    fn delays_run_from_the_syn_which_may_leave_late() {
        // How long after the first SYN the second leaves, when an attempt takes
        // 3 ms to send its own and is refused after `reply_ms` more.
        let gap = |addrs, fallback_ms, reply_ms| {
            let sent = Rc::new(RefCell::new(Vec::new()));
            let begin = |_| {
                let sent = Rc::clone(&sent);
                async move {
                    sleep(Duration::from_millis(3)).await;
                    sent.borrow_mut().push(Instant::now());
                    Ok(async move {
                        sleep(Duration::from_millis(reply_ms)).await;
                        Err::<(), _>(io::ErrorKind::ConnectionRefused.into())
                    })
                }
            };
            let refused = local(async {
                let none = after(0, Err(LookupError::NotFound));
                let fallback = Duration::from_millis(fallback_ms);
                race(after(0, Ok(addrs)), Some(none), 1, fallback, begin).await
            });
            assert!(refused.is_err());
            let sent = sent.borrow();
            (sent[1] - sent[0]).as_millis()
        };
        // Each is 3 ms late as well.
        assert_eq!(gap(vec![v6(1), v6(2)], 100, 1), 13);
        assert_eq!(gap(vec![v6(1), v6(2)], 10, 20), 13);
        assert_eq!(gap(vec![v6(1)], 10, 20), 13);
    }

    #[test]
    fn an_attempt_waits_for_tasks_already_due() {
        // As those of connections evicted for its descriptor.
        let released = Rc::new(Cell::new(false));
        let begin = |_| {
            let release = Rc::clone(&released);
            tokio::task::spawn_local(async move { release.set(true) });
            let released = Rc::clone(&released);
            async move {
                assert!(released.get());
                Ok(async { Ok(()) })
            }
        };
        let none = Some(after(0, Err(LookupError::NotFound)));
        let found = after(0, Ok(vec![v6(1)]));
        local(race(found, none, 1, Duration::from_millis(100), begin)).unwrap();
    }

    #[test]
    fn families_take_turns_when_nothing_was_sent() {
        // No route to v6(1), v6(2) hangs; both lookups have answered.
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1), v6(2)])),
            (0, Ok(vec![v4(1)])),
            |ip, _| match ip {
                ip if ip == v6(1) => 0,
                ip if ip == v6(2) => 1000,
                _ => 5,
            },
            |_| true,
        );
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);
        assert_eq!(took, Duration::from_millis(5));
    }

    #[test]
    fn a_second_attempt_that_sends_nothing_holds_back_the_next() {
        // Every first SYN is lost, and at 200 ms, when v6(1) is up again, there
        // is no route for a moment.
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip, before| match before {
                0 => 1000,
                _ if ip == v6(1) => 0,
                _ => 5,
            },
            |_| true,
        );
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1), v6(1), v4(1)]);
        assert_eq!(took, Duration::from_millis(305));
    }

    #[test]
    fn a_family_the_host_lacks_hides_no_other_error() {
        use LookupError::{NotFound, Timeout};
        let kind = |v6_addrs: Vec<IpAddr>, v4_answer, v4_ms: fn(IpAddr) -> u64| {
            let (won, _) = local(run((0, Ok(v6_addrs)), (0, v4_answer), v4_ms, |_| false));
            won.unwrap_err().kind()
        };
        // Only IPv4 has a route. It refuses, before or after the last of IPv6.
        let refuses: fn(IpAddr) -> u64 = |ip| if ip == v4(1) { 5 } else { 0 };
        for v6_addrs in [vec![v6(1)], vec![v6(1), v6(2)]] {
            assert_eq!(
                kind(v6_addrs, Ok(vec![v4(1)]), refuses),
                io::ErrorKind::ConnectionRefused
            );
        }
        // Its addresses are not known, or there are none.
        assert_eq!(
            kind(vec![v6(1)], Err(Timeout), |_| 0),
            io::ErrorKind::TimedOut
        );
        let none = kind(vec![v6(1)], Err(NotFound), |_| 0);
        assert_eq!(none, io::ErrorKind::NetworkUnreachable);
    }

    type Failed = (
        fn(SocketAddr, io::Error) -> Failure,
        &'static str,
        io::ErrorKind,
    );

    /// What `reason` makes of `failures`, each error naming its address.
    fn told(failures: &[Failed], lookup: LookupError) -> (Unreached, String) {
        let failures = failures.iter().map(|&(failure, addr, kind)| {
            let e = io::Error::new(kind, format!("{kind:?} {addr}"));
            failure(addr.parse().unwrap(), e)
        });
        let e = reason(failures.collect(), lookup);
        (Unreached::from(&e), e.to_string())
    }

    #[test]
    fn the_failure_that_explains_the_most_is_told() {
        use LookupError::{Forbidden, NotFound, Timeout};
        use io::ErrorKind::{AddrNotAvailable, ConnectionRefused, HostUnreachable};

        let refused: Failed = (Failure::after_syn, "127.0.0.1:9", ConnectionRefused);
        let gone: Failed = (Failure::after_syn, "127.0.0.2:9", HostUnreachable);
        // The same error for want of a port, and from a family turned off.
        let no_port: Failed = (Failure::before_syn, "127.0.0.1:9", AddrNotAvailable);
        let off: Failed = (Failure::before_syn, "255.255.255.255:9", AddrNotAvailable);

        for (failures, lookup, why, text) in [
            (
                [refused, gone],
                Forbidden,
                Unreached::Refused,
                "ConnectionRefused 127.0.0.1:9",
            ),
            (
                [refused, no_port],
                NotFound,
                Unreached::Other,
                "AddrNotAvailable 127.0.0.1:9",
            ),
            (
                [no_port, off],
                Timeout,
                Unreached::Other,
                "AddrNotAvailable 127.0.0.1:9",
            ),
            (
                [gone, off],
                Timeout,
                Unreached::NoRoute,
                "HostUnreachable 127.0.0.2:9",
            ),
            ([off, off], Timeout, Unreached::Dns, "dns timed out"),
            (
                [off, off],
                NotFound,
                Unreached::NoRoute,
                "AddrNotAvailable 255.255.255.255:9",
            ),
        ] {
            assert_eq!(told(&failures, lookup), (why, text.to_owned()));
        }
        assert_eq!(
            told(&[off, no_port], Timeout),
            told(&[no_port, off], Timeout)
        );
        assert_eq!(
            told(&[gone, refused], Timeout),
            told(&[refused, gone], Timeout)
        );
        assert_eq!(told(&[], NotFound).0, Unreached::NoAddress);
    }

    #[test]
    fn a_host_that_cannot_be_reached_is_told_before_a_failed_lookup() {
        let lost = local(race(
            after(0, Ok(vec![v4(1)])),
            Some(after(0, Err(LookupError::Timeout))),
            1,
            Duration::from_millis(100),
            |_| async { Ok(async { Err::<(), io::Error>(io::ErrorKind::HostUnreachable.into()) }) },
        ));
        assert_eq!(lost.unwrap_err().kind(), io::ErrorKind::HostUnreachable);
    }

    #[test]
    fn private_addresses_dropped_are_told_before_a_missing_route() {
        let now = Instant::now();
        let mut schedule = Schedule::new(1, Duration::from_millis(100), false);
        let mixed = ["10.0.0.1", "1.1.1.1"].map(|ip| ip.parse().unwrap());
        let (addrs, error) = guard(true, mixed.into());
        schedule.answered(PREFERRED, (addrs, error, now));
        let Step::Start(attempt) = schedule.next(now) else {
            panic!("no attempt");
        };
        assert_eq!(attempt.addr, "1.1.1.1:1".parse().unwrap());
        schedule.not_sent(attempt, now);
        let Step::GiveUp(lookup) = schedule.next(now) else {
            panic!("more to do");
        };
        assert_eq!(lookup, LookupError::Forbidden);
    }

    #[test]
    fn an_address_that_has_failed_hurries_no_other() {
        // v6(1) is refused after 150 ms, twice: at 150 ms and, its second
        // attempt, at 250 ms. v4(1), found at 240 ms, hangs.
        let (won, order, took) = timed(
            100,
            (0, Ok(vec![v6(1)])),
            (240, Ok(vec![v4(1), v4(2)])),
            |ip, _| match ip {
                ip if ip == v6(1) => 150,
                ip if ip == v4(1) => 1000,
                _ => 5,
            },
            |ip| ip == v4(2),
        );
        assert_eq!(won.unwrap(), v4(2));
        assert_eq!(order, [v6(1), v6(1), v4(1), v4(2)]);
        assert_eq!(took, Duration::from_millis(345));
    }

    #[test]
    fn an_address_has_failed_once_its_first_attempt_has() {
        // How long until the error when first attempts fail after `first` ms
        // and second ones hang, by the addresses.
        let took = |first: u64, addrs: Vec<IpAddr>| {
            let (won, order, took) = timed(
                100,
                (0, Ok(addrs)),
                (0, Err(LookupError::NotFound)),
                move |_, before| if before == 0 { first } else { 5000 },
                |_| false,
            );
            assert_eq!(won.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
            (order.len(), took.as_millis())
        };
        // Refused after its second attempt began, and just as it was due.
        assert_eq!(took(150, vec![v6(1)]), (2, 150));
        assert_eq!(took(100, vec![v6(1)]).1, 100);
        // Black holes: over when the last first attempt is.
        assert_eq!(took(1000, vec![v6(1), v6(2), v6(3)]), (6, 1200));
    }

    #[test]
    fn a_failed_second_attempt_leaves_the_first_one_open() {
        let now = Instant::now();
        let mut schedule = Schedule::new(1, Duration::from_millis(100), false);
        schedule.answered(PREFERRED, ([v6(1)].into(), None, now));
        let mut start = |at| match schedule.next(at) {
            Step::Start(attempt) => {
                schedule.sent(attempt, at);
                attempt
            }
            Step::Wait(_) | Step::GiveUp(_) => panic!("no attempt"),
        };
        let first = start(now);
        let second = start(now + Duration::from_millis(100));
        assert!(!first.second && second.second);
        let mut fail = |attempt| {
            schedule.failed(attempt);
            matches!(
                schedule.next(now + Duration::from_millis(200)),
                Step::GiveUp(_)
            )
        };
        assert!(!fail(second));
        assert!(fail(first));
    }

    #[test]
    fn each_address_gets_one_second_attempt() {
        // Every attempt hangs past the test's patience: two per address, no more.
        let (won, order) = local(run_with(
            50,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_, _| 400,
            |ip| ip == v4(1),
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1), v6(1), v4(1)]);
    }

    #[test]
    fn guard_keeps_public_addresses() {
        let mixed: Addrs = ["10.0.0.1".parse().unwrap(), "1.1.1.1".parse().unwrap()].into();
        assert_eq!(
            guard(true, mixed.clone()),
            (
                ["1.1.1.1".parse().unwrap()].into(),
                Some(LookupError::Forbidden)
            )
        );
        assert_eq!(guard(false, mixed.clone()), (mixed, None));
        let public: Addrs = ["1.1.1.1".parse().unwrap()].into();
        assert_eq!(guard(true, public.clone()), (public, None));
        let private: Addrs = ["10.0.0.1".parse().unwrap()].into();
        assert_eq!(
            guard(true, private),
            (Addrs::default(), Some(LookupError::Forbidden))
        );
    }
}
