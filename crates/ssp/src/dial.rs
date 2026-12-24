//! Outbound TCP: Happy Eyeballs (RFC 8305) over the resolver.
//!
//! Both families are looked up at once. Connecting starts as soon as the
//! preferred family answers, or 50 ms after the other one did. Attempts
//! alternate families and start every `fallback_delay`, or at once when the
//! previous attempt failed; the first connection wins and the rest are
//! dropped. When none is made, the error is that of the last attempt to fail,
//! or, with no address to attempt, the lookups' more telling one.
//!
//! Once every address in hand has had a first attempt, each one still waiting
//! gets a second, oldest first, each `fallback_delay` after the attempt
//! before it. They keep their own pace: they do not hold back an address from
//! a late lookup, and a failure, which hurries the next address, does not
//! hurry them, and an address from a late lookup may start right after one.
//! A lost SYN is resent by the kernel only after its 1 s initial
//! RTO (RFC 6298); the second attempt sends a fresh one after
//! `fallback_delay`. Beyond RFC 8305, which only moves on to other
//! addresses, so a target with one address otherwise waits out the full RTO.
//! IP targets skip `race` for a single `connect_one`: no second attempt.

use std::{
    collections::VecDeque, future::Future, io, net::SocketAddr, pin::pin, rc::Rc, time::Duration,
};

use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::{
    config::Strategy,
    dns::{Addrs, LookupError, Resolver},
    outbound::is_forbidden,
};

/// RFC 8305 Resolution Delay: wait this long for the preferred family once
/// the other one has answered.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// Connects to `name:port`. Each attempt is bounded by `connect_timeout`;
/// lookups by the resolver's own timeout.
pub(crate) async fn dial_name(
    resolver: &Rc<Resolver>,
    name: &str,
    port: u16,
    strategy: Strategy,
    fallback_delay: Duration,
    connect_timeout: Duration,
    block_private: bool,
) -> io::Result<TcpStream> {
    let (preferred, other) = strategy.families();
    let connect = move |addr| connect_one(addr, connect_timeout);
    let lookup = |family| async move {
        resolver
            .lookup(name, family)
            .await
            .and_then(|a| guard(block_private, a))
    };
    race(
        lookup(preferred),
        other.map(lookup),
        port,
        fallback_delay,
        connect,
    )
    .await
}

/// Drops forbidden addresses when the guard is on; an empty result is an error.
fn guard(block_private: bool, addrs: Addrs) -> Result<Addrs, LookupError> {
    if !block_private || !addrs.iter().any(|ip| is_forbidden(*ip)) {
        return Ok(addrs);
    }
    let kept: Addrs = addrs
        .iter()
        .copied()
        .filter(|ip| !is_forbidden(*ip))
        .collect();
    if kept.is_empty() {
        Err(LookupError::Forbidden)
    } else {
        Ok(kept)
    }
}

pub(crate) async fn connect_one(addr: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    timeout(limit, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out")))?
}

/// The Happy Eyeballs state machine, generic over lookups and connects.
pub(crate) async fn race<L1, L2, C, F, S>(
    preferred: L1,
    other: Option<L2>,
    port: u16,
    fallback_delay: Duration,
    connect: C,
) -> io::Result<S>
where
    L1: Future<Output = Result<Addrs, LookupError>>,
    L2: Future<Output = Result<Addrs, LookupError>>,
    C: Fn(SocketAddr) -> F,
    F: Future<Output = io::Result<S>> + 'static,
    S: 'static,
{
    let mut preferred = pin!(preferred);
    let has_other = other.is_some();
    let mut other = pin!(async move {
        match other {
            Some(lookup) => lookup.await,
            None => std::future::pending().await,
        }
    });
    let mut pending = (true, has_other);
    // Queues per family; attempts alternate between them.
    let mut queues: [VecDeque<SocketAddr>; 2] = [VecDeque::new(), VecDeque::new()];
    let mut turn = 0;
    let mut may_start = false;
    let mut delay_until: Option<Instant> = None;
    let mut next_at = Instant::now();
    let mut attempts = JoinSet::new();
    // Open first attempts, oldest first. With no fallback delay all start at
    // once and there is nothing to resend early.
    let mut retries: VecDeque<SocketAddr> = VecDeque::new();
    // Second attempts go a fallback delay after the last attempt of either
    // kind; a failure, which hurries first attempts, does not hurry these.
    let mut retry_at = Instant::now();
    let retry = !fallback_delay.is_zero();
    // Per family, as `queues`.
    let mut lookup_errors: [Option<LookupError>; 2] = [None; 2];
    let mut connect_error: Option<io::Error> = None;
    loop {
        if !may_start && delay_until.is_some_and(|t| Instant::now() >= t) {
            may_start = true;
        }
        if may_start && (attempts.is_empty() || Instant::now() >= next_at) {
            let pick = if queues[turn].is_empty() {
                1 - turn
            } else {
                turn
            };
            if let Some(addr) = queues[pick].pop_front() {
                turn = 1 - pick;
                retries.extend(retry.then_some(addr));
                start(&mut attempts, &connect, addr, false);
                next_at = Instant::now() + fallback_delay;
                retry_at = next_at;
                continue;
            }
        }
        let any_queued = queues.iter().any(|q| !q.is_empty());
        let due = (!any_queued && !retries.is_empty()).then_some(retry_at);
        if due.is_some_and(|t| Instant::now() >= t)
            && let Some(addr) = retries.pop_front()
        {
            start(&mut attempts, &connect, addr, true);
            retry_at = Instant::now() + fallback_delay;
            continue;
        }
        if attempts.is_empty() && !pending.0 && !pending.1 && !any_queued {
            return Err(connect_error.unwrap_or_else(|| {
                lookup_errors
                    .into_iter()
                    .flatten()
                    .reduce(LookupError::more_telling)
                    .unwrap_or(LookupError::NotFound)
                    .into()
            }));
        }
        tokio::select! {
            result = &mut preferred, if pending.0 => {
                pending.0 = false;
                may_start = true;
                match result {
                    Ok(addrs) => queues[0].extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port))),
                    Err(e) => lookup_errors[0] = Some(e),
                }
            }
            result = &mut other, if pending.1 => {
                pending.1 = false;
                match result {
                    Ok(addrs) => {
                        queues[1].extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port)));
                        if pending.0 {
                            delay_until = Some(Instant::now() + RESOLUTION_DELAY);
                        }
                    }
                    Err(e) => lookup_errors[1] = Some(e),
                }
            }
            Some(joined) = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Ok((_, _, Ok(stream))) => return Ok(stream),
                    Ok((addr, second, Err(e))) => {
                        // An address whose first attempt failed is not
                        // asked twice.
                        if !second {
                            retries.retain(|&a| a != addr);
                        }
                        connect_error = Some(e);
                    }
                    Err(e) => connect_error = Some(io::Error::other(e)),
                }
                // A failure starts the next attempt at once.
                next_at = Instant::now();
            }
            () = sleep_until(due.unwrap_or(next_at)), if may_start && (any_queued || due.is_some()) && !attempts.is_empty() => {}
            () = sleep_until(delay_until.unwrap_or_else(Instant::now)), if !may_start && delay_until.is_some() => {}
        }
    }
}

/// Starts an attempt that reports which address it was for, and whether it
/// was the second.
fn start<C, F, S>(
    attempts: &mut JoinSet<(SocketAddr, bool, io::Result<S>)>,
    connect: &C,
    addr: SocketAddr,
    second: bool,
) where
    C: Fn(SocketAddr) -> F,
    F: Future<Output = io::Result<S>> + 'static,
    S: 'static,
{
    let attempt = connect(addr);
    attempts.spawn_local(async move { (addr, second, attempt.await) });
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::Arc,
    };

    use tokio::time::sleep;

    use super::*;

    fn v6(n: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n))
    }

    fn v4(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    async fn after(ms: u64, r: Result<Vec<IpAddr>, LookupError>) -> Result<Addrs, LookupError> {
        sleep(Duration::from_millis(ms)).await;
        r.map(Arc::from)
    }

    type Answer = (u64, Result<Vec<IpAddr>, LookupError>);

    /// Runs `race` with a 100 ms fallback delay where connecting to an
    /// address takes `delay(addr)` ms and succeeds if `ok(addr)`; returns
    /// the winner and the attempt order.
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
                    sleep(Duration::from_millis(delay(addr.ip(), before))).await;
                    if ok(addr.ip()) {
                        Ok(addr.ip())
                    } else {
                        Err(io::Error::other("refused"))
                    }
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
        assert_eq!(won.unwrap_err().to_string(), "refused");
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
        assert_eq!(refused, io::ErrorKind::Other);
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
        assert_eq!(won.unwrap_err().to_string(), "refused");
        assert_eq!(order, [v6(1), v4(1)]);
    }

    #[test]
    fn no_fallback_delay_means_no_second_attempts() {
        let (won, order) = local(run_with(
            0,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip, _| if ip == v6(1) { 50 } else { 30 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);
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
            &*guard(true, mixed.clone()).unwrap(),
            &["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(guard(false, mixed.clone()).unwrap().len(), 2);
        let private: Addrs = ["10.0.0.1".parse().unwrap()].into();
        assert_eq!(guard(true, private).unwrap_err(), LookupError::Forbidden);
    }
}
