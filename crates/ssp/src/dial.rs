//! Outbound TCP: Happy Eyeballs (RFC 8305) over the resolver.
//!
//! Both families are looked up at once. Connecting starts as soon as the
//! preferred family answers, or 50 ms after the other one did. Attempts
//! alternate families and start every `fallback_delay`, or at once when the
//! previous attempt failed; the first connection wins and the rest are
//! dropped.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::pin,
    rc::Rc,
    time::Duration,
};

use ssp_dns::Family;
use ssp_route::Strategy;
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

use crate::{
    dns::{Addrs, LookupError, Resolver},
    route::guard,
};

/// RFC 8305 Resolution Delay: wait this long for the preferred family once
/// the other one has answered.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);
/// How long a failed or overtaken endpoint stays deprioritized.
const PENALTY_TTL: Duration = Duration::from_secs(120);
/// Upper bound on tracked deprioritized endpoints.
const MAX_PENALTIES: usize = 1024;

/// Short-lived memory of endpoints that failed or lost a staggered Happy
/// Eyeballs race, so subsequent dials try healthy addresses first without
/// dropping fallbacks.
#[derive(Debug, Default)]
pub(crate) struct DialHistory(RefCell<HashMap<SocketAddr, Instant>>);

impl DialHistory {
    fn is_penalized(&self, addr: SocketAddr, now: Instant) -> bool {
        self.0.borrow().get(&addr).is_some_and(|&until| now < until)
    }

    fn clear(&self, addr: SocketAddr) {
        self.0.borrow_mut().remove(&addr);
    }

    fn penalize(&self, addr: SocketAddr, now: Instant) {
        let mut map = self.0.borrow_mut();
        if map.len() >= MAX_PENALTIES && !map.contains_key(&addr) {
            map.retain(|_, &mut until| now < until);
            if map.len() >= MAX_PENALTIES {
                let drop = (MAX_PENALTIES / 4).max(1);
                let mut expiries: Vec<Instant> = map.values().copied().collect();
                let (_, &mut threshold, _) = expiries.select_nth_unstable(drop - 1);
                let mut ties = drop - expiries.iter().filter(|&&t| t < threshold).count();
                map.retain(|_, &mut until| {
                    if until < threshold {
                        return false;
                    }
                    if until == threshold && ties > 0 {
                        ties -= 1;
                        return false;
                    }
                    true
                });
            }
        }
        map.insert(addr, now + PENALTY_TTL);
    }

    /// Moves non-penalized addresses ahead of penalized ones, keeping the
    /// original order within each group.
    fn enqueue(&self, queue: &mut VecDeque<SocketAddr>, addrs: &[IpAddr], port: u16, now: Instant) {
        queue.extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port)));
        let map = self.0.borrow();
        if map.is_empty() || queue.len() <= 1 {
            return;
        }
        queue
            .make_contiguous()
            .sort_by_key(|addr| map.get(addr).is_some_and(|&until| now < until));
    }

    fn record_win(
        &self,
        addr: SocketAddr,
        fallback_delay: Duration,
        inflight: &[(SocketAddr, Instant)],
        now: Instant,
    ) {
        self.clear(addr);
        // With `fallback_delay == 0`, attempts start simultaneously and normal
        // RTT jitter must not penalize healthy peers.
        if fallback_delay.is_zero() {
            return;
        }
        if let Some((pos, &(_, winner_started))) =
            inflight.iter().enumerate().find(|&(_, &(a, _))| a == addr)
        {
            for &(overtaken, started) in &inflight[..pos] {
                if winner_started.saturating_duration_since(started) >= fallback_delay {
                    self.penalize(overtaken, now);
                }
            }
        }
    }

    fn record_failure(
        &self,
        addr: SocketAddr,
        inflight: &mut Vec<(SocketAddr, Instant)>,
        now: Instant,
    ) {
        if let Some(pos) = inflight.iter().position(|&(a, _)| a == addr) {
            inflight.remove(pos);
        }
        self.penalize(addr, now);
    }
}

/// Families to look up, preferred first.
pub(crate) fn families(strategy: Strategy) -> (Family, Option<Family>) {
    match strategy {
        Strategy::AsIs | Strategy::PreferIpv6 => (Family::V6, Some(Family::V4)),
        Strategy::PreferIpv4 => (Family::V4, Some(Family::V6)),
        Strategy::Ipv4Only => (Family::V4, None),
        Strategy::Ipv6Only => (Family::V6, None),
    }
}

/// Whether `ip` belongs to `family`.
pub(crate) fn is_of(ip: IpAddr, family: Family) -> bool {
    ip.is_ipv4() == (family == Family::V4)
}

/// Connects to `name:port`. Each attempt is bounded by `connect_timeout`;
/// lookups by the resolver's own timeout.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_name(
    resolver: &Rc<Resolver>,
    history: Option<&DialHistory>,
    name: &str,
    port: u16,
    strategy: Strategy,
    fallback_delay: Duration,
    connect_timeout: Duration,
    block_private: bool,
) -> io::Result<TcpStream> {
    let (preferred, other) = families(strategy);
    let connect = move |addr| connect_one(addr, connect_timeout);
    let lookup = |family| async move {
        resolver
            .lookup(name, family)
            .await
            .and_then(|a| guard(block_private, a))
    };
    Box::pin(race(
        lookup(preferred),
        other.map(lookup),
        port,
        fallback_delay,
        history,
        connect,
    ))
    .await
}

/// Connects to one of `addrs` (already resolved, e.g. by a `resolve` rule),
/// with the same alternation and staggering.
pub(crate) async fn dial_addrs(
    history: Option<&DialHistory>,
    addrs: &[IpAddr],
    port: u16,
    strategy: Strategy,
    fallback_delay: Duration,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let (preferred, other) = families(strategy);
    let pick = |family: Family| -> Result<Addrs, LookupError> {
        let picked: Addrs = addrs
            .iter()
            .copied()
            .filter(|ip| is_of(*ip, family))
            .collect();
        if picked.is_empty() {
            Err(LookupError::NotFound)
        } else {
            Ok(picked)
        }
    };
    let (a, b) = (pick(preferred), other.map(pick));
    Box::pin(race(
        async { a },
        b.map(|b| async { b }),
        port,
        fallback_delay,
        history,
        move |addr| connect_one(addr, connect_timeout),
    ))
    .await
}

pub(crate) async fn connect_one(addr: SocketAddr, limit: Duration) -> io::Result<TcpStream> {
    timeout(limit, TcpStream::connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out")))?
}

fn pick_queue(
    queues: &[VecDeque<SocketAddr>; 2],
    turn: usize,
    no_inflight: bool,
    history: Option<&DialHistory>,
    now: Instant,
) -> usize {
    if queues[turn].is_empty() {
        return 1 - turn;
    }
    if no_inflight
        && let Some(history) = history
        && let Some(&front) = queues[turn].front()
        && let Some(&other_front) = queues[1 - turn].front()
        && history.is_penalized(front, now)
        && !history.is_penalized(other_front, now)
    {
        return 1 - turn;
    }
    turn
}

fn enqueue_addrs(
    queue: &mut VecDeque<SocketAddr>,
    addrs: &[IpAddr],
    port: u16,
    history: Option<&DialHistory>,
    now: Instant,
) -> bool {
    if let Some(h) = history {
        h.enqueue(queue, addrs, port, now);
        queue.front().is_some_and(|&a| h.is_penalized(a, now))
    } else {
        queue.extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port)));
        false
    }
}

/// The Happy Eyeballs state machine, generic over lookups and connects.
pub(crate) async fn race<L1, L2, C, F, S>(
    preferred: L1,
    other: Option<L2>,
    port: u16,
    fallback_delay: Duration,
    history: Option<&DialHistory>,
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
    let mut attempts: JoinSet<(SocketAddr, io::Result<S>)> = JoinSet::new();
    let mut inflight: Vec<(SocketAddr, Instant)> = Vec::new();
    let mut last_error: Option<io::Error> = None;
    loop {
        let now = Instant::now();
        if !may_start && delay_until.is_some_and(|t| now >= t) {
            may_start = true;
        }
        if may_start && (attempts.is_empty() || now >= next_at) {
            let pick = pick_queue(&queues, turn, attempts.is_empty(), history, now);
            if let Some(addr) = queues[pick].pop_front() {
                turn = 1 - pick;
                inflight.push((addr, now));
                let fut = connect(addr);
                attempts.spawn_local(async move { (addr, fut.await) });
                next_at = now + fallback_delay;
                continue;
            }
        }
        if attempts.is_empty() && !pending.0 && !pending.1 && queues.iter().all(VecDeque::is_empty)
        {
            return Err(last_error.unwrap_or_else(|| LookupError::NotFound.into()));
        }
        let any_queued = queues.iter().any(|q| !q.is_empty());
        tokio::select! {
            result = &mut preferred, if pending.0 => {
                pending.0 = false;
                let now = Instant::now();
                match result {
                    Ok(addrs) if enqueue_addrs(&mut queues[0], &addrs, port, history, now) && pending.1 => {
                        delay_until = Some(now + RESOLUTION_DELAY);
                    }
                    Ok(_) => may_start = true,
                    Err(e) => {
                        may_start = true;
                        last_error = Some(e.into());
                    }
                }
            }
            result = &mut other, if pending.1 => {
                pending.1 = false;
                let now = Instant::now();
                match result {
                    Ok(addrs) => {
                        enqueue_addrs(&mut queues[1], &addrs, port, history, now);
                        if pending.0 {
                            delay_until = Some(now + RESOLUTION_DELAY);
                        } else {
                            may_start = true;
                        }
                    }
                    Err(e) => {
                        may_start |= !pending.0;
                        last_error.get_or_insert_with(|| e.into());
                    }
                }
            }
            Some(joined) = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Ok((addr, Ok(stream))) => {
                        if let Some(h) = history {
                            h.record_win(addr, fallback_delay, &inflight, Instant::now());
                        }
                        return Ok(stream);
                    }
                    Ok((addr, Err(e))) => {
                        if let Some(h) = history {
                            h.record_failure(addr, &mut inflight, Instant::now());
                        }
                        last_error = Some(e);
                    }
                    Err(e) => last_error = Some(io::Error::other(e)),
                }
                // A failure starts the next attempt at once.
                next_at = Instant::now();
            }
            () = sleep_until(next_at), if may_start && any_queued && !attempts.is_empty() => {}
            () = sleep_until(delay_until.unwrap_or_else(Instant::now)), if !may_start && delay_until.is_some() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        net::{Ipv4Addr, Ipv6Addr},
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

    /// Runs `race` where connecting to an address takes `delay(addr)` ms and
    /// succeeds if `ok(addr)`; returns the winner and the attempt order.
    async fn run_with_options(
        history: Option<&DialHistory>,
        fallback_delay: Duration,
        preferred: (u64, Result<Vec<IpAddr>, LookupError>),
        other: (u64, Result<Vec<IpAddr>, LookupError>),
        delay: fn(IpAddr) -> u64,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>) {
        let order = Rc::new(RefCell::new(Vec::new()));
        let log = Rc::clone(&order);
        let result = race(
            after(preferred.0, preferred.1),
            Some(after(other.0, other.1)),
            1,
            fallback_delay,
            history,
            move |addr: SocketAddr| {
                log.borrow_mut().push(addr.ip());
                async move {
                    sleep(Duration::from_millis(delay(addr.ip()))).await;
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

    async fn run_with_history(
        history: Option<&DialHistory>,
        preferred: (u64, Result<Vec<IpAddr>, LookupError>),
        other: (u64, Result<Vec<IpAddr>, LookupError>),
        delay: fn(IpAddr) -> u64,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>) {
        run_with_options(
            history,
            Duration::from_millis(100),
            preferred,
            other,
            delay,
            ok,
        )
        .await
    }

    async fn run(
        preferred: (u64, Result<Vec<IpAddr>, LookupError>),
        other: (u64, Result<Vec<IpAddr>, LookupError>),
        delay: fn(IpAddr) -> u64,
        ok: fn(IpAddr) -> bool,
    ) -> (io::Result<IpAddr>, Vec<IpAddr>) {
        run_with_history(None, preferred, other, delay, ok).await
    }

    fn local<F: Future>(f: F) -> F::Output {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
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
    fn resolved_addresses_are_split_by_family() {
        local(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let addrs = [
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ];
            let limit = Duration::from_secs(1);
            let history = DialHistory::default();
            let stream = dial_addrs(
                Some(&history),
                &addrs,
                port,
                Strategy::Ipv4Only,
                Duration::ZERO,
                limit,
            )
            .await
            .unwrap();
            assert_eq!(stream.peer_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
            let none = dial_addrs(
                Some(&history),
                &addrs[..1],
                port,
                Strategy::Ipv4Only,
                Duration::ZERO,
                limit,
            )
            .await;
            assert_eq!(none.unwrap_err().kind(), io::ErrorKind::NotFound);
        });
    }

    #[test]
    fn overtaken_address_is_deprioritized_on_next_dial() {
        let history = DialHistory::default();
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Err(LookupError::NotFound)),
            (0, Ok(vec![v4(1), v4(2), v4(3)])),
            |ip| if ip == v4(1) { 1000 } else { 5 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(2));
        assert_eq!(order, [v4(1), v4(2)]);

        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Err(LookupError::NotFound)),
            (0, Ok(vec![v4(1), v4(2), v4(3)])),
            |_| 5,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(2));
        assert_eq!(order, [v4(2)]);
    }

    #[test]
    fn failed_address_is_deprioritized_on_next_dial() {
        let history = DialHistory::default();
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Err(LookupError::NotFound)),
            (0, Ok(vec![v4(1), v4(2)])),
            |_| 1,
            |ip| ip == v4(2),
        ));
        assert_eq!(won.unwrap(), v4(2));
        assert_eq!(order, [v4(1), v4(2)]);

        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Err(LookupError::NotFound)),
            (0, Ok(vec![v4(1), v4(2)])),
            |_| 1,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(2));
        assert_eq!(order, [v4(2)]);
    }

    #[test]
    fn penalized_preferred_family_defers_to_healthy_other_family() {
        let history = DialHistory::default();
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip| if ip == v6(1) { 1000 } else { 5 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);

        // Penalized IPv6 waits for healthy IPv4 within the resolution delay,
        // while staying available as fallback if IPv4 fails.
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Ok(vec![v6(1)])),
            (10, Ok(vec![v4(1)])),
            |_| 5,
            |ip| ip == v6(1),
        ));
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v4(1), v6(1)]);

        // Winning cleared IPv6's penalty and IPv4's failure penalized IPv4.
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |_| 5,
            |_| true,
        ));
        assert_eq!(won.unwrap(), v6(1));
        assert_eq!(order, [v6(1)]);
    }

    #[test]
    fn slower_winner_does_not_penalize_later_started_attempt() {
        let history = DialHistory::default();
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Err(LookupError::NotFound)),
            (0, Ok(vec![v4(1), v4(2)])),
            |ip| if ip == v4(1) { 120 } else { 1000 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v4(1), v4(2)]);
        assert!(!history.is_penalized(SocketAddr::new(v4(2), 1), Instant::now()));
    }

    #[test]
    fn zero_fallback_delay_does_not_penalize_concurrent_attempt() {
        let history = DialHistory::default();
        // Both attempts start at t = 0: v4 wins by 15 ms, which must not
        // penalize healthy v6.
        let (won, order) = local(run_with_options(
            Some(&history),
            Duration::ZERO,
            (0, Ok(vec![v6(1)])),
            (0, Ok(vec![v4(1)])),
            |ip| if ip == v6(1) { 20 } else { 5 },
            |_| true,
        ));
        assert_eq!(won.unwrap(), v4(1));
        assert_eq!(order, [v6(1), v4(1)]);
        assert!(!history.is_penalized(SocketAddr::new(v6(1), 1), Instant::now()));
    }

    #[test]
    fn penalty_expires_and_table_is_bounded() {
        let history = DialHistory::default();
        let t0 = Instant::now();
        let addr = SocketAddr::new(v4(9), 443);
        history.penalize(addr, t0);
        assert!(history.is_penalized(addr, t0 + PENALTY_TTL - Duration::from_secs(1)));
        assert!(!history.is_penalized(addr, t0 + PENALTY_TTL));

        // Expired penalty at exact boundary does not reorder.
        let mut q = VecDeque::new();
        history.enqueue(&mut q, &[v4(9), v4(10)], 443, t0 + PENALTY_TTL);
        assert_eq!(q[0], SocketAddr::new(v4(9), 443));

        let ordered = DialHistory::default();
        let make = |i: u16| {
            let [hi, lo] = i.to_be_bytes();
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, hi, lo)), 443)
        };
        let cap = u16::try_from(MAX_PENALTIES).unwrap();
        for i in 0..cap {
            ordered.penalize(make(i), t0 + Duration::from_millis(u64::from(i)));
        }
        ordered.penalize(make(0), t0 + Duration::from_millis(u64::from(cap)));
        assert_eq!(ordered.0.borrow().len(), MAX_PENALTIES);
        let extra = make(cap);
        let at = t0 + Duration::from_millis(u64::from(cap) + 1);
        ordered.penalize(extra, at);
        let expected_len = MAX_PENALTIES - MAX_PENALTIES / 4 + 1;
        assert_eq!(ordered.0.borrow().len(), expected_len);
        assert!(!ordered.is_penalized(make(1), at));
        assert!(ordered.is_penalized(make(cap - 1), at));
        assert!(ordered.is_penalized(extra, at));

        // Equal expiries and partial ties drop only the exact eviction count.
        let tied = DialHistory::default();
        for i in 0..cap {
            let at = if usize::from(i) < MAX_PENALTIES / 8 {
                t0
            } else {
                t0 + Duration::from_secs(1)
            };
            tied.penalize(make(i), at);
        }
        tied.penalize(extra, t0 + Duration::from_secs(1));
        assert_eq!(tied.0.borrow().len(), expected_len);
        assert!(!tied.is_penalized(make(0), t0 + Duration::from_secs(1)));
        assert!(tied.is_penalized(extra, t0 + Duration::from_secs(1)));

        // Expired entries are purged before evicting live ones.
        let purge = DialHistory::default();
        for i in 0..cap {
            let [hi, lo] = i.to_be_bytes();
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, hi, lo));
            let at = if i == 0 { t0 + PENALTY_TTL } else { t0 };
            purge.penalize(SocketAddr::new(ip, 443), at);
        }
        let fresh = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 0, 0)), 443);
        let probe = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), 443);
        purge.penalize(probe, t0 + PENALTY_TTL);
        assert_eq!(purge.0.borrow().len(), 2);
        assert!(purge.is_penalized(fresh, t0 + PENALTY_TTL));
        assert!(purge.is_penalized(probe, t0 + PENALTY_TTL));
    }

    #[test]
    fn failed_second_attempt_keeps_first_inflight_for_overtake_penalty() {
        let history = DialHistory::default();
        // v6(1) stalls; at fallback_delay v4(1) fails immediately and v6(2)
        // starts at once and wins. Both v6(1) (overtaken) and v4(1) (failed)
        // must be penalized.
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Ok(vec![v6(1), v6(2)])),
            (0, Ok(vec![v4(1)])),
            |ip| if ip == v6(1) { 1000 } else { 5 },
            |ip| ip != v4(1),
        ));
        assert_eq!(won.unwrap(), v6(2));
        assert_eq!(order, [v6(1), v4(1), v6(2)]);
        let now = Instant::now();
        assert!(history.is_penalized(SocketAddr::new(v6(1), 1), now));
        assert!(history.is_penalized(SocketAddr::new(v4(1), 1), now));
        assert!(!history.is_penalized(SocketAddr::new(v6(2), 1), now));
    }

    #[test]
    fn penalized_other_family_defers_when_turn_is_one() {
        let history = DialHistory::default();
        history.penalize(SocketAddr::new(v4(1), 1), Instant::now());
        // v6(1) starts on turn=0 and fails immediately (turn becomes 1,
        // no inflight). v4(1) is penalized while v6(2) is healthy, so
        // pick_queue(turn=1) must pick v6(2) before v4(1).
        let (won, order) = local(run_with_history(
            Some(&history),
            (0, Ok(vec![v6(1), v6(2)])),
            (0, Ok(vec![v4(1)])),
            |_| 5,
            |ip| ip != v6(1),
        ));
        assert_eq!(won.unwrap(), v6(2));
        assert_eq!(order, [v6(1), v6(2)]);
    }
}
