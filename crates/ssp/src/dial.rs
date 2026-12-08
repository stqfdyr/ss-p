//! Outbound TCP: Happy Eyeballs (RFC 8305) over the resolver.
//!
//! Both families are looked up at once. Connecting starts as soon as the
//! preferred family answers, or 50 ms after the other one did. Attempts
//! alternate families and start every `fallback_delay`, or at once when the
//! previous attempt failed; the first connection wins and the rest are
//! dropped.

use std::{
    collections::VecDeque,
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

/// Connects to `name:port`, returning the stream and the address it reached.
/// Each attempt is bounded by `connect_timeout`; lookups by the resolver's
/// own timeout.
pub(crate) async fn dial_name(
    resolver: &Rc<Resolver>,
    name: &str,
    port: u16,
    strategy: Strategy,
    fallback_delay: Duration,
    connect_timeout: Duration,
    block_private: bool,
) -> io::Result<(TcpStream, SocketAddr)> {
    let (preferred, other) = families(strategy);
    let connect = move |addr| connect_one(addr, connect_timeout);
    let lookup = |family| async move {
        resolver
            .lookup(name, family)
            .await
            .and_then(|a| guard(block_private, a))
    };
    // Boxed so the Happy Eyeballs state machine stays out of every TCP relay future.
    Box::pin(race(
        lookup(preferred),
        other.map(lookup),
        port,
        fallback_delay,
        connect,
    ))
    .await
}

/// Connects to one of `addrs` (already resolved, e.g. by a `resolve` rule),
/// with the same alternation and staggering.
pub(crate) async fn dial_addrs(
    addrs: &[IpAddr],
    port: u16,
    strategy: Strategy,
    fallback_delay: Duration,
    connect_timeout: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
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
        move |addr| connect_one(addr, connect_timeout),
    ))
    .await
}

pub(crate) async fn connect_one(
    addr: SocketAddr,
    limit: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    let stream = timeout(limit, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out"))
        })??;
    Ok((stream, addr))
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
    let mut attempts: JoinSet<io::Result<S>> = JoinSet::new();
    let mut last_error: Option<io::Error> = None;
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
                attempts.spawn_local(connect(addr));
                next_at = Instant::now() + fallback_delay;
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
                may_start = true;
                match result {
                    Ok(addrs) => queues[0].extend(addrs.iter().map(|&ip| SocketAddr::new(ip, port))),
                    Err(e) => last_error = Some(e.into()),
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
                    Err(e) => {
                        if last_error.is_none() {
                            last_error = Some(e.into());
                        }
                    }
                }
            }
            Some(joined) = attempts.join_next(), if !attempts.is_empty() => {
                match joined {
                    Ok(Ok(stream)) => return Ok(stream),
                    Ok(Err(e)) => last_error = Some(e),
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
    async fn run(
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
            Duration::from_millis(100),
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
            let (stream, _) = dial_addrs(&addrs, port, Strategy::Ipv4Only, Duration::ZERO, limit)
                .await
                .unwrap();
            assert_eq!(stream.peer_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
            let none =
                dial_addrs(&addrs[..1], port, Strategy::Ipv4Only, Duration::ZERO, limit).await;
            assert_eq!(none.unwrap_err().kind(), io::ErrorKind::NotFound);
        });
    }
}
