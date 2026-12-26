//! Where a session's datagrams go: finding a destination's address,
//! remembering the outcome, and holding what arrives meanwhile.

use std::{
    cell::{Cell, RefCell},
    io,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::Duration,
};

use ss2022::Address;
use ssp_dns::{Family, Lookup};
use tokio::time::Instant;

use crate::{
    config::Strategy,
    dns::{Addrs, LookupError},
    outbound,
    state::Live,
    stats::Unreached,
    target::{Target, unmap},
};

/// Datagrams held for one destination while its address is looked up,
/// beyond the first. With `MAX_QUEUED_BYTES`, room for what a QUIC client may
/// send before it hears back: 10 datagrams, 14 720 bytes (RFC 9002 7.2).
const MAX_QUEUED_PACKETS: usize = 16;
/// Bytes of the datagrams held for one destination, beyond the first.
const MAX_QUEUED_BYTES: usize = 16 * 1024;
/// Outcomes one session remembers of each kind: addresses and failures, of IP
/// destinations and of domains. A session alternating between a few
/// destinations (DNS to two resolvers, a peer-to-peer socket's peers) would
/// otherwise route every packet anew, a cache lookup for a domain; a longer
/// list makes each miss scan further.
pub(super) const MEMO_TARGETS: usize = 8;
/// How long a failure is remembered, and a domain's address may go without a
/// route. Forgotten at once, every datagram to a name that keeps failing would
/// go through a lookup again, or take back its place among
/// `MAX_PENDING_ROUTES` as soon as it left it; remembered for long, the name
/// would stay unreachable after DNS or the network has recovered, and an
/// address refused before a reload that allows it. That a name has no address
/// is for the resolver to remember for longer.
const RETRY_AFTER: Duration = Duration::from_secs(1);
/// Datagram bytes held across all sessions for routes that wait, first
/// packets included. Beyond it such destinations and later datagrams are
/// dropped, so a client cycling destinations while DNS stalls cannot grow
/// memory past this.
const MAX_QUEUED_TOTAL: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Route {
    pub(super) addr: SocketAddr,
    /// Idle timeout this destination asks of the outbound socket.
    pub(super) timeout: Duration,
}

impl Route {
    fn new(live: &Live, addr: SocketAddr) -> Self {
        Self {
            addr,
            timeout: protocol_timeout(addr.port(), live.config.udp.timeout.get()),
        }
    }
}

/// Idle timeout of an outbound socket, by destination port: request/response
/// protocols close fast, QUIC keeps its connection alive with its own pings.
fn protocol_timeout(port: u16, default: Duration) -> Duration {
    let short = match port {
        53 | 123 | 3478 | 5349 | 19302 => Duration::from_secs(10),
        443 => Duration::from_secs(30),
        _ => default,
    };
    short.min(default)
}

/// The route to an address. One the host has no route to is not passed over:
/// there is no other to try, and sending reports it.
pub(super) fn route_ip(live: &Live, addr: SocketAddr, dual_stack: bool) -> Result<Route, Passed> {
    let mut passed = Passed::default();
    if !dual_stack && addr.is_ipv6() {
        return Err(passed);
    }
    if live.config.outbound.block_private && outbound::is_forbidden(addr.ip()) {
        passed.forbidden = true;
        return Err(passed);
    }
    Ok(Route::new(live, addr))
}

/// A domain to route.
#[derive(Clone, Copy)]
pub(super) struct Domain<'a> {
    pub(super) host: &'a str,
    pub(super) port: u16,
    /// The address it had that lost its route.
    pub(super) lost: Option<SocketAddr>,
}

/// The route to a domain's first usable address, family by family in the
/// order `dns.strategy` gives. Hosts often have IPv6 without a route to the
/// internet, and nothing but the route tells: UDP has no connection attempt
/// that fails.
///
/// Waits for every answer it needs; with an address in hand, `route_soon` does
/// not.
pub(super) async fn route_domain(
    live: &Live,
    domain: Domain<'_>,
    dual_stack: bool,
) -> Result<Route, Passed> {
    let lookup = async |family| live.resolver.lookup(domain.host, family).await;
    route_by(live, domain, dual_stack, lookup).await
}

/// The same for a domain with an address in hand, waiting only a moment for a
/// newer one or for a family preferred to its own: a server that is down would
/// hold up a name without IPv6 for as long as a lookup may take. It fails once
/// that address is the name's no more; a family left `unanswered` then may
/// still have one.
pub(super) async fn route_soon(
    live: &Live,
    domain: Domain<'_>,
    dual_stack: bool,
) -> Result<Route, Passed> {
    let lookup = async |family| live.resolver.lookup_soon(domain.host, family).await;
    route_by(live, domain, dual_stack, lookup).await
}

async fn route_by(
    live: &Live,
    domain: Domain<'_>,
    dual_stack: bool,
    lookup: impl AsyncFn(Family) -> Result<Addrs, LookupError>,
) -> Result<Route, Passed> {
    let mut passed = Passed::default();
    for family in udp_families(live.config.dns.strategy, dual_stack) {
        match lookup(family).await {
            Ok(addrs) => {
                if let Some(route) = first_usable(live, &addrs, domain, &mut passed) {
                    return Ok(route);
                }
            }
            Err(e) => passed.lookup_failed(e),
        }
    }
    Err(passed)
}

/// What the cache holds for a domain.
pub(super) enum Cached {
    /// What `route_domain` would come to.
    Known(Result<Route, Passed>),
    /// An address in hand: it has expired, or a family preferred to its own is
    /// not known to have none.
    InHand(Route),
}

/// The route from the cache alone, without waiting; `None` if that takes a
/// lookup. What has expired is asked for again.
pub(super) fn route_cached(live: &Live, domain: Domain<'_>, dual_stack: bool) -> Option<Cached> {
    let mut passed = Passed::default();
    let mut known = true;
    for family in udp_families(live.config.dns.strategy, dual_stack) {
        let held = live.resolver.lookup_now(domain.host, family);
        match &held {
            Lookup::Fresh(addrs) if addrs.is_empty() => passed.lookup_failed(LookupError::NotFound),
            Lookup::Fresh(_) => {}
            Lookup::Stale(_) | Lookup::Miss => known = false,
        }
        if let Lookup::Fresh(addrs) | Lookup::Stale(addrs) = held
            && let Some(route) = first_usable(live, &addrs, domain, &mut passed)
        {
            return Some(if known {
                Cached::Known(Ok(route))
            } else {
                Cached::InHand(route)
            });
        }
    }
    known.then_some(Cached::Known(Err(passed)))
}

/// The route to the first of `addrs` that may be used, noting in `passed` why
/// others were not.
fn first_usable(
    live: &Live,
    addrs: &[IpAddr],
    domain: Domain<'_>,
    passed: &mut Passed,
) -> Option<Route> {
    for &ip in addrs {
        let addr = SocketAddr::new(ip, domain.port);
        if live.config.outbound.block_private && outbound::is_forbidden(ip) {
            passed.forbidden = true;
        } else if !may_have_route(ssp_net::has_route(addr), addr, domain.lost) {
            passed.unroutable = true;
        } else {
            return Some(Route::new(live, addr));
        }
    }
    None
}

/// Whether to send to `addr` by what the host says of its route. Where it cannot
/// tell, only the address that `lost` its own is held to have none.
fn may_have_route(told: Option<bool>, addr: SocketAddr, lost: Option<SocketAddr>) -> bool {
    told.unwrap_or(lost != Some(addr))
}

/// Families to try for a UDP domain destination, in order. A socket that is
/// not dual-stack can only reach IPv4.
fn udp_families(strategy: Strategy, dual_stack: bool) -> impl Iterator<Item = Family> {
    let (first, second) = strategy.families();
    [Some(first), second]
        .into_iter()
        .flatten()
        .filter(move |&family| dual_stack || family == Family::V4)
}

/// Why a destination gets nothing sent to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(super) enum Unreachable {
    #[error(transparent)]
    Lookup(LookupError),
    /// The host has no route to any address found.
    #[error("no route")]
    NoRoute,
    /// The address is of a family the socket lacks, or no family is left to
    /// try.
    #[error("no usable address")]
    NoAddress,
}

impl From<Unreachable> for Unreached {
    fn from(why: Unreachable) -> Self {
        match why {
            Unreachable::Lookup(e) => e.into(),
            Unreachable::NoRoute => Self::NoRoute,
            Unreachable::NoAddress => Self::NoAddress,
        }
    }
}

/// What routing passed over without finding an address to send to: a
/// forbidden address explains the most, then a family left unanswered for
/// now, then an address without a route, then a family without addresses. A
/// forbidden destination reads as it does for TCP.
#[derive(Debug, Default)]
pub(super) struct Passed {
    /// The more telling of the failed lookups' errors.
    lookup: Option<LookupError>,
    /// An address refused by `outbound.block_private`.
    forbidden: bool,
    /// An address the host has no route to.
    unroutable: bool,
}

impl Passed {
    fn lookup_failed(&mut self, e: LookupError) {
        self.lookup = Some(self.lookup.map_or(e, |first| first.more_telling(e)));
    }

    pub(super) const fn why(&self) -> Unreachable {
        match self.lookup {
            _ if self.forbidden => Unreachable::Lookup(LookupError::Forbidden),
            Some(e) if e.is_transient() || !self.unroutable => Unreachable::Lookup(e),
            _ if self.unroutable => Unreachable::NoRoute,
            _ => Unreachable::NoAddress,
        }
    }

    /// Whether there was no socket to look the name up with.
    pub(super) fn lacked_socket(&self) -> bool {
        self.lookup == Some(LookupError::NoSocket)
    }

    /// Whether a family went unanswered for now, whatever else was passed over.
    pub(super) fn unanswered(&self) -> bool {
        self.lookup.is_some_and(LookupError::is_transient)
    }
}

/// The routing outcome for a destination a session sent to, so packets to
/// the same place skip the lookup.
pub(super) struct Memo {
    pub(super) target: Target,
    /// `None`: unreachable; packets are dropped.
    pub(super) route: Option<Route>,
    /// When to route anew: a failure stops holding then, and a domain's address
    /// is given up if it still has no route. `None`: not while the session
    /// remembers it.
    until: Option<Instant>,
    /// Why the last lookup found nothing to send to, if it did not; `route` may
    /// still hold the address found before.
    failure: Option<Unreachable>,
}

impl Memo {
    pub(super) fn new(target: Target, routed: &Result<Route, Passed>) -> Self {
        let failure = routed.as_ref().err().map(Passed::why);
        Self {
            target,
            route: routed.as_ref().ok().copied(),
            until: failure.map(|_| Instant::now() + RETRY_AFTER),
            failure,
        }
    }

    /// Whether to look a domain up again after sending to its address came to
    /// `sent`: another of its addresses may have a route. This one gets
    /// `RETRY_AFTER` to have its own back, since to the peer another address is
    /// another flow. Nothing sent in between counts for neither: a client that
    /// sends rarely would never move on.
    pub(super) fn is_given_up(&mut self, sent: io::Result<()>, now: Instant) -> bool {
        let (Target::Domain(..), Some(route)) = (&self.target, self.route) else {
            return false;
        };
        match sent {
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => {
                lost_route(&e, route.addr) && *self.until.get_or_insert(now + RETRY_AFTER) <= now
            }
            _ => {
                self.until = None;
                self.failure = None;
                false
            }
        }
    }
}

/// Whether sending to `addr` failed for want of a route. Some errors say so;
/// others may come of it too (IPv6 turned off, a `prohibit` route).
fn lost_route(e: &io::Error, addr: SocketAddr) -> bool {
    match Unreached::from(e) {
        Unreached::NoRoute => true,
        _ => ssp_net::has_route(addr) == Some(false),
    }
}

/// The remembered outcome for `target`, moved first: an address, or a failure
/// that still holds.
pub(super) fn recall<'a>(
    memo: &'a mut [Memo],
    target: &Address<'_>,
    now: Instant,
) -> Option<&'a mut Memo> {
    let at = memo.iter().position(|m| is_for(&m.target, target))?;
    if memo[at].route.is_none() && memo[at].until.is_some_and(|until| until <= now) {
        return None;
    }
    memo[..=at].rotate_right(1);
    memo.first_mut()
}

/// The address remembered for `host`.
pub(super) fn address_of(memo: &[Memo], host: &str, port: u16) -> Option<SocketAddr> {
    let target = Address::Domain(host, port);
    let known = memo.iter().find(|m| is_for(&m.target, &target))?;
    known.route.map(|route| route.addr)
}

/// Whether `host` was looked up before, the last time in vain.
pub(super) fn has_failed(memo: &[Memo], host: &str, port: u16) -> bool {
    let target = Address::Domain(host, port);
    memo.iter()
        .any(|m| m.failure.is_some() && is_for(&m.target, &target))
}

/// Whether `routed` is the failure already remembered for `target`, which holds
/// anew from `now` then.
pub(super) fn fails_as_before(
    memo: &mut [Memo],
    target: &Address<'_>,
    routed: &Result<Route, Passed>,
    now: Instant,
) -> bool {
    let Err(passed) = routed else {
        return false;
    };
    let same = |m: &Memo| m.failure == Some(passed.why()) && is_for(&m.target, target);
    let Some(at) = memo.iter().position(same) else {
        return false;
    };
    memo[at].until = Some(now + RETRY_AFTER);
    memo[..=at].rotate_right(1);
    true
}

/// Puts `new` first in place of an older outcome for its target; returns the
/// outcome that stands, and its address if that is new. An address stays unless
/// it is given up by `now`, and even then if `new` is a failure: its route may
/// yet come back. Past `MEMO_TARGETS` of its kind the one longest unused is
/// forgotten, so failures do not push out addresses in use, nor refused IP
/// destinations the names that keep failing.
pub(super) fn remember(memo: &mut Vec<Memo>, new: Memo, now: Instant) -> (&Memo, Option<Route>) {
    if let Some(at) = memo.iter().position(|m| m.target == new.target) {
        let old = &mut memo[at];
        let given_up = old.until.is_some_and(|until| until <= now);
        if old.route.is_some() && (new.failure.is_some() || !given_up) {
            if given_up {
                old.until = new.until;
                old.failure = new.failure;
            }
            return (&memo[at], None);
        }
        memo.remove(at);
    }
    let kind = |m: &Memo| (m.route.is_some(), matches!(m.target, Target::Domain(..)));
    let alike = |m: &Memo| kind(m) == kind(&new);
    if memo.iter().filter(|m| alike(m)).count() == MEMO_TARGETS
        && let Some(oldest) = memo.iter().rposition(alike)
    {
        memo.remove(oldest);
    }
    memo.insert(0, new);
    (&memo[0], memo[0].route)
}

fn is_for(target: &Target, address: &Address<'_>) -> bool {
    match (target, address) {
        (Target::Ip(a), Address::Ip(b)) => *a == unmap(*b),
        (Target::Domain(h, p), Address::Domain(h2, p2)) => **h == **h2 && p == p2,
        _ => false,
    }
}

/// A domain destination being looked up.
pub(super) struct Pending {
    pub(super) host: Box<str>,
    pub(super) port: u16,
    pub(super) queue: RefCell<Queue>,
    /// The server-wide count of queued bytes.
    budget: Rc<Cell<usize>>,
    /// Whether `budget` counts this queue: not until the route has to wait.
    held: Cell<bool>,
    /// Whether an address is in hand, so that it waits but a moment.
    pub(super) in_hand: bool,
}

pub(super) struct Queue {
    /// In arrival order; never empty.
    pub(super) packets: Vec<Box<[u8]>>,
    /// All of `packets`, the first included.
    bytes: usize,
}

impl Pending {
    pub(super) fn new(
        host: &str,
        port: u16,
        first: &[u8],
        budget: Rc<Cell<usize>>,
        in_hand: bool,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            queue: RefCell::new(Queue {
                packets: vec![first.into()],
                bytes: first.len(),
            }),
            budget,
            held: Cell::new(false),
            in_hand,
        }
    }

    /// Charges the first datagram to the server-wide budget, for a route
    /// that waits; the caller has checked that it `fits`.
    pub(super) fn hold(&self) {
        let bytes = self.queue.borrow().bytes;
        self.budget.set(self.budget.get() + bytes);
        self.held.set(true);
    }

    /// Holds a later datagram; beyond the limits it is dropped.
    pub(super) fn enqueue(&self, payload: &[u8]) {
        let mut queue = self.queue.borrow_mut();
        let later = queue.bytes - queue.packets[0].len();
        if queue.packets.len() > MAX_QUEUED_PACKETS
            || later + payload.len() > MAX_QUEUED_BYTES
            || !fits(&self.budget, payload.len())
        {
            return;
        }
        self.budget.set(self.budget.get() + payload.len());
        queue.bytes += payload.len();
        queue.packets.push(payload.into());
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.held.get() {
            let bytes = self.queue.get_mut().bytes;
            self.budget.set(self.budget.get() - bytes);
        }
    }
}

/// Whether `bytes` more stay within `MAX_QUEUED_TOTAL`.
pub(super) fn fits(queued: &Cell<usize>, bytes: usize) -> bool {
    queued.get() + bytes <= MAX_QUEUED_TOTAL
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::{config::Config, dns::Resolver, udp::host_is_dual_stack};

    #[test]
    fn the_most_telling_reason_is_given() {
        let mut passed = Passed::default();
        assert_eq!(passed.why(), Unreachable::NoAddress);
        passed.lookup = Some(LookupError::NotFound);
        assert_eq!(passed.why(), Unreachable::Lookup(LookupError::NotFound));
        passed.unroutable = true;
        assert_eq!(passed.why(), Unreachable::NoRoute);
        passed.lookup = None;
        assert_eq!(passed.why(), Unreachable::NoRoute);
        passed.lookup = Some(LookupError::Timeout);
        assert_eq!(passed.why(), Unreachable::Lookup(LookupError::Timeout));
        assert!(!passed.lacked_socket());
        passed.lookup = Some(LookupError::NoSocket);
        assert!(passed.lacked_socket());
        passed.forbidden = true;
        assert_eq!(passed.why(), Unreachable::Lookup(LookupError::Forbidden));
        let forbidden = Passed {
            forbidden: true,
            ..Passed::default()
        };
        assert_eq!(forbidden.why().to_string(), "private destination");
    }

    #[test]
    fn a_family_unanswered_for_now_leaves_the_outcome_open() {
        use LookupError::{Busy, Failed, NotFound, Timeout};
        let passed = |errors: &[LookupError]| {
            let mut passed = Passed::default();
            for &e in errors {
                passed.lookup_failed(e);
            }
            passed
        };
        for e in [Timeout, Failed, Busy] {
            for errors in [[e, NotFound], [NotFound, e]] {
                let mut passed = passed(&errors);
                assert_eq!(passed.why(), Unreachable::Lookup(e));
                assert!(passed.unanswered());
                // The other family's address was private: that is the reason
                // to give, and still not the last word.
                passed.forbidden = true;
                assert_eq!(passed.why(), Unreachable::Lookup(LookupError::Forbidden));
                assert!(passed.unanswered());
            }
        }
        assert!(!passed(&[NotFound, NotFound]).unanswered());
        assert!(!passed(&[]).unanswered());
    }

    /// `extra` configured, and no DNS server to ask.
    fn live(extra: &str) -> Live {
        let config = format!(
            "listen = [\"[::1]:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
             psk = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n{extra}"
        );
        let config = Config::parse(&config, Path::new(".")).unwrap();
        let resolver = Rc::new(Resolver::new(&config.dns, Vec::new()));
        Live::new(config, resolver)
    }

    const OPEN: &str = "[outbound]\nblock_private = false\n";

    #[test]
    fn an_address_must_suit_the_socket_and_pass_the_guard() {
        let why = |live: &Live, addr: &str, dual_stack| {
            route_ip(live, addr.parse().unwrap(), dual_stack)
                .map(|route| route.addr.to_string())
                .map_err(|passed| passed.why())
        };
        let forbidden = Unreachable::Lookup(LookupError::Forbidden);
        let guarded = live("");
        assert_eq!(why(&guarded, "8.8.8.8:9", false).unwrap(), "8.8.8.8:9");
        assert_eq!(why(&guarded, "10.0.0.1:9", true), Err(forbidden));
        assert_eq!(why(&guarded, "[fd00::1]:9", true), Err(forbidden));
        assert_eq!(
            why(&guarded, "[fd00::1]:9", false),
            Err(Unreachable::NoAddress)
        );
        let open = live(OPEN);
        assert_eq!(why(&open, "10.0.0.1:9", true).unwrap(), "10.0.0.1:9");
    }

    #[test]
    fn an_address_that_lost_its_route_is_passed_over_unless_it_is_back() {
        let [addr, other] = ["192.0.2.1:9", "192.0.2.2:9"].map(|a| a.parse().unwrap());
        for (told, lost, usable) in [
            (Some(true), Some(addr), true),
            (Some(false), None, false),
            (None, None, true),
            (None, Some(other), true),
            (None, Some(addr), false),
        ] {
            assert_eq!(
                may_have_route(told, addr, lost),
                usable,
                "{told:?} {lost:?}"
            );
        }
    }

    #[test]
    fn a_domains_addresses_must_pass_the_guard_and_have_a_route() {
        // Literal addresses as names: they resolve without a server.
        let why = |live: &Live, host: &str| {
            let (port, lost) = (9, None);
            let domain = Domain { host, port, lost };
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(route_domain(live, domain, true))
                .map(|route| route.addr.to_string())
                .map_err(|passed| passed.why())
        };
        let forbidden = Unreachable::Lookup(LookupError::Forbidden);
        assert_eq!(why(&live(""), "127.0.0.1"), Err(forbidden));
        assert_eq!(why(&live(OPEN), "127.0.0.1").unwrap(), "127.0.0.1:9");
        if host_is_dual_stack() {
            // Link-local without its interface: refused on every host.
            let no_route = Err(Unreachable::NoRoute);
            assert_eq!(why(&live(OPEN), "fe80::1"), no_route);
        }
    }

    #[test]
    fn ipv4_only_sockets_look_up_ipv4_only() {
        use Family::{V4, V6};
        let families =
            |strategy, dual_stack| -> Vec<Family> { udp_families(strategy, dual_stack).collect() };
        assert_eq!(families(Strategy::PreferIpv6, true), [V6, V4]);
        assert_eq!(families(Strategy::PreferIpv6, false), [V4]);
        assert_eq!(families(Strategy::PreferIpv4, false), [V4]);
        assert_eq!(families(Strategy::Ipv4Only, false), [V4]);
        assert_eq!(families(Strategy::Ipv6Only, false), []);
    }

    #[test]
    fn short_protocols_close_early() {
        let default = Duration::from_secs(300);
        assert_eq!(protocol_timeout(53, default), Duration::from_secs(10));
        assert_eq!(protocol_timeout(443, default), Duration::from_secs(30));
        assert_eq!(protocol_timeout(8080, default), default);
        assert_eq!(
            protocol_timeout(53, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }

    /// A pending route that waits, its first datagram charged if it fits.
    fn held(first: &[u8], budget: Rc<Cell<usize>>) -> Option<Pending> {
        fits(&budget, first.len()).then(|| {
            let pending = Pending::new("a.test", 443, first, budget, false);
            pending.hold();
            pending
        })
    }

    #[test]
    fn an_unheld_route_charges_nothing() {
        let budget = Rc::new(Cell::new(100));
        drop(Pending::new(
            "a.test",
            443,
            &[0; 1200],
            Rc::clone(&budget),
            false,
        ));
        assert_eq!(budget.get(), 100);
    }

    #[test]
    fn queued_bytes_stay_within_the_budget() {
        let budget = Rc::new(Cell::new(MAX_QUEUED_TOTAL - 3000));
        let a = held(&[0; 1200], Rc::clone(&budget)).unwrap();
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 1800);
        a.enqueue(&[0; 1200]);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 600);
        // No room: neither a later datagram nor a new destination is held.
        a.enqueue(&[0; 1200]);
        assert!(held(&[0; 1200], Rc::clone(&budget)).is_none());
        assert_eq!(a.queue.borrow().packets.len(), 2);
        drop(a);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 3000);
    }

    #[test]
    fn per_destination_limits_exclude_the_first_packet() {
        let budget = Rc::new(Cell::new(0));
        let p = held(&vec![0; 60_000], Rc::clone(&budget)).unwrap();
        for _ in 0..20 {
            p.enqueue(&[0; 1000]);
        }
        assert_eq!(p.queue.borrow().packets.len(), 1 + MAX_QUEUED_PACKETS);
        p.enqueue(&[0; 1]);
        assert_eq!(budget.get(), 60_000 + 1000 * MAX_QUEUED_PACKETS);
    }

    #[test]
    fn queued_bytes_stop_exactly_at_the_per_destination_limit() {
        let budget = Rc::new(Cell::new(0));
        let p = held(&[0; 100], Rc::clone(&budget)).unwrap();
        p.enqueue(&[0; MAX_QUEUED_BYTES / 2]);
        p.enqueue(&[0; MAX_QUEUED_BYTES / 2]);
        assert_eq!(p.queue.borrow().packets.len(), 3);
        p.enqueue(&[0; 1]);
        assert_eq!(p.queue.borrow().packets.len(), 3);
        assert_eq!(budget.get(), 100 + MAX_QUEUED_BYTES);
    }

    #[test]
    fn the_server_wide_budget_fills_exactly() {
        let budget = Rc::new(Cell::new(MAX_QUEUED_TOTAL - 1000));
        let p = held(&[0; 500], Rc::clone(&budget)).unwrap();
        p.enqueue(&[0; 499]);
        assert!(held(&[0; 1], Rc::clone(&budget)).is_some());
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL - 1);
        p.enqueue(&[0; 1]);
        assert_eq!(budget.get(), MAX_QUEUED_TOTAL);
        p.enqueue(&[0; 1]);
        assert!(held(&[0; 1], Rc::clone(&budget)).is_none());
        assert_eq!(p.queue.borrow().packets.len(), 3);
    }

    #[test]
    fn the_latest_destinations_are_remembered() {
        let ip = |port| Target::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let addr = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let route = |port| {
            Some(Route {
                addr: SocketAddr::from(([192, 0, 2, 1], port)),
                timeout: Duration::from_secs(60),
            })
        };
        let of = |target, route: Option<Route>| Memo {
            target,
            route,
            until: None,
            failure: route.is_none().then_some(Unreachable::NoRoute),
        };
        let outcome = |port, route| of(ip(port), route);
        let now = Instant::now();
        let mut memo = Vec::new();
        let most = u16::try_from(MEMO_TARGETS).unwrap();
        let ports = 1..=most + 1;
        for port in ports.clone() {
            remember(&mut memo, outcome(port, route(port)), now);
        }
        assert_eq!(memo.len(), MEMO_TARGETS);
        // The oldest is forgotten; the rest answer with their own route.
        assert!(recall(&mut memo, &addr(1), now).is_none());
        for port in ports.skip(1) {
            let got = recall(&mut memo, &addr(port), now).unwrap().route.unwrap();
            assert_eq!(got.addr.port(), port);
        }
        // Failures and addresses do not push out each other.
        for port in 100..=100 + most {
            remember(&mut memo, outcome(port, None), now);
        }
        assert_eq!(memo.len(), 2 * MEMO_TARGETS);
        assert!(recall(&mut memo, &addr(100), now).is_none());
        // The one longest unused is forgotten, not the oldest.
        assert!(recall(&mut memo, &addr(2), now).is_some());
        remember(&mut memo, outcome(20, route(20)), now);
        assert_eq!(memo.len(), 2 * MEMO_TARGETS);
        assert!(recall(&mut memo, &addr(3), now).is_none());
        assert!(recall(&mut memo, &addr(2), now).is_some());
        assert_eq!(recall(&mut memo, &addr(101), now).unwrap().route, None);
        // Nor do those of domains and of IP destinations.
        let name = |port| Target::Domain("example.com".into(), port);
        for (port, route) in [(1, route(1)), (2, None)] {
            let (memo, taken) = remember(&mut memo, of(name(port), route), now);
            assert_eq!((&memo.target, taken), (&name(port), route));
        }
        assert_eq!(memo.len(), 2 * MEMO_TARGETS + 2);
        // A failure that has an address by now makes way for it.
        remember(&mut memo, outcome(101, route(101)), now);
        assert_eq!(
            recall(&mut memo, &addr(101), now).unwrap().route,
            route(101)
        );
        assert_eq!(memo.iter().filter(|m| m.target == ip(101)).count(), 1);
    }

    #[test]
    fn an_outcome_with_an_end_holds_until_then() {
        let until = Instant::now() + RETRY_AFTER;
        let mut memo = [Memo {
            target: Target::Domain("example.com".into(), 53),
            route: None,
            until: Some(until),
            failure: Some(Unreachable::NoRoute),
        }];
        let name = Address::Domain("example.com", 53);
        assert!(recall(&mut memo, &name, until - Duration::from_millis(1)).is_some());
        assert!(recall(&mut memo, &name, until).is_none());
        // It is still known to have failed.
        assert!(has_failed(&memo, "example.com", 53));
        assert!(!has_failed(&memo, "example.com", 54));
    }

    #[test]
    fn the_same_failure_again_only_holds_for_longer() {
        let now = Instant::now();
        let later = now + RETRY_AFTER;
        let memo = |port| Memo {
            target: Target::Domain("example.com".into(), port),
            route: None,
            until: Some(now),
            failure: Some(Unreachable::NoRoute),
        };
        let mut memo = [memo(53), memo(54)];
        let unroutable = || {
            Err(Passed {
                unroutable: true,
                ..Passed::default()
            })
        };
        let mut again = |port, routed| {
            let target = Address::Domain("example.com", port);
            fails_as_before(&mut memo, &target, &routed, now)
        };
        assert!(!again(54, Ok(to("192.0.2.1:54"))));
        assert!(!again(54, Err(Passed::default())));
        assert!(!again(55, unroutable()));
        assert!(again(54, unroutable()));
        let until = memo.map(|m| (m.target, m.until));
        assert_eq!(
            until,
            [(54, later), (53, now)]
                .map(|(port, until)| (Target::Domain("example.com".into(), port), Some(until)))
        );
    }

    fn lost() -> io::Result<()> {
        Err(io::ErrorKind::NetworkUnreachable.into())
    }

    fn to(addr: &str) -> Route {
        Route {
            addr: addr.parse().unwrap(),
            timeout: RETRY_AFTER,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_is_routed_again() {
        let name = || Target::Domain("example.com".into(), 53);
        let ip = || Target::Ip("10.0.0.1:53".parse().unwrap());
        let route = Route {
            addr: "192.0.2.1:53".parse().unwrap(),
            timeout: RETRY_AFTER,
        };
        let absent = || {
            let mut passed = Passed::default();
            passed.lookup_failed(LookupError::NotFound);
            Err(passed)
        };
        let forbidden = || {
            Err(Passed {
                forbidden: true,
                ..Passed::default()
            })
        };
        let now = Instant::now();
        for (target, routed, until) in [
            (name(), Ok(route), None),
            (name(), absent(), Some(now + RETRY_AFTER)),
            (name(), forbidden(), Some(now + RETRY_AFTER)),
            (ip(), Ok(route), None),
            (ip(), forbidden(), Some(now + RETRY_AFTER)),
        ] {
            let memo = Memo::new(target, &routed);
            assert_eq!(memo.until, until, "{}", memo.target);
            assert_eq!(memo.failure, routed.err().map(|passed| passed.why()));
        }
    }

    #[test]
    fn a_domain_whose_address_stays_without_a_route_is_given_up() {
        let now = Instant::now();
        let later = now + RETRY_AFTER;
        let outcome = |target| Memo {
            target,
            route: Some(to("192.0.2.1:53")),
            until: None,
            failure: None,
        };
        let mut memo = outcome(Target::Domain("example.com".into(), 53));
        assert!(!memo.is_given_up(lost(), now));
        assert!(!memo.is_given_up(lost(), now + RETRY_AFTER / 2));
        assert!(memo.is_given_up(lost(), later));
        // The route came back in between, if only for one datagram.
        assert!(!memo.is_given_up(Ok(()), later));
        assert!(!memo.is_given_up(lost(), later));
        let later = later + RETRY_AFTER;
        assert!(memo.is_given_up(lost(), later));
        // No socket to send from says nothing of the route; a full send buffer
        // comes after finding one.
        memo.route = Some(to("127.0.0.1:53"));
        assert!(!memo.is_given_up(Err(io::Error::from_raw_os_error(24)), later));
        assert!(memo.is_given_up(lost(), later));
        assert!(!memo.is_given_up(Err(io::ErrorKind::WouldBlock.into()), later));
        assert!(!memo.is_given_up(lost(), later));
        // An address is all there is.
        let mut ip = outcome(Target::Ip("192.0.2.1:53".parse().unwrap()));
        assert!(!ip.is_given_up(lost(), now));
        assert!(!ip.is_given_up(lost(), later));
    }

    #[test]
    fn an_error_that_says_little_has_the_route_checked() {
        let lost = |addr: &str| {
            use io::ErrorKind::{AddrNotAvailable, NetworkUnreachable};
            [NetworkUnreachable, AddrNotAvailable]
                .map(|kind| lost_route(&kind.into(), addr.parse().unwrap()))
        };
        assert_eq!(lost("127.0.0.1:9"), [true, false]);
        // Without IPv6 there is no asking about its routes.
        if host_is_dual_stack() {
            assert_eq!(lost("[fe80::1]:9"), [true, true]);
        }
    }

    #[test]
    fn a_domain_keeps_its_address_unless_another_is_found_in_time() {
        let now = Instant::now();
        let (later, last) = (now + RETRY_AFTER, now + 2 * RETRY_AFTER);
        let (first, other) = (Some(to("192.0.2.1:53")), Some(to("192.0.2.2:53")));
        let outcome = |route: Option<Route>, until| Memo {
            target: Target::Domain("example.com".into(), 53),
            route,
            until,
            failure: route.is_none().then_some(Unreachable::NoRoute),
        };
        let name = Address::Domain("example.com", 53);
        let given_up = || {
            let mut memo = vec![outcome(first, None)];
            assert!(!memo[0].is_given_up(lost(), now));
            assert!(memo[0].is_given_up(lost(), later));
            assert!(!has_failed(&memo, "example.com", 53));
            let addr = first.map(|route| route.addr);
            assert_eq!(address_of(&memo, "example.com", 53), addr);
            assert_eq!(address_of(&memo, "example.com", 54), None);
            memo
        };

        // Another address takes over.
        let mut memo = given_up();
        let (new, taken) = remember(&mut memo, outcome(other, None), later);
        assert_eq!((new.route, taken), (other, other));
        assert_eq!(memo.len(), 1);

        // Nothing was found: the address stays, up for another lookup once the
        // failure would be, as a name that fails until it works again.
        let mut memo = given_up();
        let (kept, taken) = remember(&mut memo, outcome(None, Some(last)), later);
        assert_eq!((kept.route, taken), (first, None));
        assert!(has_failed(&memo, "example.com", 53));
        let kept = recall(&mut memo, &name, later).unwrap();
        assert!(!kept.is_given_up(lost(), later));
        assert!(kept.is_given_up(lost(), last));
        assert!(!kept.is_given_up(Ok(()), last));
        assert!(!has_failed(&memo, "example.com", 53));

        // It worked again before the lookup ended, whatever that found, and
        // even if it has failed since.
        for found in [outcome(other, None), outcome(None, Some(last))] {
            let mut memo = given_up();
            assert!(!memo[0].is_given_up(Ok(()), later));
            let (kept, taken) = remember(&mut memo, found, later);
            assert_eq!((kept.route, kept.until, taken), (first, None, None));
            assert_eq!(kept.failure, None);
        }
        let mut memo = given_up();
        assert!(!memo[0].is_given_up(Ok(()), later));
        assert!(!memo[0].is_given_up(lost(), later));
        let (kept, _) = remember(&mut memo, outcome(other, None), later);
        assert_eq!(kept.route, first);
    }

    #[test]
    fn a_memo_matches_only_its_destination() {
        let ip = Target::Ip("192.0.2.1:53".parse().unwrap());
        assert!(is_for(
            &ip,
            &Address::Ip("[::ffff:192.0.2.1]:53".parse().unwrap())
        ));
        assert!(!is_for(&ip, &Address::Ip("192.0.2.1:54".parse().unwrap())));
        assert!(!is_for(&ip, &Address::Domain("192.0.2.1", 53)));
        let domain = Target::Domain("example.com".into(), 53);
        assert!(is_for(&domain, &Address::Domain("example.com", 53)));
        assert!(!is_for(&domain, &Address::Domain("example.com", 54)));
        assert!(!is_for(&domain, &Address::Domain("example.org", 53)));
        assert!(!is_for(
            &domain,
            &Address::Ip("192.0.2.1:53".parse().unwrap())
        ));
    }
}
