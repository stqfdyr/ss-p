//! Replay protection: the TCP salt pool and the UDP packet ID window.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{ProtocolError, Salt};

/// How long a salt stays, by either clock. SIP022 3.1.5 asks for 60 seconds;
/// timestamps and the wall clock are in whole seconds, which takes one more.
const RETENTION: Duration = Duration::from_secs(61);

/// Salts of authenticated requests, kept at least 60 seconds (SIP022 3.1.5).
///
/// Lookups are exact: no false positives, unlike a Bloom filter. Only salts
/// whose fixed header authenticated may be inserted, so the pool cannot be
/// filled without the PSK.
///
/// A salt is dropped once both the wall clock, which the timestamp check reads,
/// and the monotonic one have moved [`RETENTION`] past its arrival. The first
/// keeps it through a step back, for as long as its request is acceptable; the
/// second through a clock that runs ahead for a while and is set right. A
/// replay then takes a wall clock set back after that, to within 60 seconds of
/// what it read at the arrival.
#[derive(Debug)]
pub struct SaltPool {
    salts: HashMap<Salt, Arrival>,
    /// When the expired were last dropped.
    swept: Instant,
    capacity: usize,
}

/// When a salt came in, by both clocks.
#[derive(Clone, Copy, Debug)]
struct Arrival {
    unix: u64,
    at: Instant,
}

impl Arrival {
    fn expired(self, unix: u64, now: Instant) -> bool {
        unix.saturating_sub(self.unix) >= RETENTION.as_secs()
            && now.duration_since(self.at) >= RETENTION
    }
}

impl SaltPool {
    #[must_use]
    pub fn new(capacity: usize, now: Instant) -> Self {
        Self {
            salts: HashMap::new(),
            swept: now,
            capacity,
        }
    }

    /// Records `salt` unless the pool holds it. `unix` is the wall clock's
    /// reading that the timestamp check used, and `now` was read after it: a
    /// salt must not seem older than its request.
    ///
    /// # Errors
    /// [`ProtocolError::Replay`] for a repeated salt; [`ProtocolError::ReplayPoolFull`]
    /// when the pool is at capacity. Callers must reject the request in both cases:
    /// forgetting salts early would let replays through.
    pub fn check_and_insert(
        &mut self,
        salt: &Salt,
        unix: u64,
        now: Instant,
    ) -> Result<(), ProtocolError> {
        self.sweep(unix, now);
        if self.salts.contains_key(salt) {
            return Err(ProtocolError::Replay);
        }
        if self.salts.len() >= self.capacity {
            return Err(ProtocolError::ReplayPoolFull);
        }
        self.salts.insert(*salt, Arrival { unix, at: now });
        Ok(())
    }

    /// Changes the bound. Below the current size, new salts are refused until
    /// enough have expired; nothing already held is forgotten early.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Entries currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.salts.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.salts.is_empty()
    }

    /// Drops the expired, going through all of them once per [`RETENTION`].
    fn sweep(&mut self, unix: u64, now: Instant) {
        if now.duration_since(self.swept) < RETENTION {
            return;
        }
        self.salts.retain(|_, arrival| !arrival.expired(unix, now));
        self.salts.shrink_to_fit();
        self.swept = now;
    }
}

const BLOCK_BITS_LOG: u32 = 6;
const BLOCK_BITS: u64 = 1 << BLOCK_BITS_LOG;
const RING_BLOCKS: usize = 128;
const BLOCK_MASK: u64 = RING_BLOCKS as u64 - 1;
const BIT_MASK: u64 = BLOCK_BITS - 1;

/// Packet IDs accepted behind the highest one seen.
pub(crate) const WINDOW_SIZE: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS;

/// Sliding window over packet IDs, as in `WireGuard` (SIP022 3.2.4).
///
/// The spec lets the state change only after the whole packet validated, so
/// recording ([`Self::commit`]) is separate from the cheap pre-check
/// ([`Self::check`]) that spares decrypting obvious replays.
#[derive(Clone)]
pub struct PacketWindow {
    last: u64,
    ring: [u64; RING_BLOCKS],
}

impl Default for PacketWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PacketWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketWindow")
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl PacketWindow {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last: 0,
            ring: [0; RING_BLOCKS],
        }
    }

    /// A window that has seen exactly `id`: the first packet of a new session.
    #[must_use]
    pub fn starting_at(id: u64) -> Self {
        let mut window = Self::new();
        window.last = id;
        let (block, bit) = Self::position(id);
        window.ring[block] = 1 << bit;
        window
    }

    /// Whether `id` is new and not too far behind.
    #[must_use]
    pub fn check(&self, id: u64) -> bool {
        if id > self.last {
            return true;
        }
        if self.last - id > WINDOW_SIZE {
            return false;
        }
        let (block, bit) = Self::position(id);
        self.ring[block] >> bit & 1 == 0
    }

    /// Records `id` once its packet validated; returns whether it was new.
    ///
    /// Checks again, as wireguard-go's `ValidateCounter` does, so a duplicate
    /// is refused even when the caller's earlier [`Self::check`] is stale.
    #[must_use]
    pub fn commit(&mut self, id: u64) -> bool {
        if !self.check(id) {
            return false;
        }
        if id > self.last {
            let current = self.last >> BLOCK_BITS_LOG;
            let target = id >> BLOCK_BITS_LOG;
            let advance = (target - current).min(RING_BLOCKS as u64);
            for step in 1..=advance {
                self.ring[((current + step) & BLOCK_MASK) as usize] = 0;
            }
            self.last = id;
        }
        let (block, bit) = Self::position(id);
        self.ring[block] |= 1 << bit;
        true
    }

    const fn position(id: u64) -> (usize, u64) {
        (
            ((id >> BLOCK_BITS_LOG) & BLOCK_MASK) as usize,
            id & BIT_MASK,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn salt(n: u8) -> Salt {
        Salt::new(&[n; 16])
    }

    /// A pool, and when it was made.
    struct Clocked {
        pool: SaltPool,
        start: Instant,
    }

    impl Clocked {
        fn new(capacity: usize) -> Self {
            let start = Instant::now();
            Self {
                pool: SaltPool::new(capacity, start),
                start,
            }
        }

        /// Salt `n` comes in when the wall clock reads `unix` seconds, and
        /// `millis` have really passed.
        fn add(&mut self, n: u8, unix: u64, millis: u64) -> Result<(), ProtocolError> {
            let now = self.start + Duration::from_millis(millis);
            self.pool.check_and_insert(&salt(n), unix, now)
        }
    }

    const REPLAY: Result<(), ProtocolError> = Err(ProtocolError::Replay);
    const FULL: Result<(), ProtocolError> = Err(ProtocolError::ReplayPoolFull);

    #[test]
    fn salts_live_sixty_one_seconds() {
        let mut pool = Clocked::new(100);
        assert_eq!(pool.add(1, 1000, 0), Ok(()));
        assert_eq!(pool.add(1, 1001, 1_000), REPLAY);
        assert_eq!(pool.add(2, 1001, 1_000), Ok(()));
        // The last a request 30 seconds ahead is acceptable.
        assert_eq!(pool.add(1, 1060, 60_999), REPLAY);
        assert_eq!(pool.add(1, 1061, 61_000), Ok(()));
        assert_eq!(pool.add(2, 1061, 61_999), REPLAY);
    }

    #[test]
    fn expired_salts_make_room_once_a_minute() {
        let mut pool = Clocked::new(100);
        for n in 0..3 {
            pool.add(n, 20 * u64::from(n), 20_000 * u64::from(n))
                .unwrap();
        }
        pool.add(3, 61, 61_000).unwrap();
        assert_eq!(pool.pool.len(), 3);
        // All of them have, and the next look is due at 122.
        pool.add(4, 121, 121_999).unwrap();
        assert_eq!(pool.pool.len(), 4);
        pool.add(5, 122, 122_000).unwrap();
        assert_eq!(pool.pool.len(), 2);
        pool.add(6, 500, 500_000).unwrap();
        assert_eq!(pool.pool.len(), 1);
    }

    #[test]
    fn a_step_back_keeps_salts() {
        let mut pool = Clocked::new(100);
        pool.add(1, 1000, 0).unwrap();
        assert_eq!(pool.add(1, 1000, 90_000), REPLAY);
        // It holds up no others.
        pool.add(2, 910, 90_000).unwrap();
        pool.add(3, 975, 155_000).unwrap();
        assert_eq!(pool.pool.len(), 2);
        assert_eq!(pool.add(1, 1060, 240_000), REPLAY);
    }

    #[test]
    fn a_clock_set_right_again_keeps_salts() {
        let mut pool = Clocked::new(100);
        pool.add(1, 1050, 50_000).unwrap();
        // An hour ahead when the expired are dropped.
        pool.add(2, 4661, 61_000).unwrap();
        assert_eq!(pool.add(1, 1080, 80_000), REPLAY);
        // One that came in meanwhile waits for the hour to pass.
        assert_eq!(pool.add(2, 1130, 130_000), REPLAY);
        assert_eq!(pool.add(2, 4691, 3_691_000), REPLAY);
        assert_eq!(pool.add(2, 4760, 3_760_000), Ok(()));
    }

    #[test]
    fn full_pool_refuses_new_salts() {
        let mut pool = Clocked::new(2);
        pool.add(1, 0, 0).unwrap();
        pool.add(2, 0, 0).unwrap();
        assert_eq!(pool.add(3, 0, 0), FULL);
        assert_eq!(pool.add(1, 0, 0), REPLAY);
    }

    #[test]
    fn capacity_changes_take_effect_without_forgetting() {
        let mut pool = Clocked::new(1);
        assert!(pool.pool.is_empty());
        pool.add(1, 0, 0).unwrap();
        assert!(!pool.pool.is_empty());
        assert_eq!(pool.add(2, 0, 0), FULL);
        pool.pool.set_capacity(2);
        pool.add(2, 0, 0).unwrap();
        pool.pool.set_capacity(1);
        assert_eq!(pool.pool.len(), 2);
        assert_eq!(pool.add(1, 0, 0), REPLAY);
        assert_eq!(pool.add(3, 0, 0), FULL);
    }

    /// The server's sequence: pre-check, then record; both must agree.
    fn accept(window: &mut PacketWindow, id: u64) -> bool {
        let fresh = window.check(id);
        assert_eq!(
            window.clone().commit(id),
            fresh,
            "check and commit disagree on {id}"
        );
        fresh && window.commit(id)
    }

    /// The sequence from wireguard-go's `replay_test.go`, whose window is 8128.
    #[test]
    fn wireguard_vectors() {
        const LIMIT: u64 = 8128 + 1;
        let mut w = PacketWindow::new();
        let cases: &[(u64, bool)] = &[
            (0, true),
            (1, true),
            (1, false),
            (9, true),
            (8, true),
            (7, true),
            (7, false),
            (LIMIT, true),
            (LIMIT - 1, true),
            (LIMIT - 1, false),
            (LIMIT - 2, true),
            (2, true),
            (2, false),
            (LIMIT + 16, true),
            (3, false),
            (LIMIT + 16, false),
            (LIMIT * 4, true),
            (LIMIT * 4 - (LIMIT - 1), true),
            (10, false),
            (LIMIT * 4 - LIMIT, false),
            (LIMIT * 4 - (LIMIT + 1), false),
            (LIMIT * 4 - (LIMIT - 2), true),
            (LIMIT * 4 + 1 - LIMIT, false),
            (0, false),
        ];
        for (i, &(id, expected)) in cases.iter().enumerate() {
            assert_eq!(accept(&mut w, id), expected, "case {} id {id}", i + 1);
        }
    }

    #[test]
    fn whole_window_forward_then_zero() {
        let mut w = PacketWindow::new();
        for id in 1..=WINDOW_SIZE {
            assert!(accept(&mut w, id));
        }
        assert!(accept(&mut w, 0));
        assert!(!accept(&mut w, 0));
    }

    #[test]
    fn whole_window_backward() {
        let mut w = PacketWindow::new();
        for id in (2..=WINDOW_SIZE + 2).rev() {
            assert!(accept(&mut w, id), "{id}");
        }
        assert!(!accept(&mut w, 0));
    }

    /// Moving forward clears only the blocks it skips: IDs already seen inside
    /// the window stay rejected.
    #[test]
    fn moving_forward_keeps_seen_ids() {
        let mut w = PacketWindow::new();
        for id in (0..300).step_by(2) {
            assert!(accept(&mut w, id));
        }
        for last in [301, 1000, 5000, WINDOW_SIZE] {
            assert!(accept(&mut w, last));
            for id in (0..300).step_by(2) {
                assert!(!accept(&mut w, id), "{id} accepted again after {last}");
            }
            for id in (1..300).step_by(2) {
                assert!(w.check(id), "{id} never seen, refused after {last}");
            }
        }
    }

    #[test]
    fn starting_at_has_seen_exactly_one_id() {
        for id in [0, 7, 64, 9000, u64::MAX] {
            let mut w = PacketWindow::starting_at(id);
            assert!(!accept(&mut w, id));
            if id > 0 {
                assert!(accept(&mut w, id - 1));
            }
            if id < u64::MAX {
                assert!(accept(&mut w, id + 1));
            }
        }
    }

    #[test]
    fn debug_shows_only_the_highest_id() {
        let w = PacketWindow::starting_at(42);
        assert_eq!(format!("{w:?}"), "PacketWindow { last: 42, .. }");
    }

    #[test]
    fn check_does_not_change_state() {
        let mut w = PacketWindow::new();
        assert!(w.check(5));
        assert!(w.check(5));
        assert!(w.commit(5));
        assert!(!w.check(5));
        assert!(!w.commit(5));
    }

    #[test]
    fn jump_far_ahead_clears_ring() {
        let mut w = PacketWindow::new();
        assert!(accept(&mut w, 3));
        assert!(accept(&mut w, u64::MAX - 1));
        assert!(!accept(&mut w, 3));
        assert!(accept(&mut w, u64::MAX - 2));
        assert!(accept(&mut w, u64::MAX));
        assert!(!accept(&mut w, u64::MAX));
    }
}
