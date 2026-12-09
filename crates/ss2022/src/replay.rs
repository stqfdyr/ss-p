//! Replay protection: the TCP salt pool and the UDP packet ID window.

use std::collections::HashSet;

use crate::{ProtocolError, Salt};

/// How long a salt stays in one generation of the pool.
const GENERATION_SECS: u64 = 60;

/// Salts of authenticated requests, kept at least 60 seconds (SIP022 3.1.5).
///
/// Two generations rotate every 60 seconds, so each salt lives 60 to 120
/// seconds. Lookups are exact: no false positives, unlike a Bloom filter.
/// Only salts whose fixed header authenticated may be inserted, so the pool
/// cannot be filled without the PSK.
///
/// `now` is the wall clock the timestamp check reads. A salt is dropped only
/// once that clock has read more than 60 seconds past the salt's arrival, and a
/// replay passes the timestamp check only within 60 seconds of the original's
/// arrival, so a clock that never steps back lets no replay through. A
/// backward step only delays rotation. A forward jump followed by a step back
/// can make a dropped salt's request acceptable again; no bounded pool avoids
/// that without refusing service after the step. A monotonic clock would be
/// worse: any backward step would release salts whose requests are still
/// acceptable.
#[derive(Debug)]
pub struct SaltPool {
    current: HashSet<Salt>,
    previous: HashSet<Salt>,
    generation_start: u64,
    capacity: usize,
}

impl SaltPool {
    /// `capacity` bounds the entries of both generations together.
    #[must_use]
    pub fn new(capacity: usize, now: u64) -> Self {
        Self {
            current: HashSet::new(),
            previous: HashSet::new(),
            generation_start: now,
            capacity,
        }
    }

    /// Records `salt` unless it was seen in the last 60 seconds.
    ///
    /// # Errors
    /// [`ProtocolError::Replay`] for a repeated salt; [`ProtocolError::ReplayPoolFull`]
    /// when the pool is at capacity. Callers must reject the request in both cases:
    /// forgetting salts early would let replays through.
    pub fn check_and_insert(&mut self, salt: &Salt, now: u64) -> Result<(), ProtocolError> {
        self.rotate(now);
        if self.previous.contains(salt) {
            return Err(ProtocolError::Replay);
        }
        if self.len() >= self.capacity {
            return Err(if self.current.contains(salt) {
                ProtocolError::Replay
            } else {
                ProtocolError::ReplayPoolFull
            });
        }
        if !self.current.insert(*salt) {
            return Err(ProtocolError::Replay);
        }
        Ok(())
    }

    /// Changes the bound. Below the current size, new salts are refused until
    /// rotation frees room; nothing already held is forgotten early.
    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
    }

    /// Entries currently held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.current.len() + self.previous.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn rotate(&mut self, now: u64) {
        let age = now.saturating_sub(self.generation_start);
        if age < GENERATION_SECS {
            return;
        }
        if age >= 2 * GENERATION_SECS {
            // Everything in both generations is older than 60 seconds.
            self.previous.clear();
            self.current.clear();
            self.previous.shrink_to_fit();
            self.current.shrink_to_fit();
        } else {
            std::mem::swap(&mut self.previous, &mut self.current);
            self.current.clear();
            // Release oversized buckets left behind by a past traffic spike
            // while keeping steady-state capacity warm across rotations.
            if self.current.capacity() > self.previous.len().saturating_mul(4).max(64) {
                self.current.shrink_to_fit();
            }
        }
        self.generation_start = now;
    }
}

const BLOCK_BITS_LOG: u32 = 6;
const BLOCK_BITS: u64 = 1 << BLOCK_BITS_LOG;
const RING_BLOCKS: usize = 128;
const BLOCK_MASK: u64 = RING_BLOCKS as u64 - 1;
const BIT_MASK: u64 = BLOCK_BITS - 1;

/// Packet IDs accepted behind the highest one seen.
pub const WINDOW_SIZE: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS;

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

    #[test]
    fn salt_pool_rejects_repeats() {
        let mut pool = SaltPool::new(100, 1000);
        assert_eq!(pool.check_and_insert(&salt(1), 1000), Ok(()));
        assert_eq!(
            pool.check_and_insert(&salt(1), 1001),
            Err(ProtocolError::Replay)
        );
        assert_eq!(pool.check_and_insert(&salt(2), 1001), Ok(()));
    }

    #[test]
    fn salts_live_at_least_sixty_seconds() {
        let mut pool = SaltPool::new(100, 0);
        pool.check_and_insert(&salt(1), 59).unwrap();
        // Rotation at 60 moves it to the previous generation; it is still held at 118.
        pool.check_and_insert(&salt(2), 60).unwrap();
        assert_eq!(
            pool.check_and_insert(&salt(1), 118),
            Err(ProtocolError::Replay)
        );
        // Rotation at 120 drops the generation that held it (inserted at 59).
        pool.check_and_insert(&salt(3), 120).unwrap();
        assert_eq!(pool.check_and_insert(&salt(1), 120), Ok(()));
    }

    #[test]
    fn long_idle_clears_everything() {
        let mut pool = SaltPool::new(100, 0);
        pool.check_and_insert(&salt(1), 0).unwrap();
        pool.check_and_insert(&salt(2), 30).unwrap();
        pool.check_and_insert(&salt(3), 200).unwrap();
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn clock_going_backwards_keeps_salts() {
        let mut pool = SaltPool::new(100, 1000);
        pool.check_and_insert(&salt(1), 1000).unwrap();
        assert_eq!(
            pool.check_and_insert(&salt(1), 900),
            Err(ProtocolError::Replay)
        );
    }

    #[test]
    fn full_pool_refuses_new_salts() {
        let mut pool = SaltPool::new(2, 0);
        pool.check_and_insert(&salt(1), 0).unwrap();
        pool.check_and_insert(&salt(2), 0).unwrap();
        assert_eq!(
            pool.check_and_insert(&salt(3), 0),
            Err(ProtocolError::ReplayPoolFull)
        );
        assert_eq!(
            pool.check_and_insert(&salt(1), 0),
            Err(ProtocolError::Replay)
        );
    }

    #[test]
    fn capacity_changes_take_effect_without_forgetting() {
        let mut pool = SaltPool::new(1, 0);
        assert!(pool.is_empty());
        pool.check_and_insert(&salt(1), 0).unwrap();
        assert!(!pool.is_empty());
        assert_eq!(
            pool.check_and_insert(&salt(2), 0),
            Err(ProtocolError::ReplayPoolFull)
        );
        pool.set_capacity(2);
        pool.check_and_insert(&salt(2), 0).unwrap();
        pool.set_capacity(1);
        assert_eq!(pool.len(), 2);
        assert_eq!(
            pool.check_and_insert(&salt(1), 0),
            Err(ProtocolError::Replay)
        );
        assert_eq!(
            pool.check_and_insert(&salt(3), 0),
            Err(ProtocolError::ReplayPoolFull)
        );
    }

    #[test]
    fn rotation_reuses_steady_capacity_and_shrinks_after_spike_or_idle() {
        let make = |i: u16| {
            let mut bytes = [0u8; 16];
            bytes[..2].copy_from_slice(&i.to_le_bytes());
            Salt::new(&bytes)
        };
        let mut pool = SaltPool::new(10_000, 0);
        // Generation 0: 100 salts.
        for i in 0..100 {
            pool.check_and_insert(&make(i), 0).unwrap();
        }
        // Generation 1: another 100 salts so both tables hold steady-state capacity.
        for i in 100..200 {
            pool.check_and_insert(&make(i), 60).unwrap();
        }
        let steady_cap = pool.previous.capacity();
        assert!(steady_cap >= 100);
        // Generation 2: swaps and reuses `previous`'s allocation without shrinking.
        pool.check_and_insert(&make(200), 120).unwrap();
        assert_eq!(pool.current.capacity(), steady_cap);

        // Spike in generation 3 (1000 salts), then quiet generation 4 (1 salt),
        // then generation 5 shrinks the old spike table back down.
        for i in 1000..2000 {
            pool.check_and_insert(&make(i), 180).unwrap();
        }
        let spike_cap = pool.current.capacity();
        assert!(spike_cap >= 1000);
        pool.check_and_insert(&make(2001), 240).unwrap();
        pool.check_and_insert(&make(2002), 300).unwrap();
        assert!(pool.current.capacity() < spike_cap);

        // Two-generation idle clears and shrinks both tables.
        for i in 2100..2200 {
            pool.check_and_insert(&make(i), 300).unwrap();
        }
        let pre_idle_cap = pool.current.capacity();
        assert!(pre_idle_cap >= 100);
        pool.check_and_insert(&make(2200), 500).unwrap();
        assert_eq!(pool.previous.capacity(), 0);
        assert!(pool.current.capacity() < pre_idle_cap);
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
