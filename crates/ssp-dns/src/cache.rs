//! Answers by name and family, with TTL bounds, negative entries and a
//! window in which an expired positive answer is still served while the
//! caller refreshes it.

use std::{
    cmp::Ordering,
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Answer, Family};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheConfig {
    /// TTLs below this are raised, so a zero TTL still caches.
    pub min_ttl: Duration,
    /// TTLs above this are lowered.
    pub max_ttl: Duration,
    /// Lifetime of a negative answer without an SOA; one with an SOA is
    /// bounded by `min_ttl` and this value too.
    pub negative_ttl: Duration,
    /// How long past expiry a positive answer is still served.
    pub stale: Duration,
    /// Entries per family.
    pub capacity: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            min_ttl: Duration::from_secs(10),
            max_ttl: Duration::from_hours(1),
            negative_ttl: Duration::from_secs(30),
            stale: Duration::from_hours(1),
            capacity: 4096,
        }
    }
}

/// What the cache holds; no addresses is a negative answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Fresh(Arc<[IpAddr]>),
    /// Expired but inside the stale window: refresh it, and use it if that
    /// is slow or fails. Never negative.
    Stale(Arc<[IpAddr]>),
    Miss,
}

#[derive(Debug)]
struct Entry {
    addrs: Arc<[IpAddr]>,
    expires: Instant,
}

impl Entry {
    /// Whether a lookup may still return it, fresh or stale.
    fn is_usable(&self, now: Instant, stale: Duration) -> bool {
        now < self.expires || (!self.addrs.is_empty() && now < self.expires + stale)
    }
}

type Entries = HashMap<Box<str>, Entry>;

#[derive(Debug)]
pub struct Cache {
    config: CacheConfig,
    v4: Entries,
    v6: Entries,
}

impl Cache {
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        Self {
            config,
            v4: Entries::new(),
            v6: Entries::new(),
        }
    }

    /// `name` must already be lowercase without a trailing dot.
    #[must_use]
    pub fn lookup(&self, name: &str, family: Family, now: Instant) -> Lookup {
        let entries = match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        };
        match entries.get(name) {
            Some(e) if now < e.expires => Lookup::Fresh(Arc::clone(&e.addrs)),
            Some(e) if e.is_usable(now, self.config.stale) => Lookup::Stale(Arc::clone(&e.addrs)),
            _ => Lookup::Miss,
        }
    }

    /// Stores `answer` and returns its addresses, none for a negative one.
    pub fn insert(
        &mut self,
        name: &str,
        family: Family,
        answer: &Answer,
        now: Instant,
    ) -> Arc<[IpAddr]> {
        let c = self.config;
        let seconds = |ttl: u32| Duration::from_secs(u64::from(ttl));
        let (addrs, ttl): (Arc<[IpAddr]>, Duration) = match answer {
            Answer::Addresses { addrs, ttl } => (
                addrs.as_slice().into(),
                seconds(*ttl).max(c.min_ttl).min(c.max_ttl),
            ),
            Answer::Negative { ttl } => (
                Arc::from([]),
                ttl.map_or(c.negative_ttl, seconds)
                    .max(c.min_ttl)
                    .min(c.negative_ttl),
            ),
        };
        let entries = match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        };
        let capacity = c.capacity.max(1);
        if entries.len() >= capacity && !entries.contains_key(name) {
            evict(entries, now, c.stale, capacity);
        }
        let entry = Entry {
            addrs: Arc::clone(&addrs),
            expires: now + ttl,
        };
        entries.insert(name.into(), entry);
        addrs
    }

    /// Forgets every answer; returns how many there were, unusable ones not
    /// yet evicted included.
    pub fn clear(&mut self) -> usize {
        let answers = self.v4.len() + self.v6.len();
        self.v4.clear();
        self.v6.clear();
        answers
    }
}

/// Makes room in a full map: drops unusable entries, and if that leaves more
/// than `keep` (an eighth below capacity, at least one below), the entries
/// closest to expiry down to `keep`. So it runs at most once per capacity / 8
/// inserts, and the linear selection amortizes.
fn evict(entries: &mut Entries, now: Instant, stale: Duration, capacity: usize) {
    let keep = capacity - (capacity / 8).max(1);
    entries.retain(|_, e| e.is_usable(now, stale));
    let Some(drop) = entries.len().checked_sub(keep).filter(|&n| n > 0) else {
        return;
    };
    let mut expiries: Vec<Instant> = entries.values().map(|e| e.expires).collect();
    let (_, &mut threshold, _) = expiries.select_nth_unstable(drop - 1);
    // All entries expiring before the threshold go, and as many expiring at
    // it as make up the count.
    let mut ties = drop - expiries.iter().filter(|&&t| t < threshold).count();
    entries.retain(|_, e| match e.expires.cmp(&threshold) {
        Ordering::Less => false,
        Ordering::Equal if ties > 0 => {
            ties -= 1;
            false
        }
        _ => true,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addrs(ttl: u32) -> Answer {
        Answer::Addresses {
            addrs: vec!["192.0.2.1".parse().unwrap()],
            ttl,
        }
    }

    fn negative(ttl: Option<u32>) -> Answer {
        Answer::Negative { ttl }
    }

    fn len(cache: &Cache) -> usize {
        cache.v4.len() + cache.v6.len()
    }

    #[test]
    fn ttls_are_bounded() {
        let default = CacheConfig::default();
        let floor_above_negative = CacheConfig {
            min_ttl: Duration::from_mins(1),
            ..default
        };
        for (config, answer, secs) in [
            (default, addrs(0), 10),
            (default, addrs(60), 60),
            (default, addrs(86_400), 3600),
            (default, negative(Some(1)), 10),
            (default, negative(Some(20)), 20),
            (default, negative(Some(86_400)), 30),
            (default, negative(None), 30),
            (floor_above_negative, negative(Some(1)), 30),
        ] {
            let mut cache = Cache::new(config);
            let t0 = Instant::now();
            cache.insert("a.test", Family::V4, &answer, t0);
            let lifetime = cache.v4["a.test"].expires - t0;
            assert_eq!(lifetime, Duration::from_secs(secs), "{answer:?}");
        }
    }

    #[test]
    fn only_positive_answers_are_served_stale() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        let hit = cache.insert("a.test", Family::V4, &addrs(10), t0);
        assert_eq!(hit[..], ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        let none = cache.insert("n.test", Family::V4, &negative(Some(10)), t0);
        assert!(none.is_empty());
        let at = |name, ms| cache.lookup(name, Family::V4, t0 + Duration::from_millis(ms));
        // Expiry and the end of the 5 s stale window are exclusive.
        assert_eq!(at("a.test", 9_999), Lookup::Fresh(hit.clone()));
        assert_eq!(at("a.test", 10_000), Lookup::Stale(hit.clone()));
        assert_eq!(at("a.test", 14_999), Lookup::Stale(hit));
        assert_eq!(at("a.test", 15_000), Lookup::Miss);
        assert_eq!(at("n.test", 9_999), Lookup::Fresh(none));
        assert_eq!(at("n.test", 10_000), Lookup::Miss);
        assert_eq!(cache.lookup("a.test", Family::V6, t0), Lookup::Miss);
    }

    #[test]
    fn clearing_forgets_both_families() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        cache.insert("a.test", Family::V4, &addrs(10), t0);
        cache.insert("b.test", Family::V4, &addrs(10), t0);
        cache.insert("a.test", Family::V6, &negative(None), t0);
        assert_eq!(cache.clear(), 3);
        for family in [Family::V4, Family::V6] {
            assert_eq!(cache.lookup("a.test", family, t0), Lookup::Miss);
        }
        assert_eq!(cache.clear(), 0);
    }

    #[test]
    fn capacity_is_enforced() {
        let mut cache = Cache::new(CacheConfig {
            capacity: 64,
            ..CacheConfig::default()
        });
        let t0 = Instant::now();
        for i in 0..1000u32 {
            cache.insert(&format!("h{i}.test"), Family::V4, &addrs(i), t0);
            assert!(len(&cache) <= 64);
        }
        // The longest-lived entries survive.
        assert!(matches!(
            cache.lookup("h999.test", Family::V4, t0),
            Lookup::Fresh(_)
        ));
    }

    fn exact() -> CacheConfig {
        CacheConfig {
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_hours(1),
            negative_ttl: Duration::from_secs(30),
            stale: Duration::from_secs(5),
            capacity: 16,
        }
    }

    fn present(cache: &Cache, name: &str, now: Instant) -> bool {
        !matches!(cache.lookup(name, Family::V4, now), Lookup::Miss)
    }

    #[test]
    fn eviction_keeps_the_longest_lived() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        for i in 1..=16 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(i), t0);
        }
        // Replacing a cached name never evicts.
        cache.insert("h16", Family::V4, &addrs(100), t0);
        assert_eq!(len(&cache), 16);
        // A new name trims to 14 (16 less an eighth), then is added.
        cache.insert("new", Family::V4, &addrs(50), t0);
        assert_eq!(len(&cache), 15);
        for i in 1..=2 {
            assert!(!present(&cache, &format!("h{i}"), t0), "h{i}");
        }
        for i in 3..=16 {
            assert!(present(&cache, &format!("h{i}"), t0), "h{i}");
        }
        // The other family has its own budget.
        cache.insert("new", Family::V6, &addrs(50), t0);
        assert_eq!(len(&cache), 16);
    }

    #[test]
    fn eviction_drops_unusable_entries_first() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        for i in 0..4 {
            cache.insert(&format!("neg{i}"), Family::V4, &negative(Some(1)), t0);
            cache.insert(&format!("gone{i}"), Family::V4, &addrs(1), t0);
            cache.insert(&format!("stale{i}"), Family::V4, &addrs(2), t0);
            cache.insert(&format!("fresh{i}"), Family::V4, &addrs(100), t0);
        }
        // At t0 + 6 s: negatives expired, "gone" past its stale window,
        // "stale" inside it.
        let now = t0 + Duration::from_secs(6);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(len(&cache), 9);
        for i in 0..4 {
            assert!(present(&cache, &format!("stale{i}"), now));
            assert!(present(&cache, &format!("fresh{i}"), now));
        }
    }

    #[test]
    fn eviction_with_equal_expiries_drops_only_what_it_must() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        for i in 0..16 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(60), t0);
        }
        cache.insert("new", Family::V4, &addrs(60), t0);
        assert_eq!(len(&cache), 15);
        // Capacities under 8 still make room for one.
        let mut small = Cache::new(CacheConfig {
            capacity: 3,
            ..exact()
        });
        for i in 0..10 {
            small.insert(&format!("h{i}"), Family::V4, &addrs(60), t0);
            assert!(len(&small) <= 3);
        }
        assert!(present(&small, "h9", t0));
    }

    #[test]
    fn eviction_boundaries() {
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(10);
        // Unexpired negatives are usable; one expiring right now is not.
        let mut cache = Cache::new(exact());
        for i in 0..8 {
            cache.insert(&format!("neg{i}"), Family::V4, &negative(Some(30)), t0);
            cache.insert(&format!("gone{i}"), Family::V4, &addrs(1), t0);
        }
        cache.insert("gone0", Family::V4, &negative(Some(10)), t0);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(len(&cache), 9);
        assert!(!present(&cache, "gone0", t0));
        // Exactly `keep` usable entries left: nothing more goes.
        let mut cache = Cache::new(exact());
        for i in 0..14 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(100), t0);
        }
        cache.insert("gone0", Family::V4, &addrs(1), t0);
        cache.insert("gone1", Family::V4, &addrs(1), t0);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(len(&cache), 15);
        // One entry before a tie: it goes, and one of the tie.
        let mut cache = Cache::new(exact());
        cache.insert("soon", Family::V4, &addrs(1), t0);
        for i in 0..15 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(60), t0);
        }
        cache.insert("new", Family::V4, &addrs(60), t0);
        assert_eq!(len(&cache), 15);
        assert!(!present(&cache, "soon", t0));
    }
}
