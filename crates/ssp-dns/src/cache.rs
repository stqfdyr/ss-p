//! Answers by name and family, with TTL bounds, negative entries and a
//! window in which expired answers are still served while the caller refreshes
//! them. Negative answers use the stale window only while the other family
//! holds a usable address entry for the same name.

use std::{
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

/// A cached answer; no addresses means a negative answer.
#[derive(Debug, Clone)]
pub struct Entry {
    pub addrs: Arc<[IpAddr]>,
    pub expires: Instant,
}

#[derive(Debug, Clone)]
pub enum Lookup {
    Fresh(Entry),
    /// Expired but inside the stale window: use it and refresh.
    Stale(Entry),
    Miss,
}

#[derive(Debug)]
pub struct Cache {
    config: CacheConfig,
    v4: HashMap<Box<str>, Entry>,
    v6: HashMap<Box<str>, Entry>,
}

impl Cache {
    #[must_use]
    pub fn new(config: CacheConfig) -> Self {
        Self {
            config,
            v4: HashMap::new(),
            v6: HashMap::new(),
        }
    }

    /// `name` must already be lowercase without a trailing dot.
    ///
    /// A negative entry also serves stale while the other address family still
    /// holds a usable positive entry for `name`, preventing single-stack hosts
    /// from hitting Happy Eyeballs resolution delays every `negative_ttl` while
    /// keeping genuine NXDOMAIN responses fresh.
    #[must_use]
    pub fn lookup(&self, name: &str, family: Family, now: Instant) -> Lookup {
        let Some(entry) = self.map(family).get(name) else {
            return Lookup::Miss;
        };
        if now < entry.expires {
            Lookup::Fresh(entry.clone())
        } else if now < entry.expires + self.config.stale
            && (!entry.addrs.is_empty() || self.has_positive(name, other_family(family), now))
        {
            Lookup::Stale(entry.clone())
        } else {
            Lookup::Miss
        }
    }

    fn has_positive(&self, name: &str, family: Family, now: Instant) -> bool {
        self.map(family)
            .get(name)
            .is_some_and(|e| !e.addrs.is_empty() && now < e.expires + self.config.stale)
    }

    /// Stores `answer` and returns the entry as cached.
    pub fn insert(&mut self, name: &str, family: Family, answer: &Answer, now: Instant) -> Entry {
        let c = self.config;
        let (addrs, ttl): (Arc<[IpAddr]>, Duration) = match answer {
            Answer::Addresses { addrs, ttl } => (
                addrs.as_slice().into(),
                Duration::from_secs(u64::from(*ttl)).clamp(c.min_ttl, c.max_ttl.max(c.min_ttl)),
            ),
            Answer::Negative { ttl } => (
                Arc::from([]),
                ttl.map_or(c.negative_ttl, |t| Duration::from_secs(u64::from(t)))
                    .clamp(c.min_ttl.min(c.negative_ttl), c.negative_ttl),
            ),
        };
        let entry = Entry {
            addrs,
            expires: now + ttl,
        };
        let stale = c.stale;
        let capacity = c.capacity.max(1);
        let (map, other) = match family {
            Family::V4 => (&mut self.v4, &self.v6),
            Family::V6 => (&mut self.v6, &self.v4),
        };
        if map.len() >= capacity && !map.contains_key(name) {
            evict(map, other, now, stale, capacity);
        }
        map.insert(name.into(), entry.clone());
        entry
    }

    /// Cached names, both families together.
    #[must_use]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Forgets every answer.
    pub fn clear(&mut self) {
        self.v4.clear();
        self.v6.clear();
    }

    fn map(&self, family: Family) -> &HashMap<Box<str>, Entry> {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }
}

const fn other_family(family: Family) -> Family {
    match family {
        Family::V4 => Family::V6,
        Family::V6 => Family::V4,
    }
}

/// Makes room in a full map: drops unusable entries, and if that leaves more
/// than `keep` (an eighth below capacity, at least one below), the entries
/// closest to expiry down to `keep`. So it runs at most once per capacity / 8
/// inserts, and the linear selection amortizes.
fn evict(
    map: &mut HashMap<Box<str>, Entry>,
    other: &HashMap<Box<str>, Entry>,
    now: Instant,
    stale: Duration,
    capacity: usize,
) {
    let keep = capacity - (capacity / 8).max(1);
    map.retain(|name, e| {
        now < e.expires
            || (now < e.expires + stale
                && (!e.addrs.is_empty()
                    || other
                        .get(name)
                        .is_some_and(|o| !o.addrs.is_empty() && now < o.expires + stale)))
    });
    let Some(drop) = map.len().checked_sub(keep).filter(|&n| n > 0) else {
        return;
    };
    let mut expiries: Vec<Instant> = map.values().map(|e| e.expires).collect();
    let (_, &mut threshold, _) = expiries.select_nth_unstable(drop - 1);
    // All entries expiring before the threshold go, and as many expiring at
    // it as make up the count.
    let mut ties = drop - expiries.iter().filter(|&&t| t < threshold).count();
    map.retain(|_, e| {
        if e.expires < threshold {
            return false;
        }
        if e.expires == threshold && ties > 0 {
            ties -= 1;
            return false;
        }
        true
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

    #[test]
    fn ttl_bounds_and_stale_window() {
        let mut cache = Cache::new(CacheConfig::default());
        let t0 = Instant::now();
        let e = cache.insert("a.test", Family::V4, &addrs(0), t0);
        assert_eq!(e.expires, t0 + Duration::from_secs(10));
        let e = cache.insert("b.test", Family::V4, &addrs(86_400), t0);
        assert_eq!(e.expires, t0 + Duration::from_hours(1));
        assert!(matches!(
            cache.lookup("a.test", Family::V4, t0),
            Lookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup("a.test", Family::V6, t0),
            Lookup::Miss
        ));
        let later = t0 + Duration::from_secs(11);
        assert!(matches!(
            cache.lookup("a.test", Family::V4, later),
            Lookup::Stale(_)
        ));
        let much_later = t0 + Duration::from_secs(10) + Duration::from_hours(1);
        assert!(matches!(
            cache.lookup("a.test", Family::V4, much_later),
            Lookup::Miss
        ));
    }

    #[test]
    fn negative_entries_are_bounded_and_never_stale() {
        let mut cache = Cache::new(CacheConfig::default());
        let t0 = Instant::now();
        let e = cache.insert(
            "n.test",
            Family::V4,
            &Answer::Negative { ttl: Some(86_400) },
            t0,
        );
        assert_eq!(e.expires, t0 + Duration::from_secs(30));
        let e = cache.insert("m.test", Family::V4, &Answer::Negative { ttl: Some(1) }, t0);
        assert_eq!(e.expires, t0 + Duration::from_secs(10));
        let e = cache.insert("o.test", Family::V4, &Answer::Negative { ttl: None }, t0);
        assert!(e.addrs.is_empty());
        let Lookup::Fresh(hit) = cache.lookup("o.test", Family::V4, t0) else {
            panic!("negative entry should hit");
        };
        assert!(hit.addrs.is_empty());
        assert!(matches!(
            cache.lookup("o.test", Family::V4, t0 + Duration::from_secs(31)),
            Lookup::Miss
        ));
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
            assert!(cache.len() <= 64);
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
    fn expiry_is_exclusive() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        cache.insert("a.test", Family::V4, &addrs(10), t0);
        let at = t0 + Duration::from_secs(10);
        assert!(matches!(
            cache.lookup(
                "a.test",
                Family::V4,
                t0 + Duration::from_nanos(9_999_999_999)
            ),
            Lookup::Fresh(_)
        ));
        assert!(matches!(
            cache.lookup("a.test", Family::V4, at),
            Lookup::Stale(_)
        ));
        assert!(matches!(
            cache.lookup("a.test", Family::V4, at + Duration::from_secs(5)),
            Lookup::Miss
        ));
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
        assert_eq!(cache.len(), 16);
        // A new name trims to 14 (16 less an eighth), then is added.
        cache.insert("new", Family::V4, &addrs(50), t0);
        assert_eq!(cache.len(), 15);
        for i in 1..=2 {
            assert!(!present(&cache, &format!("h{i}"), t0), "h{i}");
        }
        for i in 3..=16 {
            assert!(present(&cache, &format!("h{i}"), t0), "h{i}");
        }
        // The other family has its own budget.
        cache.insert("new", Family::V6, &addrs(50), t0);
        assert_eq!(cache.len(), 16);
    }

    #[test]
    fn eviction_drops_unusable_entries_first() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        for i in 0..4 {
            let negative = Answer::Negative { ttl: Some(1) };
            cache.insert(&format!("neg{i}"), Family::V4, &negative, t0);
            cache.insert(&format!("gone{i}"), Family::V4, &addrs(1), t0);
            cache.insert(&format!("stale{i}"), Family::V4, &addrs(2), t0);
            cache.insert(&format!("fresh{i}"), Family::V4, &addrs(100), t0);
        }
        // At t0 + 6 s: negatives expired, "gone" past its stale window,
        // "stale" inside it.
        let now = t0 + Duration::from_secs(6);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(cache.len(), 9);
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
        assert_eq!(cache.len(), 15);
        // Capacities under 8 still make room for one.
        let mut small = Cache::new(CacheConfig {
            capacity: 3,
            ..exact()
        });
        for i in 0..10 {
            small.insert(&format!("h{i}"), Family::V4, &addrs(60), t0);
            assert!(small.len() <= 3);
        }
        assert!(present(&small, "h9", t0));
    }

    #[test]
    fn eviction_boundaries() {
        let t0 = Instant::now();
        let now = t0 + Duration::from_secs(10);
        let negative = |ttl| Answer::Negative { ttl: Some(ttl) };
        // Unexpired negatives are usable; one expiring right now is not.
        let mut cache = Cache::new(exact());
        for i in 0..8 {
            cache.insert(&format!("neg{i}"), Family::V4, &negative(30), t0);
            cache.insert(&format!("gone{i}"), Family::V4, &addrs(1), t0);
        }
        cache.insert("gone0", Family::V4, &negative(10), t0);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(cache.len(), 9);
        assert!(!present(&cache, "gone0", t0));
        // Exactly `keep` usable entries left: nothing more goes.
        let mut cache = Cache::new(exact());
        for i in 0..14 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(100), t0);
        }
        cache.insert("gone0", Family::V4, &addrs(1), t0);
        cache.insert("gone1", Family::V4, &addrs(1), t0);
        cache.insert("new", Family::V4, &addrs(100), now);
        assert_eq!(cache.len(), 15);
        // One entry before a tie: it goes, and one of the tie.
        let mut cache = Cache::new(exact());
        cache.insert("soon", Family::V4, &addrs(1), t0);
        for i in 0..15 {
            cache.insert(&format!("h{i}"), Family::V4, &addrs(60), t0);
        }
        cache.insert("new", Family::V4, &addrs(60), t0);
        assert_eq!(cache.len(), 15);
        assert!(!present(&cache, "soon", t0));
    }

    #[test]
    fn negative_entry_serves_stale_only_when_other_family_is_usable() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        let neg = Answer::Negative { ttl: Some(1) };
        // Single-stack host: V4 has an address, V6 is negative.
        cache.insert("v4only.test", Family::V4, &addrs(10), t0);
        cache.insert("v4only.test", Family::V6, &neg, t0);
        // Genuine NXDOMAIN: both families negative.
        cache.insert("nx.test", Family::V4, &neg, t0);
        cache.insert("nx.test", Family::V6, &neg, t0);

        // Past negative expiry (1s) but inside stale window (1s + 5s = 6s):
        // v4only's V6 serves stale; nx.test misses immediately.
        let at_2s = t0 + Duration::from_secs(2);
        let Lookup::Stale(stale) = cache.lookup("v4only.test", Family::V6, at_2s) else {
            panic!("expected stale negative entry for single-stack host");
        };
        assert!(stale.addrs.is_empty());
        assert!(matches!(
            cache.lookup("nx.test", Family::V6, at_2s),
            Lookup::Miss
        ));

        // Past V6 stale window (6s): even with V4 still fresh, V6 misses.
        assert!(matches!(
            cache.lookup("v4only.test", Family::V6, t0 + Duration::from_secs(6)),
            Lookup::Miss
        ));

        // While the other family is itself in its stale window, negative still
        // serves stale; once the other family leaves its stale window (at 6s),
        // negative stops serving stale too.
        cache.insert("short.test", Family::V4, &addrs(1), t0);
        cache.insert(
            "short.test",
            Family::V6,
            &Answer::Negative { ttl: Some(1) },
            t0,
        );
        assert!(matches!(
            cache.lookup("short.test", Family::V6, t0 + Duration::from_secs(3)),
            Lookup::Stale(_)
        ));
        assert!(matches!(
            cache.lookup("short.test", Family::V6, t0 + Duration::from_secs(6)),
            Lookup::Miss
        ));

        // Stale = 0 disables stale for negative entries as well.
        let mut no_stale = Cache::new(CacheConfig {
            stale: Duration::ZERO,
            ..exact()
        });
        no_stale.insert("v4only.test", Family::V4, &addrs(10), t0);
        no_stale.insert("v4only.test", Family::V6, &neg, t0);
        assert!(matches!(
            no_stale.lookup("v4only.test", Family::V6, at_2s),
            Lookup::Miss
        ));
    }

    #[test]
    fn eviction_keeps_usable_negative_stale_entries() {
        let mut cache = Cache::new(exact());
        let t0 = Instant::now();
        let neg = Answer::Negative { ttl: Some(1) };
        for i in 0..8 {
            let name = format!("v4only{i}");
            // V4 has 1s TTL + 5s stale = usable until 6s, stale at 2s.
            cache.insert(&name, Family::V4, &addrs(1), t0);
            cache.insert(&name, Family::V6, &neg, t0);
            cache.insert(&format!("nx{i}"), Family::V6, &neg, t0);
        }
        // At t0 + 2s: nx0..7 are expired and unusable; v4only0..7 are still
        // usable stale negatives because their V4 entries are inside stale.
        let now = t0 + Duration::from_secs(2);
        cache.insert("new", Family::V6, &addrs(60), now);
        for i in 0..8 {
            assert!(matches!(
                cache.lookup(&format!("v4only{i}"), Family::V6, now),
                Lookup::Stale(_)
            ));
            assert!(matches!(
                cache.lookup(&format!("nx{i}"), Family::V6, now),
                Lookup::Miss
            ));
        }
        // Once V4 exits its stale window at t0 + 6s (exact boundary), the V6
        // stale negative entries become unusable and are purged before live ones.
        let mut exp = Cache::new(exact());
        for i in 0..16 {
            let name = format!("h{i}");
            exp.insert(&name, Family::V4, &addrs(1), t0);
            exp.insert(&name, Family::V6, &Answer::Negative { ttl: Some(5) }, t0);
        }
        exp.insert("new", Family::V6, &addrs(60), t0 + Duration::from_secs(6));
        assert_eq!(exp.v6.len(), 1);
    }
}
