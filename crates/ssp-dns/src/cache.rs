//! Answers by name and family, with TTL bounds, negative entries and a
//! window in which an expired positive answer is still served while the
//! caller refreshes it.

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

    #[must_use]
    pub fn config(&self) -> &CacheConfig {
        &self.config
    }

    /// `name` must already be lowercase without a trailing dot.
    #[must_use]
    pub fn lookup(&self, name: &str, family: Family, now: Instant) -> Lookup {
        let Some(entry) = self.map(family).get(name) else {
            return Lookup::Miss;
        };
        if now < entry.expires {
            Lookup::Fresh(entry.clone())
        } else if !entry.addrs.is_empty() && now < entry.expires + self.config.stale {
            Lookup::Stale(entry.clone())
        } else {
            Lookup::Miss
        }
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
        let map = self.map_mut(family);
        if map.len() >= capacity && !map.contains_key(name) {
            evict(map, now, stale, capacity);
        }
        map.insert(name.into(), entry.clone());
        entry
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn map(&self, family: Family) -> &HashMap<Box<str>, Entry> {
        match family {
            Family::V4 => &self.v4,
            Family::V6 => &self.v6,
        }
    }

    fn map_mut(&mut self, family: Family) -> &mut HashMap<Box<str>, Entry> {
        match family {
            Family::V4 => &mut self.v4,
            Family::V6 => &mut self.v6,
        }
    }
}

/// Drops unusable entries; if that frees less than an eighth of the map, also
/// drops the entries closest to expiry. Runs once per capacity / 8 inserts at
/// most, so the sort amortizes.
fn evict(map: &mut HashMap<Box<str>, Entry>, now: Instant, stale: Duration, capacity: usize) {
    let target = capacity - capacity / 8;
    map.retain(|_, e| now < e.expires || (!e.addrs.is_empty() && now < e.expires + stale));
    if map.len() < target {
        return;
    }
    let mut expiries: Vec<Instant> = map.values().map(|e| e.expires).collect();
    let cut = map.len() - target;
    expiries.select_nth_unstable(cut);
    let threshold = expiries[cut];
    map.retain(|_, e| e.expires > threshold);
    // Equal expiries can leave the map above the target; drop arbitrarily.
    let excess = map.len().saturating_sub(target);
    if excess > 0 {
        let victims: Vec<Box<str>> = map.keys().take(excess).cloned().collect();
        for k in victims {
            map.remove(&k);
        }
    }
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
}
