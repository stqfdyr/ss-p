//! `ssp log stats`: what the `stats` and `serving` lines add up to, per
//! interval.

use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

use serde::Serialize;
use ssp::logging::{
    read::{self, Entry},
    visible,
};

use super::{SERVING, STATS, size, source::entries};
use crate::{
    cli::LogSource,
    out::{Failure, Out},
};

#[derive(Debug, Default, Serialize)]
struct Bucket {
    /// Unix seconds: where the row starts; none for the total.
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<u64>,
    /// The server started (or reloaded nothing: a `serving` line).
    starts: u64,
    tcp_new: u64,
    udp_new: u64,
    up: u64,
    down: u64,
    /// The most open at any `stats` line in the row.
    tcp_open: u64,
    udp_open: u64,
    rss: Option<u64>,
    /// Connections to destinations by how long they took to make.
    tcp_connect: BTreeMap<String, u64>,
    tcp_rejected: BTreeMap<String, u64>,
    udp_rejected: BTreeMap<String, u64>,
    tcp_unreached: BTreeMap<String, u64>,
    udp_unreached: BTreeMap<String, u64>,
}

impl Bucket {
    fn add(&mut self, entry: &Entry) {
        if entry.msg == SERVING {
            self.starts += 1;
            return;
        }
        let n = |key| entry.number(key).unwrap_or(0);
        self.tcp_new += n("tcp_new");
        self.udp_new += n("udp_new");
        self.up += n("up");
        self.down += n("down");
        self.tcp_open = self.tcp_open.max(n("tcp_open"));
        self.udp_open = self.udp_open.max(n("udp_open"));
        if let Some(rss) = entry.number("rss") {
            self.rss = Some(self.rss.map_or(rss, |r| r.max(rss)));
        }
        add_counts(&mut self.tcp_connect, entry.get("tcp_connect"));
        add_counts(&mut self.tcp_rejected, entry.get("tcp_rejected"));
        add_counts(&mut self.udp_rejected, entry.get("udp_rejected"));
        add_counts(&mut self.tcp_unreached, entry.get("tcp_unreached"));
        add_counts(&mut self.udp_unreached, entry.get("udp_unreached"));
    }

    fn merge(&mut self, other: &Self) {
        self.starts += other.starts;
        self.tcp_new += other.tcp_new;
        self.udp_new += other.udp_new;
        self.up += other.up;
        self.down += other.down;
        self.tcp_open = self.tcp_open.max(other.tcp_open);
        self.udp_open = self.udp_open.max(other.udp_open);
        self.rss = self.rss.max(other.rss);
        for (mine, theirs) in [
            (&mut self.tcp_connect, &other.tcp_connect),
            (&mut self.tcp_rejected, &other.tcp_rejected),
            (&mut self.udp_rejected, &other.udp_rejected),
            (&mut self.tcp_unreached, &other.tcp_unreached),
            (&mut self.udp_unreached, &other.udp_unreached),
        ] {
            for (reason, count) in theirs {
                *mine.entry(reason.clone()).or_default() += count;
            }
        }
    }
}

/// Adds `auth=2 limit=1` (or `none`) to the counts by reason.
fn add_counts(counts: &mut BTreeMap<String, u64>, summary: Option<&str>) {
    for pair in summary.unwrap_or_default().split(' ') {
        if let Some((reason, n)) = pair.split_once('=')
            && let Ok(n) = n.parse::<u64>()
        {
            *counts.entry(reason.to_owned()).or_default() += n;
        }
    }
}

#[derive(Debug, Serialize)]
struct StatsReport {
    every_secs: u64,
    rows: Vec<Bucket>,
    total: Bucket,
}

pub(super) fn stats(out: Out, source: &LogSource, every: Duration) -> Result<(), Failure> {
    let width = every.as_micros().max(1);
    let mut rows = BTreeMap::<u64, Bucket>::new();
    entries(source, |entry| {
        if entry.msg != STATS && entry.msg != SERVING {
            return;
        }
        let Some(time) = entry.time else {
            return;
        };
        let start = u64::try_from(u128::from(time) / width * width / 1_000_000).unwrap_or(0);
        rows.entry(start)
            .or_insert_with(|| Bucket {
                start: Some(start),
                ..Bucket::default()
            })
            .add(&entry);
    })?;
    let mut total = Bucket::default();
    for row in rows.values() {
        total.merge(row);
    }
    let report = StatsReport {
        every_secs: every.as_secs(),
        rows: rows.into_values().collect(),
        total,
    };
    out.emit(&report, stats_text)
}

fn stats_text(report: &StatsReport) -> String {
    if report.rows.is_empty() {
        return "no timed stats lines in range: they come every 10 minutes while anything is open or happens\n"
            .to_owned();
    }
    let rejected = |b: &Bucket| by_side(&b.tcp_rejected, &b.udp_rejected);
    // No row's is longer: the total has every reason, with the highest counts.
    let width = rejected(&report.total).len().max("rejected".len());
    let connect_width = pairs(&report.total.tcp_connect).len().max("connect".len());
    let mut text = format!(
        "{:<19} {:>6} {:>8} {:>8} {:>10} {:>10} {:>8} {:>8} {:>10}  {:<connect_width$}  {:<width$}  unreached\n",
        "UTC",
        "starts",
        "tcp_new",
        "udp_new",
        "up",
        "down",
        "tcp_open",
        "udp_open",
        "rss",
        "connect",
        "rejected"
    );
    let row = |text: &mut String, label: &str, b: &Bucket| {
        let _ = writeln!(
            text,
            "{label:<19} {:>6} {:>8} {:>8} {:>10} {:>10} {:>8} {:>8} {:>10}  {:<connect_width$}  {:<width$}  {}",
            b.starts,
            b.tcp_new,
            b.udp_new,
            size(b.up),
            size(b.down),
            b.tcp_open,
            b.udp_open,
            b.rss.map_or_else(|| "-".to_owned(), size),
            pairs(&b.tcp_connect),
            rejected(b),
            by_side(&b.tcp_unreached, &b.udp_unreached)
        );
    };
    for b in &report.rows {
        let label = b
            .start
            .map_or_else(String::new, |s| read::format_time(s * 1_000_000));
        row(&mut text, &label, b);
    }
    row(&mut text, "total", &report.total);
    text
}

/// `auth=2 limit=1`, in the order of the names, or `-` when there are none.
fn pairs(counts: &BTreeMap<String, u64>) -> String {
    if counts.is_empty() {
        return "-".to_owned();
    }
    let pairs: Vec<String> = counts
        .iter()
        .map(|(r, n)| format!("{}={n}", visible(r)))
        .collect();
    pairs.join(" ")
}

/// `tcp auth=2, udp limit=1`, or `-` when there are none.
fn by_side(tcp: &BTreeMap<String, u64>, udp: &BTreeMap<String, u64>) -> String {
    let side = |name: &str, counts: &BTreeMap<String, u64>| {
        (!counts.is_empty()).then(|| format!("{name} {}", pairs(counts)))
    };
    let sides: Vec<String> = [side("tcp", tcp), side("udp", udp)]
        .into_iter()
        .flatten()
        .collect();
    if sides.is_empty() {
        "-".to_owned()
    } else {
        sides.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_summaries_add_up() {
        let mut counts = BTreeMap::new();
        add_counts(&mut counts, Some("auth=2 limit=1"));
        add_counts(&mut counts, Some("none"));
        add_counts(&mut counts, None);
        add_counts(&mut counts, Some("auth=3"));
        assert_eq!(
            Vec::from_iter(counts),
            [("auth".to_owned(), 5), ("limit".to_owned(), 1)]
        );
    }
}
