//! `ssp log top`: access records grouped by a field and ranked.

use std::{collections::HashMap, fmt::Write as _};

use serde::Serialize;
use ssp::logging::{read::Entry, visible};

use super::{TCP_CLOSED, UDP_ROUTED, failed, host_of, no_records, source::entries};
use crate::{
    cli::{LogSource, TopBy, TopSort},
    out::{Failure, Out, size},
};

#[derive(Debug, Default, Serialize)]
struct Row {
    key: String,
    count: u64,
    failed: u64,
    /// Bytes; none for UDP, whose records do not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    up: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    down: Option<u64>,
}

impl Row {
    /// Larger first; the second part breaks ties.
    fn rank(&self, sort: TopSort) -> (u64, u64) {
        let bytes = self.up.unwrap_or(0) + self.down.unwrap_or(0);
        match sort {
            TopSort::Count => (self.count, bytes),
            TopSort::Bytes => (bytes, self.count),
            TopSort::Failed => (self.failed, self.count),
        }
    }
}

#[derive(Debug, Serialize)]
struct TopReport {
    records: u64,
    rows: Vec<Row>,
}

pub(super) fn top(
    out: Out,
    source: &LogSource,
    by: TopBy,
    sort: TopSort,
    udp: bool,
    limit: usize,
) -> Result<(), Failure> {
    if udp && (sort == TopSort::Bytes || by == TopBy::End) {
        return Err(Failure::usage(
            "udp routed records carry no bytes or end: --sort bytes and --by end are for TCP",
        ));
    }
    let msg = if udp { UDP_ROUTED } else { TCP_CLOSED };
    let mut rows = HashMap::<String, Row>::new();
    let mut records = 0;
    entries(source, |entry| {
        if entry.msg != msg {
            return;
        }
        records += 1;
        let Some(key) = key_of(&entry, by) else {
            return;
        };
        let row = rows.entry(key.to_owned()).or_insert_with(|| Row {
            key: key.to_owned(),
            ..Row::default()
        });
        row.count += 1;
        row.failed += u64::from(failed(&entry));
        if !udp {
            *row.up.get_or_insert(0) += entry.number("up").unwrap_or(0);
            *row.down.get_or_insert(0) += entry.number("down").unwrap_or(0);
        }
    })?;
    let mut rows: Vec<Row> = rows.into_values().collect();
    rows.sort_by(|a, b| {
        b.rank(sort)
            .cmp(&a.rank(sort))
            .then_with(|| a.key.cmp(&b.key))
    });
    rows.truncate(limit);
    out.emit(&TopReport { records, rows }, |report, text| {
        if report.records == 0 {
            return no_records(text, msg);
        }
        writeln!(
            text,
            "{:<40} {:>8} {:>8} {:>10} {:>10}",
            "key", "count", "failed", "up", "down"
        )?;
        let traffic = |n: Option<u64>| n.map_or_else(|| "-".to_owned(), size);
        for r in &report.rows {
            writeln!(
                text,
                "{:<40} {:>8} {:>8} {:>10} {:>10}",
                visible(&r.key),
                r.count,
                r.failed,
                traffic(r.up),
                traffic(r.down)
            )?;
        }
        writeln!(text, "{} records", report.records)
    })
}

/// What a record is grouped under; `None` leaves it out (`--by error`
/// for one without an error).
fn key_of(entry: &Entry, by: TopBy) -> Option<&str> {
    match by {
        TopBy::Host => entry.get("target").map(host_of),
        TopBy::Target => entry.get("target"),
        TopBy::Peer => entry.get("peer").map(host_of),
        TopBy::Remote => entry.get("remote").map(host_of),
        TopBy::End => entry.get("end"),
        TopBy::Error => entry.get("error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_rank_by_what_was_asked() {
        let row = Row {
            key: String::new(),
            count: 2,
            failed: 1,
            up: Some(3),
            down: Some(4),
        };
        assert_eq!(row.rank(TopSort::Count), (2, 7));
        assert_eq!(row.rank(TopSort::Bytes), (7, 2));
        assert_eq!(row.rank(TopSort::Failed), (1, 2));
    }
}
