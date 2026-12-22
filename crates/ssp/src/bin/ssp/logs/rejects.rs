//! `ssp log rejects`: refused connections and packets, by client and reason.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    net::{IpAddr, Ipv6Addr},
};

use serde::Serialize;
use ssp::logging::{read, visible};

use super::{host_of, source::entries};
use crate::{
    cli::LogSource,
    out::{Failure, Out},
};

const TCP_REJECTED: &str = "tcp rejected";
const UDP_REJECTED: &str = "udp rejected";

#[derive(Debug, Serialize)]
struct Row {
    /// An IPv4 address, or the /64 of an IPv6 one.
    client: String,
    net: &'static str,
    reason: String,
    count: u64,
    /// Unix seconds.
    first: Option<u64>,
    last: Option<u64>,
    /// The range of timestamp skews, in seconds: the client's clock minus
    /// the server's.
    skew_min: Option<i64>,
    skew_max: Option<i64>,
    /// Distinct times the refused TCP request headers were made at, in
    /// whole seconds. Fewer than `count`: one header came again, a replay,
    /// or the client made several within a second. None unless every line
    /// has a time and a skew to tell it by, and for UDP, where a client
    /// stamps many packets a second.
    headers: Option<usize>,
    #[serde(skip)]
    made_at: HashSet<i64>,
    /// Lines `made_at` has the time of.
    #[serde(skip)]
    dated: u64,
}

#[derive(Debug, Serialize)]
struct Report {
    /// Rejection lines read.
    lines: u64,
    /// Rejections the line budget left out, as the lines report them: each
    /// line carries those since the line before it, which may fall before
    /// the range, and none follow the last line, so this only estimates.
    unlogged: u64,
    rows: Vec<Row>,
}

pub(super) fn rejects(out: Out, source: &LogSource, limit: usize) -> Result<(), Failure> {
    let mut rows = HashMap::<(String, &'static str, String), Row>::new();
    let mut lines = 0;
    let mut unlogged = 0;
    entries(source, |entry| {
        let net = match entry.msg.as_str() {
            TCP_REJECTED => "tcp",
            UDP_REJECTED => "udp",
            _ => return,
        };
        lines += 1;
        unlogged += entry.number("unlogged").unwrap_or(0);
        let client = entry.get("peer").map_or_else(|| "-".to_owned(), client_of);
        let reason = entry.get("reason").unwrap_or("-").to_owned();
        let time = entry.time.map(|t| t / 1_000_000);
        let row = rows
            .entry((client.clone(), net, reason.clone()))
            .or_insert_with(|| Row {
                client,
                net,
                reason,
                count: 0,
                first: time,
                last: time,
                skew_min: None,
                skew_max: None,
                headers: None,
                made_at: HashSet::new(),
                dated: 0,
            });
        row.count += 1;
        // Files may hold lines out of order, such as two hosts' logs joined.
        row.first = match (row.first, time) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        row.last = row.last.max(time);
        if let Some(skew) = entry.get("skew_s").and_then(|s| s.parse::<i64>().ok()) {
            row.skew_min = Some(row.skew_min.map_or(skew, |m| m.min(skew)));
            row.skew_max = Some(row.skew_max.map_or(skew, |m| m.max(skew)));
            if net == "tcp"
                && let Some(made_at) = time
                    .and_then(|t| i64::try_from(t).ok())
                    .and_then(|t| t.checked_add(skew))
            {
                row.made_at.insert(made_at);
                row.dated += 1;
            }
        }
    })?;
    let mut rows: Vec<Row> = rows.into_values().collect();
    for row in &mut rows {
        // A line left out would make two headers look like one that came twice.
        row.headers = (row.dated == row.count).then_some(row.made_at.len());
    }
    rows.sort_by(|a, b| {
        (b.count, b.last)
            .cmp(&(a.count, a.last))
            .then_with(|| (&a.client, a.net, &a.reason).cmp(&(&b.client, b.net, &b.reason)))
    });
    rows.truncate(limit);
    out.emit(
        &Report {
            lines,
            unlogged,
            rows,
        },
        text,
    )
}

fn text(report: &Report) -> String {
    if report.lines == 0 {
        return "no rejection lines in range\n".to_owned();
    }
    let mut text = format!(
        "{:<40} {:<3} {:<12} {:>6} {:>7} {:<19} skew_s\n",
        "client", "net", "reason", "count", "headers", "last (UTC)"
    );
    for row in &report.rows {
        let skew = match (row.skew_min, row.skew_max) {
            (Some(min), Some(max)) if min == max => min.to_string(),
            (Some(min), Some(max)) => format!("{min}..{max}"),
            _ => "-".to_owned(),
        };
        let _ = writeln!(
            text,
            "{:<40} {:<3} {:<12} {:>6} {:>7} {:<19} {skew}",
            visible(&row.client),
            row.net,
            visible(&row.reason),
            row.count,
            row.headers
                .map_or_else(|| "-".to_owned(), |n| n.to_string()),
            row.last
                .map_or_else(|| "-".to_owned(), |t| read::format_time(t * 1_000_000)),
        );
    }
    let _ = write!(text, "{} lines", report.lines);
    if report.unlogged > 0 {
        let _ = write!(
            text,
            ", {} more rejections not logged (ssp log stats counts them all)",
            report.unlogged
        );
    }
    text.push('\n');
    text
}

/// The client a peer address stands for: an IPv4 address as it is, an IPv6
/// one as its /64, which the hosts of one site share.
fn client_of(peer: &str) -> String {
    let host = host_of(peer);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{}/64", Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        _ => host.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_are_ipv4_addresses_or_ipv6_64s() {
        assert_eq!(client_of("192.0.2.7:5000"), "192.0.2.7");
        assert_eq!(
            client_of("[2408:823c:e17:5ae0:5288:11ff:fe53:8ca6]:59171"),
            "2408:823c:e17:5ae0::/64"
        );
        assert_eq!(client_of("[2001:db8::1]:1"), "2001:db8::/64");
        assert_eq!(client_of("junk"), "junk");
    }
}
