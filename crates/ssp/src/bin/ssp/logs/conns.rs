//! `ssp log conns`: the latest access records that match.

use std::{
    collections::VecDeque,
    fmt::{self, Write as _},
    net::IpAddr,
    time::Duration,
};

use serde::{Serialize, Serializer, ser::SerializeMap as _};
use ssp::logging::{read::Entry, visible};

use super::{TCP_CLOSED, UDP_ROUTED, failed, host_of, no_records, source::entries, when};
use crate::{
    cli::{LogSource, RecordFilter},
    out::{Failure, Out, size},
};

/// Fields that hold whole numbers, written as numbers in `--json` output.
const NUMERIC: &[&str] = &["id", "up", "down", "connect_ms", "duration_ms"];

/// An entry as `--json` writes it: `time`, then the fields, numbers as numbers.
struct Record(Entry);

impl Serialize for Record {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(time) = self.0.secs() {
            map.serialize_entry("time", &time)?;
        }
        for (key, value) in &self.0.fields {
            match value.parse::<u64>() {
                Ok(n) if NUMERIC.contains(&key.as_str()) => map.serialize_entry(key, &n)?,
                _ => map.serialize_entry(key, value)?,
            }
        }
        map.end()
    }
}

#[derive(Serialize)]
struct Records {
    records: Vec<Record>,
}

pub(super) fn conns(
    out: Out,
    source: &LogSource,
    filter: &RecordFilter,
    udp: bool,
    limit: usize,
) -> Result<(), Failure> {
    if udp && !filter.end.is_empty() {
        return Err(Failure::usage(
            "udp routed records carry no end: --end is for TCP",
        ));
    }
    let msg = if udp { UDP_ROUTED } else { TCP_CLOSED };
    let host = filter.host.as_deref().map(str::to_ascii_lowercase);
    let mut kept = VecDeque::with_capacity(limit.min(4096));
    let mut seen = 0_u64;
    entries(source, |entry| {
        if entry.msg != msg {
            return;
        }
        seen += 1;
        if !matches(&entry, filter, host.as_deref()) {
            return;
        }
        if kept.len() == limit {
            kept.pop_front();
        }
        kept.push_back(Record(entry));
    })?;
    out.emit(
        &Records {
            records: kept.into(),
        },
        |r, text| {
            if seen == 0 {
                return no_records(text, msg);
            }
            if r.records.is_empty() {
                return writeln!(text, "none of the {seen} {msg} records in range match");
            }
            r.records
                .iter()
                .try_for_each(|record| record_line(text, &record.0))
        },
    )
}

fn matches(entry: &Entry, filter: &RecordFilter, host: Option<&str>) -> bool {
    let has = |key, want: &str| entry.get(key) == Some(want);
    host.is_none_or(|h| entry.get("target").is_some_and(|t| is_at(t, h)))
        && filter.peer.is_none_or(|ip| {
            entry
                .get("peer")
                .and_then(|p| host_of(p).parse::<IpAddr>().ok())
                .is_some_and(|p| p.to_canonical() == ip.to_canonical())
        })
        && (filter.end.is_empty() || filter.end.iter().any(|end| has("end", end)))
        && (!filter.failed || failed(entry))
        && filter.id.is_none_or(|id| entry.number("id") == Some(id))
}

/// Whether the host of the destination `target` contains `host`, which is in
/// lower case, or the part of it before a port, the port being the target's.
/// Only brackets tell the port of an IPv6 address from its last group.
fn is_at(target: &str, host: &str) -> bool {
    let target = target.to_ascii_lowercase();
    let (name, port) = target.rsplit_once(':').unwrap_or((&target, ""));
    let with_port = host
        .rsplit_once(':')
        .filter(|(h, _)| !name.starts_with('[') || h.is_empty() || h.ends_with(']'));
    name.contains(host) || with_port.is_some_and(|(h, p)| p == port && name.contains(h))
}

/// `time #id peer target -> remote connect ms end up/down duration`.
fn record_line(text: &mut String, entry: &Entry) -> fmt::Result {
    let get = |key| visible(entry.get(key).unwrap_or("-"));
    write!(
        text,
        "{} #{} {} {}",
        when(entry.secs()),
        get("id"),
        get("peer"),
        get("target")
    )?;
    if let Some(remote) = entry.get("remote") {
        write!(text, " -> {}", visible(remote))?;
    }
    if let Some(ms) = entry.number("connect_ms") {
        write!(text, " connect {ms} ms")?;
    }
    if let Some(end) = entry.get("end").map(visible) {
        let n = |key| entry.number(key).unwrap_or(0);
        write!(
            text,
            " {end} {}/{} {:.1}s",
            size(n("up")),
            size(n("down")),
            Duration::from_millis(n("duration_ms")).as_secs_f64()
        )?;
    }
    if let Some(error) = entry.get("error") {
        write!(text, ": {}", visible(error))?;
    }
    writeln!(text)
}

#[cfg(test)]
mod tests {
    use ssp::logging::read;

    use super::*;

    #[test]
    fn a_host_is_given_with_or_without_its_port() {
        for (target, host, at) in [
            ("a.Example.com:443", "example", true),
            ("a.example.com:443", "example.com:443", true),
            ("a.example.com:443", "example:443", true),
            ("a.example.com:443", "example:8443", false),
            ("a.example.com:443", "example.com:44", false),
            ("a.example.com:443", ":443", true),
            ("a.example.com:443", "443", false),
            ("[2001:db8::1]:443", "2001:db8::1", true),
            ("[2001:db8::1]:443", "[2001:db8::1]", true),
            ("[2001:db8::1]:443", "[2001:db8::1]:443", true),
            ("[2001:db8::1]:443", "[2001:db8::1]:44", false),
            ("[2001:db8::1]:443", "[2001:db8::2]", false),
            ("[2001:db8::12]:443", "[2001:db8::1]:443", false),
            ("[2001:db8::12]:443", "2001:db8", true),
            ("[2001:db8::1]:53", "2001:db8::53", false),
            ("[2001:db8::1]:8000", "2001:8000", false),
            ("[2001:db8::1]:443", "db8::1]:443", true),
            ("[2001:db8::1]:443", ":443", true),
        ] {
            assert_eq!(is_at(target, host), at, "{target} {host}");
        }
    }

    #[test]
    fn what_a_client_sent_is_shown_escaped() {
        let entry = read::parse(
            "INFO tcp closed id=1 peer=192.0.2.7:1 target=\"a\\u{1b}[2J.test:443\" \
             end=error error=\"\\u{202e}x\\ny\"",
        )
        .unwrap();
        let mut text = String::new();
        record_line(&mut text, &entry).unwrap();
        assert_eq!(
            text,
            "- #1 192.0.2.7:1 a\\u{1b}[2J.test:443 error 0 B/0 B 0.0s: \\u{202e}x\\ny\n"
        );
    }

    #[test]
    fn a_record_shows_how_long_the_connect_took() {
        let line = |record| {
            let mut text = String::new();
            record_line(&mut text, &read::parse(record).unwrap()).unwrap();
            text
        };
        assert_eq!(
            line(
                "INFO tcp closed id=2 peer=192.0.2.7:1 target=a.test:443 \
                 remote=198.51.100.1:443 connect_ms=142 up=0 down=0 duration_ms=1500 end=eof"
            ),
            "- #2 192.0.2.7:1 a.test:443 -> 198.51.100.1:443 connect 142 ms eof 0 B/0 B 1.5s\n"
        );
        assert_eq!(
            line(
                "INFO tcp closed id=3 peer=192.0.2.7:1 target=a.test:443 \
                 connect_ms=5000 duration_ms=5000 end=dial error=\"timed out\""
            ),
            "- #3 192.0.2.7:1 a.test:443 connect 5000 ms dial 0 B/0 B 5.0s: timed out\n"
        );
    }
}
