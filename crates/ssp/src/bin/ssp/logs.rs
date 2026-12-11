//! `ssp log stats|top|conns|errors`: what the log says, read from the
//! journal or from a file.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write as _,
    io::{self, BufRead, BufReader},
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap as _};
use ssp::{
    config::LogLevel,
    logging::{
        read::{self, Entry},
        visible,
    },
};

use crate::{
    cli::{LogCommand, LogSource, RecordFilter, TopBy, TopSort},
    live,
    out::{Failure, Out},
};

/// Messages of the records these commands read (README "Logs").
const TCP_CLOSED: &str = "tcp closed";
const UDP_ROUTED: &str = "udp routed";
const STATS: &str = "stats";
const SERVING: &str = "serving";

/// Fields that hold whole numbers, written as numbers in `--json` output.
const NUMERIC: &[&str] = &[
    "id",
    "up",
    "down",
    "connect_ms",
    "duration_ms",
    "destinations",
    "interval_s",
    "tcp_open",
    "tcp_new",
    "udp_open",
    "udp_new",
    "rss",
    "bytes",
];

pub(crate) fn dispatch(out: Out, command: LogCommand) -> Result<(), Failure> {
    match command {
        LogCommand::Level { control, level } => live::log_level(out, &control, level.as_deref()),
        LogCommand::Stats { source, every } => stats(out, &source, every),
        LogCommand::Top {
            source,
            by,
            sort,
            udp,
            limit,
        } => top(out, &source, by, sort, udp, limit),
        LogCommand::Conns {
            source,
            filter,
            udp,
            limit,
        } => conns(out, &source, &filter, udp, limit),
        LogCommand::Errors { source } => errors(out, &source),
    }
}

/// Calls `each` with every entry of the source within `--since` and
/// `--until`, oldest first. With either given, an entry without a time
/// is outside.
fn entries(source: &LogSource, mut each: impl FnMut(Entry)) -> Result<(), Failure> {
    let ranged = source.since.is_some() || source.until.is_some();
    let mut within = |entry: Entry| {
        let inside = entry.time.map_or(!ranged, |t| {
            source.since.is_none_or(|since| t >= since)
                && source.until.is_none_or(|until| t < until)
        });
        if inside {
            each(entry);
        }
    };
    match source.file.as_deref() {
        Some(path) if path == Path::new("-") => lines(io::stdin().lock(), &mut within, any_entry),
        Some(path) => {
            let file = std::fs::File::open(path)
                .map_err(|e| Failure::Failed(format!("{}: {e}", path.display())))?;
            lines(BufReader::new(file), &mut within, any_entry)
        }
        None => journal(source, &mut within),
    }
    .map_err(|e| Failure::Failed(format!("reading the log: {e}")))
}

/// Each line, lossily decoded, that `parse` makes an entry of.
fn lines(
    mut reader: impl BufRead,
    each: &mut impl FnMut(Entry),
    parse: impl Fn(&str) -> Option<Entry>,
) -> io::Result<()> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if let Some(entry) = parse(&String::from_utf8_lossy(&line)) {
            each(entry);
        }
    }
}

/// A line as ssp writes it, or a record of `journalctl --output json`, so
/// a journal saved or piped from another host reads as the local one does.
fn any_entry(line: &str) -> Option<Entry> {
    journal_entry(line).or_else(|| read::parse(line))
}

/// The unit's journal through `journalctl --output json`.
fn journal(source: &LogSource, each: &mut impl FnMut(Entry)) -> io::Result<()> {
    let mut command = Command::new("journalctl");
    command.args([
        "--unit",
        &source.unit,
        "--output",
        "json",
        // Fields over 4 KiB are null without it.
        "--all",
        "--no-pager",
    ]);
    if let Some(since) = source.since {
        command.arg(format!("--since=@{}", since / 1_000_000));
    }
    if let Some(until) = source.until {
        command.arg(format!("--until=@{}", until.div_ceil(1_000_000)));
    }
    // Its stderr goes to ours: unread, a full pipe would stall it, and its
    // notes (journals it may not open) are for the user.
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => {
                io::Error::new(e.kind(), "journalctl not found; read a file with --file")
            }
            _ => io::Error::new(e.kind(), format!("journalctl: {e}")),
        })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout"))?;
    if let Err(e) = lines(BufReader::new(stdout), each, journal_entry) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("journalctl failed ({status})")))
    }
}

/// One record of `journalctl --output json`.
#[derive(Deserialize)]
struct JournalRecord {
    #[serde(rename = "MESSAGE")]
    message: Option<Message>,
    #[serde(rename = "PRIORITY")]
    priority: Option<String>,
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    realtime: Option<String>,
}

/// journalctl writes a message that is not UTF-8 as an array of bytes.
#[derive(Deserialize)]
#[serde(untagged)]
enum Message {
    Text(String),
    Bytes(Vec<u8>),
}

/// The entry a journal record holds. A line ssp did not format (what
/// `ssp check` prints, an error on the way out, systemd's own lines about
/// the unit) is kept with the level of its priority, for `ssp log errors`.
fn journal_entry(line: &str) -> Option<Entry> {
    let record: JournalRecord = serde_json::from_str(line).ok()?;
    let message = match record.message? {
        Message::Text(text) => text,
        Message::Bytes(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
    };
    let time = record.realtime.and_then(|t| t.parse().ok());
    if let Some(mut entry) = read::parse(&message) {
        entry.time = entry.time.or(time);
        return Some(entry);
    }
    let level = match record.priority?.parse::<u8>().ok()? {
        0..=3 => LogLevel::Error,
        4 => LogLevel::Warn,
        5 | 6 => LogLevel::Info,
        _ => LogLevel::Debug,
    };
    Some(Entry {
        time,
        level,
        msg: message,
        fields: Vec::new(),
    })
}

// ----- ssp log stats -----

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
    tcp_rejected: BTreeMap<String, u64>,
    udp_rejected: BTreeMap<String, u64>,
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
        add_counts(&mut self.tcp_rejected, entry.get("tcp_rejected"));
        add_counts(&mut self.udp_rejected, entry.get("udp_rejected"));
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
            (&mut self.tcp_rejected, &other.tcp_rejected),
            (&mut self.udp_rejected, &other.udp_rejected),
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

pub(crate) fn stats(out: Out, source: &LogSource, every: Duration) -> Result<(), Failure> {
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
    let mut text = format!(
        "{:<19} {:>6} {:>8} {:>8} {:>10} {:>10} {:>8} {:>8} {:>10}  rejected\n",
        "UTC", "starts", "tcp_new", "udp_new", "up", "down", "tcp_open", "udp_open", "rss"
    );
    let row = |text: &mut String, label: &str, b: &Bucket| {
        let _ = writeln!(
            text,
            "{label:<19} {:>6} {:>8} {:>8} {:>10} {:>10} {:>8} {:>8} {:>10}  {}",
            b.starts,
            b.tcp_new,
            b.udp_new,
            size(b.up),
            size(b.down),
            b.tcp_open,
            b.udp_open,
            b.rss.map_or_else(|| "-".to_owned(), size),
            rejections(b)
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

fn rejections(b: &Bucket) -> String {
    let side = |name: &str, counts: &BTreeMap<String, u64>| {
        (!counts.is_empty()).then(|| {
            let pairs: Vec<String> = counts
                .iter()
                .map(|(r, n)| format!("{}={n}", visible(r)))
                .collect();
            format!("{name} {}", pairs.join(" "))
        })
    };
    let sides: Vec<String> = [side("tcp", &b.tcp_rejected), side("udp", &b.udp_rejected)]
        .into_iter()
        .flatten()
        .collect();
    if sides.is_empty() {
        "-".to_owned()
    } else {
        sides.join(", ")
    }
}

/// Bytes in the largest binary unit that keeps a whole part.
fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0;
    let mut scaled = u128::from(bytes) * 10;
    while scaled >= 10 * 1024 && unit < UNITS.len() - 1 {
        scaled /= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{}.{} {}", scaled / 10, scaled % 10, UNITS[unit])
    }
}

// ----- ssp log top -----

#[derive(Debug, Default, Serialize)]
struct Row {
    key: String,
    count: u64,
    failed: u64,
    up: u64,
    down: u64,
}

impl Row {
    /// Larger first; the second part breaks ties.
    fn rank(&self, sort: TopSort) -> (u64, u64) {
        let bytes = self.up + self.down;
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

pub(crate) fn top(
    out: Out,
    source: &LogSource,
    by: TopBy,
    sort: TopSort,
    udp: bool,
    limit: usize,
) -> Result<(), Failure> {
    if udp && (sort == TopSort::Bytes || by == TopBy::End) {
        return Err(Failure::Usage(
            "udp routed records carry no bytes or end: --sort bytes and --by end are for TCP"
                .to_owned(),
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
        row.up += entry.number("up").unwrap_or(0);
        row.down += entry.number("down").unwrap_or(0);
    })?;
    let mut rows: Vec<Row> = rows.into_values().collect();
    rows.sort_by(|a, b| {
        b.rank(sort)
            .cmp(&a.rank(sort))
            .then_with(|| a.key.cmp(&b.key))
    });
    rows.truncate(limit);
    out.emit(&TopReport { records, rows }, |report| {
        if report.records == 0 {
            return no_records(msg);
        }
        let mut text = format!(
            "{:<40} {:>8} {:>8} {:>10} {:>10}\n",
            "key", "count", "failed", "up", "down"
        );
        let traffic = |n| if udp { "-".to_owned() } else { size(n) };
        for r in &report.rows {
            let _ = writeln!(
                text,
                "{:<40} {:>8} {:>8} {:>10} {:>10}",
                visible(&r.key),
                r.count,
                r.failed,
                traffic(r.up),
                traffic(r.down)
            );
        }
        let _ = writeln!(text, "{} records", report.records);
        text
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

/// A TCP connection whose destination failed or that failed while relaying;
/// a UDP destination nothing could be sent to.
fn failed(entry: &Entry) -> bool {
    match entry.get("end") {
        Some(end) => matches!(end, "dial" | "error"),
        None => entry.get("error").is_some(),
    }
}

/// The host of `host:port` or `[v6]:port`.
fn host_of(address: &str) -> &str {
    let host = address.rsplit_once(':').map_or(address, |(host, _)| host);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

// ----- ssp log conns -----

/// An entry as `--json` writes it: `time`, then the fields, numbers as numbers.
struct Record(Entry);

impl Serialize for Record {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        if let Some(time) = self.0.time {
            map.serialize_entry("time", &(time / 1_000_000))?;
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

pub(crate) fn conns(
    out: Out,
    source: &LogSource,
    filter: &RecordFilter,
    udp: bool,
    limit: usize,
) -> Result<(), Failure> {
    if udp && !filter.end.is_empty() {
        return Err(Failure::Usage(
            "udp routed records carry no end: --end is for TCP".to_owned(),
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
        if !matches(&entry, filter, host.as_deref()) || limit == 0 {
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
        |r| {
            if seen == 0 {
                return no_records(msg);
            }
            if r.records.is_empty() {
                return format!("none of the {seen} {msg} records in range match\n");
            }
            let mut text = String::new();
            for record in &r.records {
                record_line(&mut text, &record.0);
            }
            text
        },
    )
}

fn no_records(msg: &str) -> String {
    format!("no {msg} records in range: the server writes them with [log] access = true\n")
}

fn matches(entry: &Entry, filter: &RecordFilter, host: Option<&str>) -> bool {
    let has = |key, want: &str| entry.get(key) == Some(want);
    host.is_none_or(|h| {
        entry
            .get("target")
            .is_some_and(|t| host_of(t).to_ascii_lowercase().contains(h))
    }) && filter.peer.is_none_or(|ip| {
        entry
            .get("peer")
            .and_then(|p| host_of(p).parse::<IpAddr>().ok())
            .is_some_and(|p| p.to_canonical() == ip.to_canonical())
    }) && (filter.end.is_empty() || filter.end.iter().any(|end| has("end", end)))
        && (!filter.failed || failed(entry))
        && filter.id.is_none_or(|id| entry.number("id") == Some(id))
}

/// `time #id peer target -> remote connect ms end up/down duration`.
fn record_line(text: &mut String, entry: &Entry) {
    let get = |key| visible(entry.get(key).unwrap_or("-"));
    let _ = write!(
        text,
        "{} #{} {} {}",
        entry.time.map_or_else(|| "-".to_owned(), read::format_time),
        get("id"),
        get("peer"),
        get("target")
    );
    if let Some(remote) = entry.get("remote") {
        let _ = write!(text, " -> {}", visible(remote));
    }
    if let Some(ms) = entry.number("connect_ms") {
        let _ = write!(text, " connect {ms} ms");
    }
    if let Some(end) = entry.get("end").map(visible) {
        let n = |key| entry.number(key).unwrap_or(0);
        let _ = write!(
            text,
            " {end} {}/{} {:.1}s",
            size(n("up")),
            size(n("down")),
            Duration::from_millis(n("duration_ms")).as_secs_f64()
        );
    }
    if let Some(error) = entry.get("error") {
        let _ = write!(text, ": {}", visible(error));
    }
    text.push('\n');
}

// ----- ssp log errors -----

#[derive(Debug, Serialize)]
struct Problem {
    level: LogLevel,
    msg: String,
    count: u64,
    /// Unix seconds.
    first: Option<u64>,
    last: Option<u64>,
    /// The fields of the latest, as logfmt.
    example: String,
}

#[derive(Debug, Serialize)]
struct Problems {
    problems: Vec<Problem>,
}

pub(crate) fn errors(out: Out, source: &LogSource) -> Result<(), Failure> {
    let mut groups = HashMap::<(LogLevel, String), Problem>::new();
    entries(source, |entry| {
        if entry.level > LogLevel::Warn {
            return;
        }
        let time = entry.time.map(|t| t / 1_000_000);
        let problem = groups
            .entry((entry.level, entry.msg.clone()))
            .or_insert_with(|| Problem {
                level: entry.level,
                msg: entry.msg.clone(),
                count: 0,
                first: time,
                last: time,
                example: String::new(),
            });
        problem.count += 1;
        // Files may hold lines out of order, such as two hosts' logs joined.
        problem.first = match (problem.first, time) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if time >= problem.last {
            problem.last = time;
            problem.example = logfmt(&entry.fields);
        }
    })?;
    let mut problems: Vec<Problem> = groups.into_values().collect();
    problems.sort_by(|a, b| {
        (b.count, b.last)
            .cmp(&(a.count, a.last))
            .then_with(|| (a.level, &a.msg).cmp(&(b.level, &b.msg)))
    });
    out.emit(&Problems { problems }, |p| {
        if p.problems.is_empty() {
            return "no warnings or errors in range\n".to_owned();
        }
        let mut text = format!(
            "{:>6} {:<5} {:<19} message\n",
            "count", "level", "last (UTC)"
        );
        for problem in &p.problems {
            let _ = write!(
                text,
                "{:>6} {:<5} {:<19} {}",
                problem.count,
                problem.level.name(),
                problem
                    .last
                    .map_or_else(|| "-".to_owned(), |t| read::format_time(t * 1_000_000)),
                visible(&problem.msg)
            );
            if !problem.example.is_empty() {
                let _ = write!(text, "  [{}]", problem.example);
            }
            text.push('\n');
        }
        text
    })
}

/// Fields as `key=value`, quoted where logfmt needs it, [`visible`].
fn logfmt(fields: &[(String, String)]) -> String {
    let mut text = String::new();
    for (key, value) in fields {
        if !text.is_empty() {
            text.push(' ');
        }
        let bare = !value.is_empty()
            && value
                .chars()
                .all(|c| !c.is_whitespace() && c != '"' && c != '=');
        if bare {
            let _ = write!(text, "{key}={}", visible(value));
        } else {
            let _ = write!(text, "{key}=\"{}\"", visible(value).replace('"', "\\\""));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_keep_a_whole_part() {
        assert_eq!(size(0), "0 B");
        assert_eq!(size(1023), "1023 B");
        assert_eq!(size(1024), "1.0 KiB");
        assert_eq!(size(1536), "1.5 KiB");
        assert_eq!(size(3_843_753_144), "3.5 GiB");
        assert_eq!(size(u64::MAX), "16777215.9 TiB");
    }

    #[test]
    fn rows_rank_by_what_was_asked() {
        let row = Row {
            key: String::new(),
            count: 2,
            failed: 1,
            up: 3,
            down: 4,
        };
        assert_eq!(row.rank(TopSort::Count), (2, 7));
        assert_eq!(row.rank(TopSort::Bytes), (7, 2));
        assert_eq!(row.rank(TopSort::Failed), (1, 2));
    }

    #[test]
    fn hosts_lose_their_port_and_brackets() {
        assert_eq!(host_of("example.com:443"), "example.com");
        assert_eq!(host_of("192.0.2.1:53"), "192.0.2.1");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("plain"), "plain");
    }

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

    #[test]
    fn journal_records_keep_what_ssp_did_not_format() {
        let ours = journal_entry(
            r#"{"MESSAGE":"INFO stats tcp_new=3","PRIORITY":"6","__REALTIME_TIMESTAMP":"1796694042858976"}"#,
        )
        .unwrap();
        assert_eq!(ours.time, Some(1_796_694_042_858_976));
        assert_eq!(ours.number("tcp_new"), Some(3));
        let theirs = journal_entry(
            r#"{"MESSAGE":[115,115,112,58,32,255],"PRIORITY":"3","__REALTIME_TIMESTAMP":"1"}"#,
        )
        .unwrap();
        assert_eq!(theirs.level, LogLevel::Error);
        assert_eq!(theirs.msg, "ssp: \u{fffd}");
        assert_eq!(journal_entry(r#"{"PRIORITY":"3"}"#), None);
    }

    #[test]
    fn what_a_client_sent_is_shown_escaped() {
        let entry = read::parse(
            "INFO tcp closed id=1 peer=192.0.2.7:1 target=\"a\\u{1b}[2J.test:443\" \
             end=error error=\"\\u{202e}x\\ny\"",
        )
        .unwrap();
        let mut text = String::new();
        record_line(&mut text, &entry);
        assert_eq!(
            text,
            "- #1 192.0.2.7:1 a\\u{1b}[2J.test:443 error 0 B/0 B 0.0s: \\u{202e}x\\ny\n"
        );
        assert_eq!(logfmt(&entry.fields[2..3]), r"target=a\u{1b}[2J.test:443");
        assert_eq!(logfmt(&entry.fields[4..]), r#"error="\u{202e}x\ny""#);
        // Typed out rather than hidden: told apart by the doubled backslash.
        assert_eq!(visible(r"a\u{202e}"), r"a\\u{202e}");
        let quoted = [("m".to_owned(), "say \"hi\" \\".to_owned())];
        assert_eq!(logfmt(&quoted), r#"m="say \"hi\" \\""#);
    }

    #[test]
    fn a_record_shows_how_long_the_connect_took() {
        let line = |record| {
            let mut text = String::new();
            record_line(&mut text, &read::parse(record).unwrap());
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

    #[test]
    fn logfmt_quotes_what_needs_it() {
        let fields = [
            ("tag".to_owned(), "ads".to_owned()),
            ("error".to_owned(), "timed out".to_owned()),
        ];
        assert_eq!(logfmt(&fields), r#"tag=ads error="timed out""#);
    }
}
