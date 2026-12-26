//! Where the entries come from: the unit's journal, a file, or stdin.

use std::{
    io::{self, BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
};

use serde::Deserialize;
use ssp::{
    STATS_INTERVAL,
    config::LogLevel,
    logging::read::{self, Entry},
};

use super::STATS;
use crate::{cli::LogSource, out::Failure};

/// Calls `each` with every entry of the source within `--since` and
/// `--until`, oldest first. With either given, an entry without a time
/// is outside. A `stats` line has the middle of the time it covers for its
/// time, so that it counts where most of that is.
pub(super) fn entries(source: &LogSource, mut each: impl FnMut(Entry)) -> Result<(), Failure> {
    let ranged = source.since.is_some() || source.until.is_some();
    let mut within = |mut entry: Entry| {
        if entry.msg == STATS {
            let covers = entry.number("interval_s").unwrap_or(0);
            let half = covers.saturating_mul(1_000_000) / 2;
            entry.time = entry.time.map(|t| t.saturating_sub(half));
        }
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
                .map_err(|e| Failure::failed(format!("{}: {e}", path.display())))?;
            lines(BufReader::new(file), &mut within, any_entry)
        }
        None => journal(source, &mut within),
    }
    .map_err(|e| Failure::failed(format!("reading the log: {e}")))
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
        // A `stats` line is written half an interval after its time.
        let last = until.div_ceil(1_000_000) + STATS_INTERVAL.as_secs();
        command.arg(format!("--until=@{last}"));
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
