//! Reading log lines back: the logfmt text and JSON that [`super`] writes,
//! for `ssp log`.

use serde::Deserialize;
use serde_json::Value;

use super::{logfmt_value, visible};
use crate::config::LogLevel;

/// One event read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Unix microseconds, when the line says.
    pub time: Option<u64>,
    pub level: LogLevel,
    pub msg: String,
    /// In the order written; numbers as their decimal text.
    pub fields: Vec<(String, String)>,
}

impl Entry {
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// A field that holds a whole number.
    #[must_use]
    pub fn number(&self, key: &str) -> Option<u64> {
        self.get(key)?.parse().ok()
    }

    /// Unix seconds, when the line says.
    #[must_use]
    pub fn secs(&self) -> Option<u64> {
        self.time.map(|micros| micros / 1_000_000)
    }

    /// The fields as a text line writes them; names, which a JSON line may
    /// spell with any character, are [`visible`].
    #[must_use]
    pub fn logfmt(&self) -> String {
        let mut text = String::new();
        for (key, value) in &self.fields {
            if !text.is_empty() {
                text.push(' ');
            }
            text.push_str(&visible(key));
            text.push('=');
            let _ = logfmt_value(&mut text, value);
        }
        text
    }
}

/// Reads a line in either format; `None` for anything else, such as a
/// line another program wrote.
#[must_use]
pub fn parse(line: &str) -> Option<Entry> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.starts_with('{') {
        parse_json(line)
    } else {
        parse_text(line)
    }
}

fn parse_json(line: &str) -> Option<Entry> {
    let Ordered(object) = serde_json::from_str(line).ok()?;
    let text = |key: &str| {
        object
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| v.as_str())
    };
    let mut entry = Entry {
        time: None,
        level: LogLevel::from_name(text("level")?)?,
        msg: text("msg")?.to_owned(),
        fields: Vec::new(),
    };
    for (key, value) in object {
        match key.as_str() {
            "time" => entry.time = value.as_str().and_then(parse_time),
            "level" | "msg" => {}
            _ => {
                let value = match value {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
                entry.fields.push((key, value));
            }
        }
    }
    Some(entry)
}

/// A JSON object's members in the order written; `serde_json::Map` sorts them.
#[derive(Deserialize)]
#[serde(transparent)]
struct Ordered(#[serde(with = "crate::in_order")] Vec<(String, Value)>);

fn parse_text(line: &str) -> Option<Entry> {
    let (first, rest) = line.split_once(' ').unwrap_or((line, ""));
    let (time, level, rest) = match parse_time(first) {
        Some(time) => {
            let (level, rest) = rest.split_once(' ').unwrap_or((rest, ""));
            (Some(time), level, rest)
        }
        None => (None, first, rest),
    };
    // In capitals, which other programs' lines rarely start with.
    let level = LogLevel::ALL
        .into_iter()
        .find(|l| l.name().to_ascii_uppercase() == level)?;
    let (msg, fields) = if let Some(quoted) = rest.strip_prefix('"') {
        let (msg, after) = unquote(quoted)?;
        (msg, after)
    } else {
        let start = fields_start(rest);
        (rest[..start].trim_end().to_owned(), &rest[start..])
    };
    Some(Entry {
        time,
        level,
        msg,
        fields: parse_fields(fields),
    })
}

/// Where the fields begin: the first word that is `key=`. A bare message
/// holds no `=`; one that would is quoted.
fn fields_start(rest: &str) -> usize {
    let mut at = 0;
    for word in rest.split(' ') {
        if key_len(word).is_some() {
            return at;
        }
        at += word.len() + 1;
    }
    rest.len()
}

/// The length of the key when `s` starts with `key=`.
fn key_len(s: &str) -> Option<usize> {
    let end = s.find('=')?;
    let key = &s[..end];
    let mut chars = key.chars();
    let first = chars.next()?;
    let valid = (first.is_ascii_lowercase() || first == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    valid.then_some(end)
}

/// `key=value` pairs, values bare or quoted; stops at anything else.
fn parse_fields(mut s: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    loop {
        s = s.trim_start_matches(' ');
        let Some(end) = key_len(s) else {
            return fields;
        };
        let key = s[..end].to_owned();
        s = &s[end + 1..];
        let value = if let Some(quoted) = s.strip_prefix('"') {
            let Some((value, rest)) = unquote(quoted) else {
                return fields;
            };
            s = rest;
            value
        } else {
            let end = s.find(' ').unwrap_or(s.len());
            let value = s[..end].to_owned();
            s = &s[end..];
            value
        };
        fields.push((key, value));
    }
}

/// A quoted value up to its closing quote, and what follows it.
fn unquote(s: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Some((value, &s[i + 1..])),
            '\\' => match chars.next()?.1 {
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                'u' => {
                    let rest = &s[i + 2..];
                    let hex = rest.strip_prefix('{')?.split_once('}')?.0;
                    value.push(char::from_u32(u32::from_str_radix(hex, 16).ok()?)?);
                    for _ in 0..hex.len() + 2 {
                        chars.next();
                    }
                }
                other => value.push(other),
            },
            c => value.push(c),
        }
    }
    None
}

/// Unix microseconds of `YYYY-MM-DD[T ]HH:MM[:SS[.fraction]][Z]`, read as
/// UTC, from 1970 on.
#[must_use]
pub fn parse_time(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z').unwrap_or(text);
    let (date, clock) = text.split_at_checked(10)?;
    let clock = clock.strip_prefix(['T', ' '])?;
    let mut ymd = date.split('-');
    let year = digits(ymd.next()?, 4)?;
    let month = digits(ymd.next()?, 2)?;
    let day = digits(ymd.next()?, 2)?;
    // Checked before the arithmetic, which needs a day from 1 on.
    if ymd.next().is_some() || year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }
    let (clock, fraction) = match clock.split_once('.') {
        Some((_, "")) => return None,
        Some((clock, fraction)) => (clock, fraction),
        None => (clock, ""),
    };
    let mut hms = clock.split(':').map(|p| digits(p, 2));
    let (hour, minute) = (hms.next()??, hms.next()??);
    let second = hms.next().unwrap_or(Some(0))?;
    if hms.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let micros = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(6)
        .fold(0, |n, b| n * 10 + u64::from(b - b'0'));
    Some(((days * 24 + hour) * 60 + minute) * 60_000_000 + second * 1_000_000 + micros)
}

/// Exactly `width` ASCII digits; `str::parse` would also take a sign.
fn digits(text: &str, width: usize) -> Option<u64> {
    if text.len() != width || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Unix seconds as `YYYY-MM-DD HH:MM:SS` in UTC.
#[must_use]
pub fn format_time(secs: u64) -> String {
    let (y, m, d) = civil_from_days(secs / 86_400);
    let s = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm), for years from 1970.
const fn days_from_civil(y: u64, m: u64, d: u64) -> u64 {
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_read_back() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_time("2026-12-08T01:40:42.858976Z"),
            Some(1_796_694_042_858_976)
        );
        assert_eq!(parse_time("2026-12-08 01:40"), Some(1_796_694_000_000_000));
        assert_eq!(
            parse_time("1970-01-31T23:59:59Z"),
            Some((30 * 86_400 + 86_399) * 1_000_000)
        );
        assert_eq!(
            parse_time("2024-02-29T12:00:00.5Z"),
            Some(1_709_208_000_500_000)
        );
        for bad in [
            "2023-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-08T24:00:00Z",
            "2026-12-08T01:60",
            "2026-12-08T01:00:60",
            "2026-12-08T1:00",
            "2026-12-08",
            "1969-12-31T23:59:59Z",
            "2026-12-08T01:00:00.Z",
            "2026-12-08T01:00:00.1x",
            "2026-03-00T00:00",
            "1970-01-00T00:00",
            "2026-01-32T00:00",
            "2026-12-08T+1:00",
            "2026-+1-08T00:00",
            "INFO",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
        assert_eq!(format_time(1_796_694_042), "2026-12-08 01:40:42");
        for days in [0, 59, 60, 365, 10_957, 20_430, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn text_lines_read_back_with_their_fields() {
        let line = "2026-12-08T01:40:42.858976Z INFO tcp closed id=7 target=example.com:443 \
                    error=\"reset by \\\"peer\\\"\\n=\\\\ \\u{7}\" empty=\"\" up=0";
        let entry = parse(line).unwrap();
        assert_eq!(entry.time, Some(1_796_694_042_858_976));
        assert_eq!(entry.level, LogLevel::Info);
        assert_eq!(entry.msg, "tcp closed");
        assert_eq!(entry.number("id"), Some(7));
        assert_eq!(entry.get("target"), Some("example.com:443"));
        assert_eq!(entry.get("error"), Some("reset by \"peer\"\n=\\ \u{7}"));
        assert_eq!(entry.get("empty"), Some(""));
        assert_eq!(entry.number("up"), Some(0));
        // Under journald: no time; a message without fields.
        let entry = parse("WARN reload failed, keeping the running configuration").unwrap();
        assert_eq!((entry.time, entry.level), (None, LogLevel::Warn));
        assert_eq!(
            entry.msg,
            "reload failed, keeping the running configuration"
        );
        assert_eq!(entry.fields, Vec::<(String, String)>::new());
        for other in ["", "ok", "1 | listen = [", "warning: config \"x\": y"] {
            assert_eq!(parse(other), None, "{other}");
        }
    }

    #[test]
    fn json_lines_read_back_with_their_fields() {
        let line = r#"{"time":"2026-12-08T01:40:42.858976Z","level":"warn","msg":"stats","tcp_open":3,"udp_rejected":"auth=2 limit=1","rss":null}"#;
        let entry = parse(line).unwrap();
        assert_eq!(entry.time, Some(1_796_694_042_858_976));
        assert_eq!(entry.level, LogLevel::Warn);
        assert_eq!(entry.msg, "stats");
        assert_eq!(entry.number("tcp_open"), Some(3));
        assert_eq!(entry.get("udp_rejected"), Some("auth=2 limit=1"));
        assert_eq!(entry.get("rss"), Some("null"));
        assert_eq!(parse(r#"{"msg":"no level"}"#), None);
        assert_eq!(parse("{not json"), None);
    }

    #[test]
    fn fields_are_written_back_as_they_were_read() {
        for fields in [
            r#"id=1 peer=192.0.2.7:1 target="a\u{1b}[2J.test:443" end=error"#,
            r#"error="\u{202e}x\ny" tag=ads why="timed out" said="say \"hi\" \\""#,
        ] {
            let entry = parse(&format!("INFO tcp closed {fields}")).unwrap();
            assert_eq!(entry.logfmt(), fields);
        }
    }

    #[test]
    fn hidden_characters_in_a_field_name_are_escaped() {
        let line = serde_json::json!({"level": "warn", "msg": "x", "\u{1b}[2J\u{202e}": "v"});
        let entry = parse(&line.to_string()).unwrap();
        assert_eq!(entry.logfmt(), r"\u{1b}[2J\u{202e}=v");
    }
}
