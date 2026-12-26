//! Logging to stderr, one event per line: logfmt text or JSON. Level, format
//! and the access records follow the configuration on every reload.
//!
//! Field names and values are an interface for anything that parses the log.

use std::{
    borrow::Cow,
    fmt::{self, Write as _},
    os::{fd::AsFd, unix::fs::MetadataExt as _},
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use serde::{Serialize, Serializer, ser::SerializeMap as _};
use serde_json::Value;
use tracing::{
    Event, Level, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
};
use tracing_subscriber::{
    Registry,
    fmt::{
        FmtContext, FormatEvent, FormatFields,
        format::Writer,
        time::{FormatTime as _, SystemTime},
    },
    layer::SubscriberExt as _,
    registry::LookupSpan,
    reload,
    util::SubscriberInitExt as _,
};

use crate::config::{LogConfig, LogFormat, LogLevel};

pub mod read;

static LEVEL: OnceLock<reload::Handle<LevelFilter, Registry>> = OnceLock::new();
static JSON: AtomicBool = AtomicBool::new(false);
static ACCESS: AtomicBool = AtomicBool::new(false);

/// Logs an access record: at info when `log.access` is on, else at debug.
macro_rules! access {
    ($($event:tt)+) => {
        if $crate::logging::access_on() {
            ::tracing::info!($($event)+)
        } else {
            ::tracing::debug!($($event)+)
        }
    };
}
pub(crate) use access;

fn filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// Installs the global subscriber. When stderr is the journal, text lines
/// carry no timestamp (journald adds its own) and every line starts with its
/// syslog priority, so `journalctl -p` can filter them.
pub fn init(config: &LogConfig) {
    let (level, handle) = reload::Layer::new(filter(config.level));
    let lines = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .event_format(Line {
            journal: is_journal(std::io::stderr()),
        });
    tracing_subscriber::registry()
        .with(level)
        .with(lines)
        .init();
    let _ = LEVEL.set(handle);
    apply(config);
}

/// Applies the format and the access switch; the level is the caller's,
/// since `ssp log level` can hold it apart from the configuration.
pub(crate) fn apply(config: &LogConfig) {
    JSON.store(config.format == LogFormat::Json, Ordering::Relaxed);
    ACCESS.store(config.access, Ordering::Relaxed);
}

/// Changes the level; does nothing when [`init`] was not called.
pub(crate) fn set_level(level: LogLevel) {
    if let Some(handle) = LEVEL.get() {
        let _ = handle.reload(filter(level));
    }
}

/// Whether access records are logged at info.
pub(crate) fn access_on() -> bool {
    ACCESS.load(Ordering::Relaxed)
}

/// Whole milliseconds, as durations are logged.
pub(crate) fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Whether `stream` is the one systemd connected to the journal.
/// `JOURNAL_STREAM` names that stream's device and inode; it is inherited by
/// children whose output may go elsewhere, so the two are compared.
fn is_journal(stream: impl AsFd) -> bool {
    let Some(named) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let Some((dev, ino)) = named.to_str().and_then(|s| s.split_once(':')) else {
        return false;
    };
    let Ok(fd) = stream.as_fd().try_clone_to_owned() else {
        return false;
    };
    let Ok(metadata) = std::fs::File::from(fd).metadata() else {
        return false;
    };
    dev.parse() == Ok(metadata.dev()) && ino.parse() == Ok(metadata.ino())
}

/// What to put in front of each line of an error written to stderr: the
/// priority prefix when it is the journal, else nothing.
#[must_use]
pub fn error_prefix() -> &'static str {
    prefix(std::io::stderr(), Level::ERROR)
}

/// The same for a warning written to stdout.
#[must_use]
pub fn warning_prefix() -> &'static str {
    prefix(std::io::stdout(), Level::WARN)
}

fn prefix(stream: impl AsFd, level: Level) -> &'static str {
    if is_journal(stream) {
        priority_prefix(level)
    } else {
        ""
    }
}

/// The `sd-daemon(3)` prefix journald reads a line's priority from. It
/// applies to one line only.
const fn priority_prefix(level: Level) -> &'static str {
    match level {
        Level::ERROR => "<3>",
        Level::WARN => "<4>",
        Level::INFO => "<6>",
        Level::DEBUG | Level::TRACE => "<7>",
    }
}

/// Formats an event as one line: logfmt text (`time LEVEL message
/// key=value...`) or a JSON object (`time`, `level`, `msg`, then the
/// fields). Under journald the line starts with its priority prefix.
struct Line {
    journal: bool,
}

impl<S, N> FormatEvent<S, N> for Line
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let level = *event.metadata().level();
        let json = JSON.load(Ordering::Relaxed);
        // journald stamps text lines itself; JSON keeps its own for tools
        // that read the message alone.
        let mut time = String::new();
        if json || !self.journal {
            SystemTime.format_time(&mut Writer::new(&mut time))?;
        }
        let line = Record {
            time: &time,
            level,
            fields: &fields,
        };
        if self.journal {
            writer.write_str(priority_prefix(level))?;
        }
        line.write(&mut writer, json)
    }
}

/// One event, ready to write.
struct Record<'a> {
    /// Empty when the line carries no timestamp.
    time: &'a str,
    level: Level,
    fields: &'a Fields,
}

impl Record<'_> {
    fn write(&self, w: &mut impl fmt::Write, json: bool) -> fmt::Result {
        if json {
            self.write_json(w)
        } else {
            self.write_text(w)
        }
    }

    fn write_text(&self, w: &mut impl fmt::Write) -> fmt::Result {
        if !self.time.is_empty() {
            write!(w, "{} ", self.time)?;
        }
        w.write_str(self.level.as_str())?;
        if !self.fields.message.is_empty() {
            w.write_char(' ')?;
            logfmt_message(w, &self.fields.message)?;
        }
        for (name, value) in &self.fields.values {
            write!(w, " {name}=")?;
            match value {
                Value::String(s) => logfmt_value(w, s)?,
                number => write!(w, "{number}")?,
            }
        }
        w.write_char('\n')
    }

    fn write_json(&self, w: &mut impl fmt::Write) -> fmt::Result {
        let line = serde_json::to_string(self).map_err(|_| fmt::Error)?;
        writeln!(w, "{}", visible_json(&line))
    }
}

/// `json` with the characters a terminal would hide or obey escaped, which
/// JSON leaves as they are except for some control characters. It reads back
/// the same.
#[must_use]
pub fn visible_json(json: &str) -> String {
    let mut shown = String::with_capacity(json.len());
    for c in json.chars() {
        if hidden(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(shown, "\\u{unit:04x}");
            }
        } else {
            shown.push(c);
        }
    }
    shown
}

impl Serialize for Record<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut line = serializer.serialize_map(None)?;
        line.serialize_entry("time", self.time)?;
        line.serialize_entry("level", &self.level.as_str().to_ascii_lowercase())?;
        line.serialize_entry("msg", &self.fields.message)?;
        for (name, value) in &self.fields.values {
            line.serialize_entry(name, value)?;
        }
        line.end()
    }
}

/// An event's message and its other fields, in the order written.
#[derive(Debug, Default)]
struct Fields {
    message: String,
    values: Vec<(&'static str, Value)>,
}

impl Fields {
    fn push(&mut self, field: &Field, value: impl Into<Value>) {
        self.values.push((field.name(), value.into()));
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            self.push(field, format!("{value:?}"));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.push(field, value);
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.push(field, value);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push(field, value);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push(field, value);
    }
}

/// Characters a text line writes as escapes: control characters, which
/// could end the line, and those a terminal shows as nothing or that
/// reorder the text around them (zero-width, bidirectional and line or
/// paragraph separators), which could make a line read as something else.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            // Unicode format characters (Cf), line and paragraph separators,
            // variation selectors, the grapheme joiner, the blank Braille
            // pattern, the Hangul fillers and the inherent Khmer vowels.
            '\u{00ad}'
                | '\u{034f}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}'
        )
}

/// A logfmt value: bare when it is a run of shown characters other than
/// whitespace, `"` and `=`, else quoted.
pub(crate) fn logfmt_value(w: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let bare = !s.is_empty()
        && s.chars()
            .all(|c| !c.is_whitespace() && !hidden(c) && c != '"' && c != '=');
    if bare { w.write_str(s) } else { quoted(w, s) }
}

/// The message: bare unless it starts with `"` or holds `=` or a
/// [`hidden`] character, so a reader can tell where it ends and the fields
/// begin; else quoted.
fn logfmt_message(w: &mut impl fmt::Write, s: &str) -> fmt::Result {
    let bare = !s.starts_with('"') && s.chars().all(|c| !hidden(c) && c != '=');
    if bare { w.write_str(s) } else { quoted(w, s) }
}

/// `s` for a terminal: `\` and [`hidden`] characters as the escapes a
/// text line uses, so text read back from a log cannot move the cursor or reorder
/// what is shown around it.
#[must_use]
pub fn visible(s: &str) -> Cow<'_, str> {
    if !s.chars().any(|c| c == '\\' || hidden(c)) {
        return Cow::Borrowed(s);
    }
    let mut shown = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        let _ = escaped(&mut shown, c);
    }
    Cow::Owned(shown)
}

/// `s` in quotes, with `\`, `"` and [`hidden`] characters escaped.
fn quoted(w: &mut impl fmt::Write, s: &str) -> fmt::Result {
    w.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => w.write_str("\\\"")?,
            c => escaped(w, c)?,
        }
    }
    w.write_char('"')
}

/// `c`, as an escape when it is `\` or [`hidden`]: a bare `\` would make a
/// literal `\u{202e}` read as an escaped one.
fn escaped(w: &mut impl fmt::Write, c: char) -> fmt::Result {
    match c {
        '\\' => w.write_str("\\\\"),
        '\n' => w.write_str("\\n"),
        '\r' => w.write_str("\\r"),
        '\t' => w.write_str("\\t"),
        c if hidden(c) => write!(w, "\\u{{{:x}}}", u32::from(c)),
        c => w.write_char(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(fields: &Fields, json: bool) -> String {
        let mut out = String::new();
        Record {
            time: "2026-12-08T00:00:00.000000Z",
            level: Level::INFO,
            fields,
        }
        .write(&mut out, json)
        .unwrap();
        out
    }

    fn sample() -> Fields {
        Fields {
            message: "tcp closed".to_owned(),
            values: vec![
                ("id", 7.into()),
                ("target", "example.com:443".into()),
                ("error", "reset by \"peer\"\n=\\".into()),
                ("empty", "".into()),
            ],
        }
    }

    #[test]
    fn text_is_logfmt_with_values_quoted_only_when_needed() {
        assert_eq!(
            record(&sample(), false),
            "2026-12-08T00:00:00.000000Z INFO tcp closed id=7 target=example.com:443 \
             error=\"reset by \\\"peer\\\"\\n=\\\\\" empty=\"\"\n"
        );
    }

    #[test]
    fn json_is_one_object_per_line_with_numbers_bare() {
        let line = record(&sample(), true);
        assert_eq!(line.matches('\n').count(), 1);
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["level"], "info");
        assert_eq!(value["msg"], "tcp closed");
        assert_eq!(value["id"], 7);
        assert_eq!(value["error"], "reset by \"peer\"\n=\\");
        assert_eq!(value["empty"], "");
    }

    #[test]
    fn what_is_written_reads_back() {
        let mut quoted = sample();
        quoted.message = "config \"a b=c\": \u{202e}gone\n".to_owned();
        for (fields, json) in [(sample(), false), (sample(), true), (quoted, false)] {
            let entry = read::parse(&record(&fields, json)).unwrap();
            assert_eq!(entry.msg, fields.message, "json: {json}");
            assert_eq!(entry.level, LogLevel::Info);
            assert!(entry.time.is_some());
            let want: Vec<(String, String)> = fields
                .values
                .iter()
                .map(|(k, v)| {
                    let v = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
                    ((*k).to_owned(), v)
                })
                .collect();
            assert_eq!(entry.fields, want, "json: {json}");
        }
    }

    #[test]
    fn json_escapes_every_control_character() {
        let fields = Fields {
            message: (0u8..0x20).map(char::from).collect(),
            values: Vec::new(),
        };
        let line = record(&fields, true);
        assert_eq!(line.matches('\n').count(), 1);
        assert_eq!(read::parse(&line).unwrap().msg, fields.message);
    }

    #[test]
    fn text_without_a_time_starts_with_the_level() {
        let fields = Fields {
            message: "serving".to_owned(),
            values: Vec::new(),
        };
        let mut out = String::new();
        Record {
            time: "",
            level: Level::WARN,
            fields: &fields,
        }
        .write(&mut out, false)
        .unwrap();
        assert_eq!(out, "WARN serving\n");
    }

    #[test]
    fn text_keeps_a_multi_line_message_on_one_line() {
        let fields = Fields {
            message: "reload failed:\n1 | listen = [\r\t".to_owned(),
            values: Vec::new(),
        };
        assert_eq!(
            record(&fields, false),
            "2026-12-08T00:00:00.000000Z INFO \"reload failed:\\n1 | listen = [\\r\\t\"\n"
        );
    }

    #[test]
    fn a_message_is_quoted_only_when_it_could_pass_for_fields() {
        let line = |message: &str| {
            let fields = Fields {
                message: message.to_owned(),
                values: vec![("id", 1.into())],
            };
            record(&fields, false)
        };
        let start = "2026-12-08T00:00:00.000000Z INFO ";
        assert_eq!(
            line("config \"x\": unreadable"),
            format!("{start}config \"x\": unreadable id=1\n")
        );
        assert_eq!(
            line("config \"a b=c\": unreadable"),
            format!("{start}\"config \\\"a b=c\\\": unreadable\" id=1\n")
        );
        assert_eq!(
            line("\"x\" gone"),
            format!("{start}\"\\\"x\\\" gone\" id=1\n")
        );
        assert_eq!(line("a\\nb"), format!("{start}a\\nb id=1\n"));
    }

    #[test]
    fn text_escapes_what_a_terminal_would_hide_or_reorder() {
        let fields = Fields {
            message: "a\u{202e}b".to_owned(),
            values: vec![
                ("target", "\u{202e}moc.elpmaxe:443".into()),
                ("zero", "a\u{200b}b\u{2028}\u{7f}\u{e0041}".into()),
                ("name", "例子.测试".into()),
            ],
        };
        assert_eq!(
            record(&fields, false),
            "2026-12-08T00:00:00.000000Z INFO \"a\\u{202e}b\" \
             target=\"\\u{202e}moc.elpmaxe:443\" zero=\"a\\u{200b}b\\u{2028}\\u{7f}\\u{e0041}\" \
             name=例子.测试\n"
        );
    }

    #[test]
    fn json_escapes_what_a_terminal_would_not_show() {
        let text = "a\u{202e}b\u{e0100}c\u{fe0f}é";
        let fields = Fields {
            message: "tcp closed".to_owned(),
            values: vec![("target", text.into())],
        };
        let line = record(&fields, true);
        let escaped = ["a", "u202eb", "udb40", "udd00c", "ufe0fé"].join("\\");
        assert!(line.contains(&escaped), "{line}");
        let read: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(read["target"], text);
    }

    #[test]
    fn visible_tells_a_hidden_character_from_its_escape_typed_out() {
        assert_eq!(visible("a\u{202e}"), r"a\u{202e}");
        assert_eq!(visible(r"a\u{202e}"), r"a\\u{202e}");
    }
}
