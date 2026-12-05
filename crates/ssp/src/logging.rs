//! Logging to stderr, with a level that reloads can change.

use std::{
    fmt,
    os::{fd::AsFd, unix::fs::MetadataExt as _},
    sync::OnceLock,
};

use tracing::{Event, Level, Subscriber, level_filters::LevelFilter};
use tracing_subscriber::{
    Registry,
    fmt::{FmtContext, FormatEvent, FormatFields, format::Writer},
    layer::SubscriberExt as _,
    registry::LookupSpan,
    reload,
    util::SubscriberInitExt as _,
};

use crate::config::LogLevel;

static LEVEL: OnceLock<reload::Handle<LevelFilter, Registry>> = OnceLock::new();

fn filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// Installs the global subscriber. When stderr is the journal, lines carry
/// no timestamp (journald adds its own) and no colour, and start with their
/// syslog priority so `journalctl -p` can filter them.
pub fn init(level: LogLevel) {
    let (layer, handle) = reload::Layer::new(filter(level));
    let format = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr);
    let registry = tracing_subscriber::registry().with(layer);
    if is_journal(std::io::stderr()) {
        let plain = tracing_subscriber::fmt::format()
            .with_target(false)
            .without_time()
            .with_ansi(false);
        registry
            .with(format.with_ansi(false).event_format(Journal(plain)))
            .init();
    } else {
        registry.with(format).init();
    }
    let _ = LEVEL.set(handle);
}

/// Changes the level; does nothing when [`init`] was not called.
pub(crate) fn set_level(level: LogLevel) {
    if let Some(handle) = LEVEL.get() {
        let _ = handle.reload(filter(level));
    }
}

/// Whether `stream` (stdout or stderr) is the stream systemd connected to the
/// journal. `JOURNAL_STREAM` names that stream's device and inode; it is
/// inherited by children whose output may go elsewhere, so the two are
/// compared.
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

/// What to put in front of each line written to `stream` at `level`: the
/// priority prefix when it is the journal, else nothing.
#[must_use]
pub fn line_prefix(stream: impl AsFd, level: Level) -> &'static str {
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

/// Puts the priority prefix in front of every line of each event: journald
/// stores each line as an entry of its own.
struct Journal<F>(F);

impl<S, N, F> FormatEvent<S, N> for Journal<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut lines = Prefixed {
            inner: &mut writer,
            prefix: priority_prefix(*event.metadata().level()),
            line_start: true,
        };
        self.0.format_event(ctx, Writer::new(&mut lines), event)
    }
}

/// Writes `prefix` at the start of every line passing through.
struct Prefixed<'a, W> {
    inner: &'a mut W,
    prefix: &'static str,
    line_start: bool,
}

impl<W: fmt::Write> fmt::Write for Prefixed<'_, W> {
    fn write_str(&mut self, mut s: &str) -> fmt::Result {
        while !s.is_empty() {
            if self.line_start {
                self.inner.write_str(self.prefix)?;
            }
            let end = s.find('\n').map_or(s.len(), |i| i + 1);
            let (line, rest) = s.split_at(end);
            self.inner.write_str(line)?;
            self.line_start = line.ends_with('\n');
            s = rest;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn every_line_gets_the_prefix_however_it_is_split() {
        let mut out = String::new();
        let mut lines = Prefixed {
            inner: &mut out,
            prefix: "<3>",
            line_start: true,
        };
        for piece in ["ERROR a", "\nb\n", "", "c", "\n"] {
            lines.write_str(piece).unwrap();
        }
        assert_eq!(out, "<3>ERROR a\n<3>b\n<3>c\n");
    }
}
