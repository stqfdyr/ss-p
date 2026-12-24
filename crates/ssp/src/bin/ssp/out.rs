//! Results on stdout, errors on stderr, exit codes; JSON with `--json`.

use std::{fmt, io::Write as _, process::ExitCode};

use serde::Serialize;
use serde_json::{Map, Value};
use ssp::{client, keys, logging};
use tracing::Level;

/// Why a command failed; each kind has its exit status.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The command ran and failed: exit 1.
    Failed(String),
    /// The command line is wrong: exit 2, with clap's message.
    Usage(String),
    /// The running server could not be reached: exit 3.
    Unreachable(String),
    /// A failure with fields a script can read beside the message, such as
    /// what was done before it; JSON output only. Made by [`Failure::with`].
    Detailed(Box<Failure>, Map<String, Value>),
    /// The result, already printed, says what failed: exit 1, nothing more.
    Reported,
    /// The result, already printed, says the running server could not be
    /// reached: exit 3, nothing more.
    ReportedUnreachable,
}

impl Failure {
    /// This failure, with `detail` beside its kind and message.
    pub(crate) fn with(self, detail: Map<String, Value>) -> Self {
        Self::Detailed(Box::new(self), detail)
    }

    fn kind(&self) -> &'static str {
        match self {
            Self::Failed(_) | Self::Reported => "failed",
            Self::Usage(_) => "usage",
            Self::Unreachable(_) | Self::ReportedUnreachable => "unreachable",
            Self::Detailed(failure, _) => failure.kind(),
        }
    }

    fn code(&self) -> u8 {
        match self {
            Self::Failed(_) | Self::Reported => 1,
            Self::Usage(_) => 2,
            Self::Unreachable(_) | Self::ReportedUnreachable => 3,
            Self::Detailed(failure, _) => failure.code(),
        }
    }

    /// The same failure, with `more` after its message.
    pub(crate) fn and(self, more: &str) -> Self {
        match self {
            Self::Failed(m) => Self::Failed(m + more),
            Self::Usage(m) => Self::Usage(m + more),
            Self::Unreachable(m) => Self::Unreachable(m + more),
            Self::Detailed(failure, detail) => Self::Detailed(Box::new(failure.and(more)), detail),
            Self::Reported => Self::Reported,
            Self::ReportedUnreachable => Self::ReportedUnreachable,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Failed(message) | Self::Usage(message) | Self::Unreachable(message) => message,
            Self::Detailed(failure, _) => failure.message(),
            Self::Reported | Self::ReportedUnreachable => "",
        }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::Failed(message.to_owned())
    }
}

impl From<keys::Error> for Failure {
    fn from(e: keys::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

impl From<client::Error> for Failure {
    fn from(e: client::Error) -> Self {
        match e {
            client::Error::Unreachable(m) => Self::Unreachable(m),
            client::Error::Unsent(m) | client::Error::Refused(m) | client::Error::Failed(m) => {
                Self::Failed(m)
            }
        }
    }
}

/// `items` with `separator` between them.
pub(crate) fn join<T: fmt::Display>(items: impl IntoIterator<Item = T>, separator: &str) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    items.join(separator)
}

/// Bytes in the largest binary unit that keeps a whole part.
pub(crate) fn size(bytes: u64) -> String {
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

/// Exit status when stdout's reader went away (`ssp conns | head`): the
/// shell's for a process killed by SIGPIPE, which Rust ignores.
const BROKEN_PIPE: i32 = 128 + 13;

/// Writes `text` to stdout. A reader that went away ends the process
/// quietly, as SIGPIPE would; any other failure to write ends it with 1.
pub(crate) fn print(text: &str) {
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(BROKEN_PIPE);
        }
        let prefix = logging::line_prefix(std::io::stderr(), Level::ERROR);
        let _ = writeln!(
            std::io::stderr().lock(),
            "{prefix}ssp: writing the result: {e}"
        );
        std::process::exit(1);
    }
}

/// How results are printed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Out {
    pub(crate) json: bool,
}

impl Out {
    /// Prints a result: `value` as one line of JSON, or the text `text` makes of it.
    pub(crate) fn emit<T: Serialize>(
        self,
        value: &T,
        text: impl FnOnce(&T) -> String,
    ) -> Result<(), Failure> {
        if self.json {
            let line = serde_json::to_string(value)
                .map_err(|e| Failure::Failed(format!("encoding the result: {e}")))?;
            print(&(line + "\n"));
        } else {
            print(&text(value));
        }
        Ok(())
    }

    /// Reports a failure and gives its exit status. Errors are printed here
    /// and only here; under journald every line of a multi-line one carries
    /// the error priority.
    pub(crate) fn fail(self, failure: &Failure) -> ExitCode {
        if matches!(failure, Failure::Reported | Failure::ReportedUnreachable) {
            return ExitCode::from(failure.code());
        }
        let message = failure.message();
        if self.json {
            let mut error = match failure {
                Failure::Detailed(_, detail) => detail.clone(),
                _ => Map::new(),
            };
            error.insert("kind".to_owned(), failure.kind().into());
            error.insert("message".to_owned(), message.trim_end().into());
            print(&format!("{}\n", serde_json::json!({ "error": error })));
        } else {
            let prefix = logging::line_prefix(std::io::stderr(), Level::ERROR);
            let text = match failure {
                Failure::Usage(_) => message.trim_end().to_owned(),
                _ => format!("ssp: {message}"),
            };
            let mut stderr = std::io::stderr().lock();
            for line in text.lines() {
                let _ = writeln!(stderr, "{prefix}{line}");
            }
        }
        ExitCode::from(failure.code())
    }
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
}
