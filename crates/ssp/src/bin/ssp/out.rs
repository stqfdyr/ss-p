//! Results on stdout, errors on stderr, exit codes; JSON with `--json`.

use std::{fmt, io::Write as _, path::Path, process::ExitCode};

use serde::Serialize;
use serde_json::{Map, Value};
use ssp::{client, keys, logging, mask};

/// How a command failed; each kind has its exit status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The command ran and failed.
    Failed,
    /// The command line is wrong.
    Usage,
    /// The running server could not be reached.
    Unreachable,
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Usage => "usage",
            Self::Unreachable => "unreachable",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Failed => 1,
            Self::Usage => 2,
            Self::Unreachable => 3,
        }
    }
}

/// Why a command failed.
#[derive(Debug)]
pub(crate) struct Failure {
    kind: Kind,
    /// `None` when the result, already printed, says what failed.
    message: Option<String>,
    /// Fields a script can read beside the message, such as what was done
    /// before the failure; JSON output only.
    detail: Map<String, Value>,
}

impl Failure {
    fn new(kind: Kind, message: String) -> Self {
        Self {
            kind,
            message: Some(message),
            detail: Map::new(),
        }
    }

    pub(crate) fn failed(message: impl Into<String>) -> Self {
        Self::new(Kind::Failed, message.into())
    }

    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::new(Kind::Usage, message.into())
    }

    /// The command failed, and its result, already printed, says how.
    pub(crate) fn reported() -> Self {
        Self {
            kind: Kind::Failed,
            message: None,
            detail: Map::new(),
        }
    }

    /// The same failure, its message already printed with the result.
    pub(crate) fn printed(self) -> Self {
        Self {
            message: None,
            ..self
        }
    }

    /// The same failure, with `more` after its message.
    pub(crate) fn and(mut self, more: &str) -> Self {
        self.message = self.message.map(|message| message + more);
        self
    }

    /// The same failure, with `detail` beside its message.
    pub(crate) fn with(self, detail: Map<String, Value>) -> Self {
        Self { detail, ..self }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::failed(message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        Self::failed(message)
    }
}

impl From<keys::Error> for Failure {
    fn from(e: keys::Error) -> Self {
        Self::failed(e.to_string())
    }
}

impl From<client::Error> for Failure {
    fn from(e: client::Error) -> Self {
        match e {
            client::Error::Unreachable(m) => Self::new(Kind::Unreachable, m),
            client::Error::Unsent(m) | client::Error::Refused(m) | client::Error::Failed(m) => {
                Self::failed(m)
            }
        }
    }
}

/// The fields of `value`, to go with an error; empty if it is not an object.
pub(crate) fn detail<T: Serialize>(value: &T) -> serde_json::Map<String, serde_json::Value> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(fields)) => fields,
        _ => serde_json::Map::new(),
    }
}

/// `items` with `separator` between them.
pub(crate) fn join<T: fmt::Display>(items: impl IntoIterator<Item = T>, separator: &str) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    items.join(separator)
}

/// `text` for a terminal, each line [`logging::visible`].
pub(crate) fn visible_lines(text: &str) -> String {
    join(text.lines().map(logging::visible), "\n")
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
        let prefix = logging::error_prefix();
        let _ = writeln!(
            std::io::stderr().lock(),
            "{prefix}ssp: writing the result: {e}"
        );
        std::process::exit(1);
    }
}

/// `message` without the PSK. One given by mistake for something else on the
/// command line or in `SSP_CONFIG`, which `message` may repeat, is known in
/// more forms than one in other text; the path of a file there is may stay.
pub(crate) fn without_key(message: &str) -> String {
    let path = std::env::var_os("SSP_CONFIG");
    let given = std::env::args_os().skip(1).chain(path);
    let mut shown = message.to_owned();
    for argument in given.filter_map(|given| given.into_string().ok()) {
        let given = given_in(&argument);
        if mask::may_hold_key(given) && !mask::is_file(given, Path::new("")) {
            shown = shown.replace(given, &mask::psk(given));
        }
    }
    mask::within(&shown)
}

/// The value in `--name=value` or `-nvalue`, or the whole of another argument.
fn given_in(argument: &str) -> &str {
    match argument.strip_prefix("--") {
        Some(option) => option.split_once('=').map_or(argument, |(_, value)| value),
        None if argument.starts_with('-') => argument
            .get(2..)
            .unwrap_or_default()
            .trim_start_matches('='),
        None => argument,
    }
}

/// How results are printed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Out {
    pub(crate) json: bool,
}

impl Out {
    /// Prints a result: `value` as one line of JSON, or what `text` writes of it.
    pub(crate) fn emit<T: Serialize>(
        self,
        value: &T,
        text: impl FnOnce(&T, &mut String) -> fmt::Result,
    ) -> Result<(), Failure> {
        let mut result = String::new();
        if self.json {
            let json =
                serde_json::to_string(value).map_err(|e| format!("encoding the result: {e}"))?;
            result = logging::visible_json(&json) + "\n";
        } else {
            text(value, &mut result).map_err(|e| format!("formatting the result: {e}"))?;
        }
        print(&result);
        Ok(())
    }

    /// Reports a failure and gives its exit status. Errors are printed here
    /// and only here; under journald every line of a multi-line one carries
    /// the error priority.
    pub(crate) fn fail(self, failure: Failure) -> ExitCode {
        let Failure {
            kind,
            message,
            detail: mut error,
        } = failure;
        let status = ExitCode::from(kind.code());
        let Some(message) = message else {
            return status;
        };
        let message = without_key(&message);
        if self.json {
            error.insert("kind".to_owned(), kind.name().into());
            error.insert("message".to_owned(), message.trim_end().into());
            let json = serde_json::json!({ "error": error }).to_string();
            print(&(logging::visible_json(&json) + "\n"));
        } else {
            let prefix = logging::error_prefix();
            // clap's messages say what they are.
            let text = match kind {
                Kind::Usage => message.trim_end().to_owned(),
                Kind::Failed | Kind::Unreachable => format!("ssp: {message}"),
            };
            let mut stderr = std::io::stderr().lock();
            for line in visible_lines(&text).lines() {
                let _ = writeln!(stderr, "{prefix}{line}");
            }
        }
        status
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_argument_is_told_from_its_option() {
        for (argument, given) in [
            ("a=b", "a=b"),
            ("--config=a=b", "a=b"),
            ("--config", "--config"),
            ("-ca=b", "a=b"),
            ("-c=a=b", "a=b"),
            ("-c", ""),
            ("-", ""),
            ("-é", ""),
        ] {
            assert_eq!(given_in(argument), given, "{argument}");
        }
    }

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
