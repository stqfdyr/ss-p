//! Results on stdout, errors on stderr, exit codes; JSON with `--json`.

use std::process::ExitCode;

use serde::Serialize;
use ssp::{control, logging};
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
}

impl Failure {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Failed(_) => "failed",
            Self::Usage(_) => "usage",
            Self::Unreachable(_) => "unreachable",
        }
    }

    const fn code(&self) -> u8 {
        match self {
            Self::Failed(_) => 1,
            Self::Usage(_) => 2,
            Self::Unreachable(_) => 3,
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

impl From<control::Error> for Failure {
    fn from(e: control::Error) -> Self {
        match e {
            control::Error::Unreachable(m) => Self::Unreachable(m),
            control::Error::Failed(m) => Self::Failed(m),
        }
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
            println!("{line}");
        } else {
            print!("{}", text(value));
        }
        Ok(())
    }

    /// Reports a failure and gives its exit status. Errors are printed here
    /// and only here; under journald every line of a multi-line one carries
    /// the error priority.
    pub(crate) fn fail(self, failure: &Failure) -> ExitCode {
        let (Failure::Failed(message) | Failure::Usage(message) | Failure::Unreachable(message)) =
            failure;
        if self.json {
            let error = serde_json::json!({
                "error": { "kind": failure.kind(), "message": message.trim_end() }
            });
            println!("{error}");
        } else {
            let prefix = logging::line_prefix(std::io::stderr(), Level::ERROR);
            let text = match failure {
                Failure::Usage(_) => message.trim_end().to_owned(),
                _ => format!("ssp: {message}"),
            };
            for line in text.lines() {
                eprintln!("{prefix}{line}");
            }
        }
        ExitCode::from(failure.code())
    }
}
