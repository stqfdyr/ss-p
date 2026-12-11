//! `ssp log errors`: warnings and errors grouped by message.

use std::{collections::HashMap, fmt::Write as _};

use serde::Serialize;
use ssp::{
    config::LogLevel,
    logging::{read, visible},
};

use super::source::entries;
use crate::{
    cli::LogSource,
    out::{Failure, Out},
};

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

pub(super) fn errors(out: Out, source: &LogSource) -> Result<(), Failure> {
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
    fn logfmt_shows_what_a_client_sent_escaped() {
        let entry = read::parse(
            "INFO tcp closed id=1 peer=192.0.2.7:1 target=\"a\\u{1b}[2J.test:443\" \
             end=error error=\"\\u{202e}x\\ny\"",
        )
        .unwrap();
        assert_eq!(logfmt(&entry.fields[2..3]), r"target=a\u{1b}[2J.test:443");
        assert_eq!(logfmt(&entry.fields[4..]), r#"error="\u{202e}x\ny""#);
        // Typed out rather than hidden: told apart by the doubled backslash.
        assert_eq!(visible(r"a\u{202e}"), r"a\\u{202e}");
        let quoted = [("m".to_owned(), "say \"hi\" \\".to_owned())];
        assert_eq!(logfmt(&quoted), r#"m="say \"hi\" \\""#);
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
