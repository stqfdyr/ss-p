//! `ssp log errors`: warnings and errors grouped by message.

use std::{collections::HashMap, fmt::Write as _};

use serde::Serialize;
use ssp::{config::LogLevel, logging::visible};

use super::{Seen, source::entries, when};
use crate::{
    cli::LogSource,
    out::{Failure, Out},
};

#[derive(Debug, Serialize)]
struct Problem {
    level: LogLevel,
    msg: String,
    count: u64,
    #[serde(flatten)]
    seen: Seen,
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
        let problem = groups
            .entry((entry.level, entry.msg.clone()))
            .or_insert_with(|| Problem {
                level: entry.level,
                msg: entry.msg.clone(),
                count: 0,
                seen: Seen::default(),
                example: String::new(),
            });
        problem.count += 1;
        if problem.seen.add(entry.secs()) {
            problem.example = entry.logfmt();
        }
    })?;
    let mut problems: Vec<Problem> = groups.into_values().collect();
    problems.sort_by(|a, b| {
        (b.count, b.seen.last)
            .cmp(&(a.count, a.seen.last))
            .then_with(|| (a.level, &a.msg).cmp(&(b.level, &b.msg)))
    });
    out.emit(&Problems { problems }, |p, text| {
        if p.problems.is_empty() {
            return writeln!(text, "no warnings or errors in range");
        }
        writeln!(
            text,
            "{:>6} {:<5} {:<19} message",
            "count", "level", "last (UTC)"
        )?;
        for problem in &p.problems {
            write!(
                text,
                "{:>6} {:<5} {:<19} {}",
                problem.count,
                problem.level.name(),
                when(problem.seen.last),
                visible(&problem.msg)
            )?;
            if !problem.example.is_empty() {
                write!(text, "  [{}]", problem.example)?;
            }
            writeln!(text)?;
        }
        Ok(())
    })
}
