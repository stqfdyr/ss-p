//! `ssp log stats|top|conns|errors|rejects`: what the log says, read from the
//! journal or from a file.

mod conns;
mod errors;
mod rejects;
mod source;
mod stats;
mod top;

use std::fmt::{self, Write as _};

use serde::Serialize;
use ssp::logging::read::{self, Entry};

use crate::{
    cli::LogCommand,
    live,
    out::{Failure, Out},
};

/// Messages of the records these commands read; must match what the server
/// logs.
const TCP_CLOSED: &str = "tcp closed";
const UDP_ROUTED: &str = "udp routed";
const STATS: &str = "stats";
const SERVING: &str = "serving";

pub(crate) fn dispatch(out: Out, command: LogCommand) -> Result<(), Failure> {
    match command {
        LogCommand::Level { control, level } => live::log_level(out, &control, level),
        LogCommand::Stats { source, every } => stats::stats(out, &source, every),
        LogCommand::Top {
            source,
            by,
            sort,
            udp,
            limit,
        } => top::top(out, &source, by, sort, udp, limit.get()),
        LogCommand::Conns {
            source,
            filter,
            udp,
            limit,
        } => conns::conns(out, &source, &filter, udp, limit.get()),
        LogCommand::Errors { source } => errors::errors(out, &source),
        LogCommand::Rejects { source, limit } => rejects::rejects(out, &source, limit.get()),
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

/// When the first and the last line of a group were written, in Unix
/// seconds. Files may hold lines out of order, such as two hosts' logs joined.
#[derive(Debug, Default, Serialize)]
struct Seen {
    first: Option<u64>,
    last: Option<u64>,
}

impl Seen {
    /// Takes in a line written at `time`; whether none so far is later.
    fn add(&mut self, time: Option<u64>) -> bool {
        self.first = match (self.first, time) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let latest = time >= self.last;
        self.last = self.last.max(time);
        latest
    }
}

/// Unix seconds as a table shows them.
fn when(secs: Option<u64>) -> String {
    secs.map_or_else(|| "-".to_owned(), read::format_time)
}

fn no_records(text: &mut String, msg: &str) -> fmt::Result {
    writeln!(
        text,
        "no {msg} records in range: the server writes them with [log] access = true"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_out_of_order_keep_the_first_and_the_last() {
        let mut seen = Seen::default();
        let latest = [None, Some(5), Some(3), None, Some(9), Some(9)].map(|t| seen.add(t));
        assert_eq!(latest, [true, true, false, false, true, true]);
        assert_eq!((seen.first, seen.last), (Some(3), Some(9)));
    }

    #[test]
    fn hosts_lose_their_port_and_brackets() {
        assert_eq!(host_of("example.com:443"), "example.com");
        assert_eq!(host_of("192.0.2.1:53"), "192.0.2.1");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("plain"), "plain");
    }
}
