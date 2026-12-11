//! `ssp log stats|top|conns|errors|rejects`: what the log says, read from the
//! journal or from a file.

mod conns;
mod errors;
mod rejects;
mod source;
mod stats;
mod top;

use ssp::logging::read::Entry;

use crate::{
    cli::LogCommand,
    live,
    out::{Failure, Out},
};

/// Messages of the records these commands read (README "Logs").
const TCP_CLOSED: &str = "tcp closed";
const UDP_ROUTED: &str = "udp routed";
const STATS: &str = "stats";
const SERVING: &str = "serving";

pub(crate) fn dispatch(out: Out, command: LogCommand) -> Result<(), Failure> {
    match command {
        LogCommand::Level { control, level } => live::log_level(out, &control, level.as_deref()),
        LogCommand::Stats { source, every } => stats::stats(out, &source, every),
        LogCommand::Top {
            source,
            by,
            sort,
            udp,
            limit,
        } => top::top(out, &source, by, sort, udp, limit),
        LogCommand::Conns {
            source,
            filter,
            udp,
            limit,
        } => conns::conns(out, &source, &filter, udp, limit),
        LogCommand::Errors { source } => errors::errors(out, &source),
        LogCommand::Rejects { source, limit } => rejects::rejects(out, &source, limit),
    }
}

/// Bytes in the largest binary unit that keeps a whole part.
fn size(bytes: u64) -> String {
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

fn no_records(msg: &str) -> String {
    format!("no {msg} records in range: the server writes them with [log] access = true\n")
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

    #[test]
    fn hosts_lose_their_port_and_brackets() {
        assert_eq!(host_of("example.com:443"), "example.com");
        assert_eq!(host_of("192.0.2.1:53"), "192.0.2.1");
        assert_eq!(host_of("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(host_of("plain"), "plain");
    }
}
