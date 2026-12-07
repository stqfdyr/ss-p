//! Commands that ask the running server, over its control socket.

use std::{fmt::Write as _, path::PathBuf, time::SystemTime};

use serde::Serialize;
use ssp::{
    config::{Config, LogLevel},
    control::{
        self, Closed, Conns, DnsAnswer, DnsFlushed, IpFamily, LogLevels, Request, RuleSetUpdates,
        RuleSets, Status, UpdateResult,
    },
    trace::Trace,
};

use crate::{
    cli::{ConnFilter, ConnOrder, ControlArgs},
    out::{Failure, Out},
};

/// The control socket: given with -s, or named by the configuration.
pub(crate) fn socket(args: &ControlArgs) -> Result<PathBuf, Failure> {
    match &args.socket {
        Some(socket) => Ok(socket.clone()),
        None => {
            Config::control_socket(&args.config).map_err(|e| crate::config_error(&args.config, &e))
        }
    }
}

pub(crate) fn ask<T: serde::de::DeserializeOwned>(
    args: &ControlArgs,
    request: &Request,
) -> Result<T, Failure> {
    Ok(control::request(&socket(args)?, request)?)
}

pub(crate) fn reload(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Reloaded {
        reloaded: bool,
    }
    ask::<()>(args, &Request::Reload)?;
    out.emit(&Reloaded { reloaded: true }, |_| "reloaded\n".to_owned())
}

pub(crate) fn status(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    let status: Status = ask(args, &Request::Status)?;
    out.emit(&status, status_text)
}

fn status_text(s: &Status) -> String {
    let join = |addrs: &[std::net::SocketAddr]| {
        addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut text = String::new();
    let _ = write!(text, "version {}", s.version);
    if let Some(commit) = &s.commit {
        let _ = write!(text, " ({commit})");
    }
    text.push('\n');
    let _ = write!(text, "pid {} uptime {}s", s.pid, s.uptime_secs);
    if let Some(rss) = s.rss_bytes {
        let _ = write!(text, " rss {}", mebibytes(rss));
    }
    text.push('\n');
    if let Some(config) = &s.config {
        let _ = writeln!(text, "config {config}");
    }
    let r = &s.reloads;
    let _ = match (r.last_at, &r.last_error) {
        (None, _) => writeln!(text, "reloads 0"),
        (Some(at), None) => writeln!(text, "reloads {}, last {} ok", r.count, ago(at)),
        (Some(at), Some(e)) => writeln!(text, "reloads {}, last {} failed: {e}", r.count, ago(at)),
    };
    let _ = writeln!(text, "log {}", s.log_level);
    let _ = writeln!(text, "listen {}", join(&s.listen));
    let _ = writeln!(
        text,
        "tcp open={} accepted={} rejected: {}",
        s.tcp.open, s.tcp.accepted, s.tcp.rejected
    );
    if !s.tcp.congestion.is_empty() {
        let counts: Vec<String> = s
            .tcp
            .congestion
            .iter()
            .map(|(cc, n)| format!("{cc}={n}"))
            .collect();
        let _ = writeln!(text, "tcp cc {}", counts.join(" "));
    }
    let _ = writeln!(
        text,
        "udp sessions={} rejected: {}",
        s.udp.sessions, s.udp.rejected
    );
    let _ = writeln!(text, "bytes up={} down={}", s.bytes.up, s.bytes.down);
    let _ = writeln!(text, "salts {}", s.salts);
    let l = &s.limits;
    let _ = writeln!(
        text,
        "limits connections={} udp_sessions={} salts={}",
        l.max_connections, l.max_udp_sessions, l.salt_pool
    );
    let _ = writeln!(text, "dns {}", join(&s.dns));
    for set in &s.rule_sets {
        let _ = writeln!(
            text,
            "rule-set {} rules={} entries={}",
            set.tag, set.rules, set.entries
        );
    }
    text
}

/// `ssp conns`, filtered and ordered on this side: the server lists all.
pub(crate) fn conns(out: Out, args: &ControlArgs, filter: &ConnFilter) -> Result<(), Failure> {
    let Conns { conns } = ask(args, &Request::Conns)?;
    let mut conns: Vec<_> = conns.into_iter().filter(|c| keeps(filter, c)).collect();
    match filter.sort.unwrap_or(ConnOrder::Id) {
        ConnOrder::Id => {}
        ConnOrder::Age => conns.sort_by_key(|c| std::cmp::Reverse(c.age_secs)),
        ConnOrder::Traffic => {
            conns.sort_by_key(|c| std::cmp::Reverse(c.up.saturating_add(c.down)));
        }
    }
    if let Some(limit) = filter.limit {
        conns.truncate(limit);
    }
    out.emit(&Conns { conns }, |c| {
        c.conns.iter().map(conn_line).collect()
    })
}

/// Whether `ssp conns` lists this connection under these filters.
fn keeps(filter: &ConnFilter, c: &control::ConnInfo) -> bool {
    (!filter.tcp || c.transport == control::Transport::Tcp)
        && (!filter.udp || c.transport == control::Transport::Udp)
        && filter
            .peer
            .is_none_or(|ip| c.peer.ip().to_canonical() == ip.to_canonical())
        && filter
            .target
            .as_deref()
            .is_none_or(|text| c.target.as_deref().is_some_and(|t| t.contains(text)))
        && filter.cc.as_deref().is_none_or(|name| {
            c.congestion
                .as_deref()
                .is_some_and(|cc| cc.eq_ignore_ascii_case(name))
        })
}

/// One line of `ssp conns`.
fn conn_line(c: &control::ConnInfo) -> String {
    let mut text = format!(
        "{} {} {} -> {} age={}s",
        c.id,
        c.transport,
        c.peer,
        c.target.as_deref().unwrap_or("-"),
        c.age_secs
    );
    if let Some(idle) = c.idle_secs {
        let _ = write!(text, " idle={idle}s");
    }
    let _ = write!(text, " up={} down={}", c.up, c.down);
    if let Some(cc) = &c.congestion {
        let _ = write!(text, " cc={cc}");
    }
    if let Some(session) = &c.session {
        let _ = write!(text, " session={session}");
    }
    text.push('\n');
    text
}

/// `ssp conns close`: by ID, or every connection from one client.
pub(crate) fn close(
    out: Out,
    args: &ControlArgs,
    mut ids: Vec<u64>,
    peer: Option<std::net::IpAddr>,
) -> Result<(), Failure> {
    if let Some(ip) = peer {
        let Conns { conns } = ask(args, &Request::Conns)?;
        ids = conns
            .iter()
            .filter(|c| c.peer.ip().to_canonical() == ip.to_canonical())
            .map(|c| c.id)
            .collect();
        if ids.is_empty() {
            return Err(Failure::Failed(format!("no connection from {ip}")));
        }
    }
    let socket = socket(args)?;
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(*id));
    let list = |ids: &[u64]| {
        if ids.is_empty() {
            return "none".to_owned();
        }
        ids.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut closed = Closed {
        closed: Vec::new(),
        unknown: Vec::new(),
    };
    for (i, batch) in ids.chunks(control::MAX_CLOSE_IDS).enumerate() {
        let request = Request::Close {
            ids: batch.to_vec(),
        };
        match control::request::<Closed>(&socket, &request) {
            Ok(reply) => {
                closed.closed.extend(reply.closed);
                closed.unknown.extend(reply.unknown);
            }
            // Say what is known to be done, what may be, and what is not.
            Err(e) => {
                let start = i * control::MAX_CLOSE_IDS;
                let (unconfirmed, pending) = if e.may_have_run() {
                    (batch, &ids[start + batch.len()..])
                } else {
                    (&[][..], &ids[start..])
                };
                let mut done = String::new();
                if i > 0 {
                    let _ = write!(done, "; earlier batches closed {}", list(&closed.closed));
                    if !closed.unknown.is_empty() {
                        let _ = write!(done, " and found no connection {}", list(&closed.unknown));
                    }
                }
                if !unconfirmed.is_empty() {
                    let _ = write!(done, "; unconfirmed: {}", list(unconfirmed));
                }
                if !pending.is_empty() && pending.len() < ids.len() {
                    let _ = write!(done, "; not sent: {}", list(pending));
                }
                let mut fields = crate::detail(&closed);
                fields.insert("unconfirmed".to_owned(), serde_json::json!(unconfirmed));
                fields.insert("pending".to_owned(), serde_json::json!(pending));
                return Err(Failure::from(e).and(&done).with(fields));
            }
        }
    }
    // By peer, one that ended meanwhile is no failure; all of them is.
    if let Some(ip) = peer
        && closed.closed.is_empty()
    {
        return Err(
            Failure::Failed(format!("no connection from {ip}")).with(crate::detail(&closed))
        );
    }
    if !closed.unknown.is_empty() && peer.is_none() {
        let mut message = format!("no connection {}", list(&closed.unknown));
        if !closed.closed.is_empty() {
            let _ = write!(message, "; closed {}", list(&closed.closed));
        }
        return Err(Failure::Failed(message).with(crate::detail(&closed)));
    }
    out.emit(&closed, |c| format!("closed {}\n", list(&c.closed)))
}

/// `ssp rule-set status`.
pub(crate) fn rule_sets(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    let sets: RuleSets = ask(args, &Request::RuleSets)?;
    out.emit(&sets, |s| {
        let mut text = String::new();
        for set in &s.rule_sets {
            let _ = write!(
                text,
                "{} {} rules={} entries={}",
                set.tag, set.kind, set.rules, set.entries
            );
            if let Some(at) = set.loaded_at {
                let _ = write!(text, " loaded {}", ago(at));
            }
            if let (Some(at), Some(result)) = (set.checked_at, set.last_result) {
                let _ = write!(text, ", checked {} ({result})", ago(at));
            }
            if let Some(at) = set.next_check_at {
                let _ = write!(text, ", next {}", ahead(at));
            }
            if let Some(source) = &set.source {
                let _ = write!(text, ": {source}");
            }
            text.push('\n');
            if let Some(error) = &set.error {
                let _ = writeln!(text, "  error: {error}");
            }
        }
        text
    })
}

/// `ssp rule-set update`: the results, and exit 1 when any failed.
pub(crate) fn update_rule_sets(
    out: Out,
    args: &ControlArgs,
    tags: Vec<String>,
) -> Result<(), Failure> {
    let updates: RuleSetUpdates = ask(args, &Request::UpdateRuleSets { tags })?;
    out.emit(&updates, |u| {
        let mut text = String::new();
        for r in &u.results {
            let _ = write!(
                text,
                "{} {} rules={} entries={}",
                r.tag, r.result, r.rules, r.entries
            );
            if let Some(error) = &r.error {
                let _ = write!(text, ": {error}");
            }
            text.push('\n');
        }
        if u.results.is_empty() {
            text.push_str("no remote or local rule-set\n");
        }
        text
    })?;
    if updates
        .results
        .iter()
        .any(|r| r.result == UpdateResult::Failed)
    {
        return Err(Failure::Reported);
    }
    Ok(())
}

/// `ssp dns lookup`: exit 1 when no family found an address.
pub(crate) fn dns_lookup(
    out: Out,
    args: &ControlArgs,
    name: String,
    family: Option<IpFamily>,
) -> Result<(), Failure> {
    let answer: DnsAnswer = ask(args, &Request::DnsLookup { name, family })?;
    out.emit(&answer, |a| {
        let mut text = String::new();
        for f in &a.answers {
            let record = match f.family {
                IpFamily::Ipv4 => "A",
                IpFamily::Ipv6 => "AAAA",
            };
            let found = if f.addrs.is_empty() {
                f.error.clone().unwrap_or_else(|| "no address".to_owned())
            } else {
                f.addrs
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let _ = writeln!(text, "{record:<4} {found} (cache: {})", f.cache);
        }
        text
    })?;
    if answer.answers.iter().all(|f| f.addrs.is_empty()) {
        return Err(Failure::Reported);
    }
    Ok(())
}

pub(crate) fn dns_flush(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    let flushed: DnsFlushed = ask(args, &Request::DnsFlush)?;
    out.emit(&flushed, |f| {
        format!("flushed {} cache entries\n", f.entries)
    })
}

pub(crate) fn log_level(out: Out, args: &ControlArgs, level: Option<&str>) -> Result<(), Failure> {
    let level = level
        .map(str::parse::<LogLevel>)
        .transpose()
        .map_err(Failure::Usage)?;
    let levels: LogLevels = ask(args, &Request::LogLevel { level })?;
    out.emit(&levels, |l| {
        if l.level == l.configured {
            format!("{}\n", l.level)
        } else {
            format!(
                "{} (configured {}, until the next reload)\n",
                l.level, l.configured
            )
        }
    })
}

/// `ssp route trace --live`.
pub(crate) fn trace(args: &ControlArgs, request: &Request) -> Result<Trace, Failure> {
    ask(args, request)
}

/// Bytes as MiB with one decimal.
fn mebibytes(bytes: u64) -> String {
    let tenths = bytes.saturating_mul(10).saturating_add(1 << 19) / (1 << 20);
    format!("{}.{} MiB", tenths / 10, tenths % 10)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `3h ago` for a past unix time.
fn ago(at: u64) -> String {
    format!("{} ago", span(unix_now().saturating_sub(at)))
}

/// `in 3h` for a future unix time; `now` once it is due.
fn ahead(at: u64) -> String {
    match at.saturating_sub(unix_now()) {
        0 => "now".to_owned(),
        secs => format!("in {}", span(secs)),
    }
}

/// Whole seconds in the largest unit that keeps the count at least one.
fn span(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3_600 => format!("{}m", secs / 60),
        3_600..86_400 => format!("{}h", secs / 3_600),
        _ => format!("{}d", secs / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conns_filter_and_show_the_congestion_control() {
        let tcp = control::ConnInfo {
            id: 3,
            transport: control::Transport::Tcp,
            peer: "[2001:db8::1]:5000".parse().unwrap(),
            target: Some("example.com:443".to_owned()),
            age_secs: 7,
            idle_secs: None,
            up: 1,
            down: 2,
            session: None,
            congestion: Some("brutal".to_owned()),
        };
        let udp = control::ConnInfo {
            transport: control::Transport::Udp,
            congestion: None,
            ..tcp.clone()
        };
        let cc = |name: Option<&str>| ConnFilter {
            tcp: false,
            udp: false,
            peer: None,
            target: None,
            cc: name.map(str::to_owned),
            sort: None,
            limit: None,
        };
        assert!(keeps(&cc(None), &tcp));
        assert!(keeps(&cc(None), &udp));
        assert!(keeps(&cc(Some("brutal")), &tcp));
        assert!(keeps(&cc(Some("Brutal")), &tcp));
        assert!(!keeps(&cc(Some("bbr")), &tcp));
        assert!(!keeps(&cc(Some("brutal")), &udp));
        assert_eq!(
            conn_line(&tcp),
            "3 tcp [2001:db8::1]:5000 -> example.com:443 age=7s up=1 down=2 cc=brutal\n"
        );
        assert!(!conn_line(&udp).contains("cc="));
    }

    #[test]
    fn spans_and_sizes_read_naturally() {
        for (secs, want) in [
            (0, "0s"),
            (59, "59s"),
            (60, "1m"),
            (3_599, "59m"),
            (3_600, "1h"),
            (86_399, "23h"),
            (86_400, "1d"),
        ] {
            assert_eq!(span(secs), want);
        }
        assert_eq!(mebibytes(0), "0.0 MiB");
        assert_eq!(mebibytes(2_516_582), "2.4 MiB");
        assert_eq!(ahead(0), "now");
    }
}
