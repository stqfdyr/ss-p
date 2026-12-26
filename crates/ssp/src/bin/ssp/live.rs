//! Commands that ask the running server, over its control socket.

use std::{
    collections::HashSet,
    fmt::{self, Write as _},
    net::IpAddr,
    path::{Path, PathBuf},
};

use serde::Serialize;
use ssp::{
    client,
    config::{Config, LogLevel},
    logging::visible,
    proto::{
        Closed, ConnInfo, Conns, DnsAnswer, DnsFlushed, IpFamily, LogLevels, MAX_CLOSE_IDS,
        Request, Status, Transport,
    },
    time::unix_time,
};

use crate::{
    cli::{ConnFilter, ConnOrder, ControlArgs},
    config,
    out::{Failure, Out, detail, join, size, visible_lines},
};

/// The control socket: given with -s, or named by the configuration.
pub(crate) fn socket(args: &ControlArgs) -> Result<PathBuf, Failure> {
    match &args.socket {
        Some(socket) => Ok(socket.clone()),
        None => Config::control_socket(&args.config).map_err(|e| config::failure(&args.config, &e)),
    }
}

pub(crate) fn ask<T: serde::de::DeserializeOwned>(
    args: &ControlArgs,
    request: &Request,
) -> Result<T, Failure> {
    Ok(client::request(&socket(args)?, request)?)
}

pub(crate) fn reload(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    #[derive(Serialize)]
    struct Reloaded {
        reloaded: bool,
    }
    ask::<()>(args, &Request::Reload)?;
    out.emit(&Reloaded { reloaded: true }, |_, text| {
        writeln!(text, "reloaded")
    })
}

pub(crate) fn status(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    let status: Status = ask(args, &Request::Status)?;
    out.emit(&status, status_text)
}

fn status_text(s: &Status, text: &mut String) -> fmt::Result {
    write!(text, "version {}", s.version)?;
    if let Some(commit) = &s.commit {
        write!(text, " ({commit})")?;
    }
    text.push('\n');
    write!(text, "pid {} uptime {}s", s.pid, s.uptime_secs)?;
    if let Some(rss) = s.rss_bytes {
        write!(text, " rss {}", size(rss))?;
    }
    text.push('\n');
    if let Some(config) = &s.config {
        writeln!(text, "config {}", visible(config))?;
    }
    let r = &s.reloads;
    match (r.last_at, &r.last_error) {
        (None, _) => writeln!(text, "reloads 0"),
        (Some(at), None) => writeln!(text, "reloads {}, last {} ok", r.count, ago(at)),
        (Some(at), Some(e)) => {
            let error = visible_lines(e);
            writeln!(
                text,
                "reloads {}, last {} failed: {error}",
                r.count,
                ago(at)
            )
        }
    }?;
    writeln!(text, "log {}", s.log_level)?;
    writeln!(text, "listen {}", join(&s.listen, " "))?;
    writeln!(
        text,
        "tcp open={} accepted={} rejected: {} unreached: {}",
        s.tcp.open, s.tcp.accepted, s.tcp.rejected, s.tcp.unreached
    )?;
    if !s.tcp.congestion.is_empty() {
        let counts = s.tcp.congestion.iter().map(|(cc, n)| format!("{cc}={n}"));
        writeln!(text, "tcp cc {}", join(counts, " "))?;
    }
    writeln!(
        text,
        "udp sessions={} rejected: {} unreached: {}",
        s.udp.sessions, s.udp.rejected, s.udp.unreached
    )?;
    writeln!(text, "bytes up={} down={}", s.bytes.up, s.bytes.down)?;
    writeln!(text, "salts {}", s.salts)?;
    let l = &s.limits;
    writeln!(
        text,
        "limits connections={} udp_sessions={} salts={}",
        l.max_connections, l.max_udp_sessions, l.salt_pool
    )?;
    writeln!(text, "dns {}", join(&s.dns, " "))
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
        conns.truncate(limit.get());
    }
    out.emit(&Conns { conns }, |c, text| {
        c.conns.iter().try_for_each(|c| conn_line(c, text))
    })
}

/// Whether `ssp conns` lists this connection under these filters.
fn keeps(filter: &ConnFilter, c: &ConnInfo) -> bool {
    (!filter.tcp || c.transport == Transport::Tcp)
        && (!filter.udp || c.transport == Transport::Udp)
        && filter.peer.is_none_or(|ip| is_from(c, ip))
        && filter.target.as_deref().is_none_or(|text| {
            let text = text.to_ascii_lowercase();
            c.target
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains(&text))
        })
        && filter.cc.as_deref().is_none_or(|name| {
            c.congestion
                .as_deref()
                .is_some_and(|cc| cc.eq_ignore_ascii_case(name))
        })
}

/// Whether `ip` is the client's address, IPv4-mapped or not.
fn is_from(c: &ConnInfo, ip: IpAddr) -> bool {
    c.peer.ip().to_canonical() == ip.to_canonical()
}

/// One line of `ssp conns`.
fn conn_line(c: &ConnInfo, text: &mut String) -> fmt::Result {
    write!(
        text,
        "{} {} {} -> {} age={}s",
        c.id,
        c.transport,
        c.peer,
        visible(c.target.as_deref().unwrap_or("-")),
        c.age_secs
    )?;
    if let Some(idle) = c.idle_secs {
        write!(text, " idle={idle}s")?;
    }
    write!(text, " up={} down={}", c.up, c.down)?;
    if let Some(cc) = &c.congestion {
        write!(text, " cc={cc}")?;
    }
    if let Some(session) = &c.session {
        write!(text, " session={session}")?;
    }
    writeln!(text)
}

/// `ssp conns close`: by ID, or every connection from one client.
pub(crate) fn close(
    out: Out,
    args: &ControlArgs,
    ids: Vec<u64>,
    peer: Option<IpAddr>,
) -> Result<(), Failure> {
    let socket = socket(args)?;
    let closed = match peer {
        Some(ip) => close_from(&socket, ip),
        None => close_ids(&socket, ids),
    }?;
    out.emit(&closed, |c, text| {
        writeln!(text, "closed {}", list(&c.closed))
    })
}

/// Closes every connection from `ip`. One that ended meanwhile is no
/// failure; all of them is.
fn close_from(socket: &Path, ip: IpAddr) -> Result<Closed, Failure> {
    let none = || Failure::failed(format!("no connection from {ip}"));
    let Conns { conns } = client::request(socket, &Request::Conns)?;
    let ids: Vec<u64> = conns
        .iter()
        .filter(|c| is_from(c, ip))
        .map(|c| c.id)
        .collect();
    if ids.is_empty() {
        return Err(none());
    }
    let closed = close_batches(socket, &ids)?;
    if closed.closed.is_empty() {
        return Err(none().with(detail(&closed)));
    }
    Ok(closed)
}

/// Closes these connections; one that is not there is a failure.
fn close_ids(socket: &Path, mut ids: Vec<u64>) -> Result<Closed, Failure> {
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    let closed = close_batches(socket, &ids)?;
    if closed.unknown.is_empty() {
        return Ok(closed);
    }
    let mut message = format!("no connection {}", list(&closed.unknown));
    if !closed.closed.is_empty() {
        let _ = write!(message, "; closed {}", list(&closed.closed));
    }
    Err(Failure::failed(message).with(detail(&closed)))
}

fn list(ids: &[u64]) -> String {
    if ids.is_empty() {
        "none".to_owned()
    } else {
        join(ids, " ")
    }
}

/// Closes `ids`, as many at a time as one request takes.
fn close_batches(socket: &Path, ids: &[u64]) -> Result<Closed, Failure> {
    let mut closed = Closed {
        closed: Vec::new(),
        unknown: Vec::new(),
    };
    let mut left = ids;
    while !left.is_empty() {
        let (batch, rest) = left.split_at(left.len().min(MAX_CLOSE_IDS));
        let request = Request::Close {
            ids: batch.to_vec(),
        };
        match client::request::<Closed>(socket, &request) {
            Ok(reply) => {
                closed.closed.extend(reply.closed);
                closed.unknown.extend(reply.unknown);
            }
            Err(e) => {
                let (unconfirmed, pending) = if e.may_have_run() {
                    (batch, rest)
                } else {
                    (&[][..], left)
                };
                return Err(cut_short(e, &closed, unconfirmed, pending));
            }
        }
        left = rest;
    }
    Ok(closed)
}

/// The failure of a batch: what is known to be done, what may be, and what
/// is not.
fn cut_short(e: client::Error, closed: &Closed, unconfirmed: &[u64], pending: &[u64]) -> Failure {
    let mut done = String::new();
    // A finished batch leaves each of its IDs in one list or the other.
    let first = closed.closed.is_empty() && closed.unknown.is_empty();
    if !first {
        let _ = write!(done, "; earlier batches closed {}", list(&closed.closed));
        if !closed.unknown.is_empty() {
            let _ = write!(done, " and found no connection {}", list(&closed.unknown));
        }
    }
    if !unconfirmed.is_empty() {
        let _ = write!(done, "; unconfirmed: {}", list(unconfirmed));
    }
    let nothing_sent = first && unconfirmed.is_empty();
    if !pending.is_empty() && !nothing_sent {
        let _ = write!(done, "; not sent: {}", list(pending));
    }
    let mut fields = detail(closed);
    fields.insert("unconfirmed".to_owned(), serde_json::json!(unconfirmed));
    fields.insert("pending".to_owned(), serde_json::json!(pending));
    Failure::from(e).and(&done).with(fields)
}

/// `ssp dns lookup`: exit 1 when no family found an address.
pub(crate) fn dns_lookup(
    out: Out,
    args: &ControlArgs,
    name: String,
    family: Option<IpFamily>,
) -> Result<(), Failure> {
    let answer: DnsAnswer = ask(args, &Request::DnsLookup { name, family })?;
    out.emit(&answer, |a, text| {
        for f in &a.answers {
            let record = match f.family {
                IpFamily::Ipv4 => "A",
                IpFamily::Ipv6 => "AAAA",
            };
            let found = if f.addrs.is_empty() {
                f.error.clone().unwrap_or_else(|| "no address".to_owned())
            } else {
                join(&f.addrs, " ")
            };
            writeln!(text, "{record:<4} {found} (cache: {})", f.cache)?;
        }
        Ok(())
    })?;
    if answer.answers.iter().all(|f| f.addrs.is_empty()) {
        return Err(Failure::reported());
    }
    Ok(())
}

pub(crate) fn dns_flush(out: Out, args: &ControlArgs) -> Result<(), Failure> {
    let flushed: DnsFlushed = ask(args, &Request::DnsFlush)?;
    out.emit(&flushed, |f, text| {
        writeln!(text, "flushed {} cache entries", f.entries)
    })
}

pub(crate) fn log_level(
    out: Out,
    args: &ControlArgs,
    level: Option<LogLevel>,
) -> Result<(), Failure> {
    let levels: LogLevels = ask(args, &Request::LogLevel { level })?;
    out.emit(&levels, |l, text| {
        if l.level == l.configured {
            writeln!(text, "{}", l.level)
        } else {
            writeln!(
                text,
                "{} (configured {}, until the next reload)",
                l.level, l.configured
            )
        }
    })
}

/// `3h ago` for a past unix time.
fn ago(at: u64) -> String {
    format!("{} ago", span(unix_time().saturating_sub(at)))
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
        let tcp = ConnInfo {
            id: 3,
            transport: Transport::Tcp,
            peer: "[2001:db8::1]:5000".parse().unwrap(),
            target: Some("example.com:443".to_owned()),
            age_secs: 7,
            idle_secs: None,
            up: 1,
            down: 2,
            session: None,
            congestion: Some("brutal".to_owned()),
        };
        let udp = ConnInfo {
            transport: Transport::Udp,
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
        let to = |target: &str| ConnFilter {
            target: Some(target.to_owned()),
            ..cc(None)
        };
        assert!(keeps(&to("EXAMPLE.com:4"), &tcp));
        assert!(!keeps(&to("example.org"), &tcp));
        let line = |c| {
            let mut text = String::new();
            conn_line(c, &mut text).unwrap();
            text
        };
        assert_eq!(
            line(&tcp),
            "3 tcp [2001:db8::1]:5000 -> example.com:443 age=7s up=1 down=2 cc=brutal\n"
        );
        assert!(!line(&udp).contains("cc="));
        // The client chose the name.
        let hostile = ConnInfo {
            target: Some("a\n4 tcp\u{1b}[2J:53".to_owned()),
            ..udp.clone()
        };
        assert_eq!(
            line(&hostile),
            "3 udp [2001:db8::1]:5000 -> a\\n4 tcp\\u{1b}[2J:53 age=7s up=1 down=2\n"
        );
    }

    #[test]
    fn status_counts_by_congestion_control_and_escapes_what_it_quotes() {
        let mut status: Status = serde_json::from_value(serde_json::json!({
            "version": "1", "commit": null, "pid": 1, "started_at": 0, "uptime_secs": 0,
            "rss_bytes": null, "config": null,
            "reloads": {"count": 0, "last_at": null, "last_error": null},
            "log_level": "info",
            "limits": {"max_connections": 1, "max_udp_sessions": 1, "salt_pool": 1},
            "listen": [],
            "tcp": {
                "open": 0, "accepted": 0, "rejected": {}, "unreached": {},
                "congestion": {"brutal": 1, "bbr": 2},
            },
            "udp": {"sessions": 0, "rejected": {}, "unreached": {}},
            "bytes": {"up": 0, "down": 0},
            "salts": 0,
            "dns": [],
        }))
        .unwrap();
        let shown = |status: &Status| {
            let mut text = String::new();
            status_text(status, &mut text).unwrap();
            text
        };
        assert!(shown(&status).contains("\ntcp cc bbr=2 brutal=1\n"));
        status.config = Some("a\u{202e}b.toml".into());
        status.reloads.last_at = Some(0);
        status.reloads.last_error = Some("line 1\nc\u{202e}d".to_owned());
        let text = shown(&status);
        assert!(text.contains("\nconfig a\\u{202e}b.toml\n"), "{text}");
        assert!(text.contains(" failed: line 1\nc\\u{202e}d\n"), "{text}");
        status.tcp.congestion.clear();
        assert!(!shown(&status).contains("tcp cc"));
    }

    #[test]
    fn spans_read_naturally() {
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
        assert_eq!(ago(unix_time() - 7_200), "2h ago");
    }
}
