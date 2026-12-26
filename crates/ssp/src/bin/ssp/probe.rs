//! `ssp probe`: a DNS query sent through the local server with its PSK, over
//! TCP and over UDP, as a client would send it: listener, key and the way
//! out, all in one round trip.

use std::{
    fmt::Write as _,
    io::{self, Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

use serde::Serialize;
use ss2022::{
    Address, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head, open_server_packet, seal_client_packet},
    tcp::{Chunk, response_fixed_len},
    udp::{HeaderKey, SeparateHeader, SessionKey},
};
use ssp::{config::Config, mask, random, time::unix_time};
use ssp_dns::{
    Answer, Family, MAX_QUERY_LEN, ResponseError, encode_query, parse_response, without_edns,
};

use crate::{
    cli::ProbeArgs,
    out::{Failure, Out, join},
};

/// Queried when the configuration names no DNS server a probe may reach.
const FALLBACK_TARGET: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);

/// A request names an IPv6 target without its scope (SIP022 address
/// types), so the server cannot reach a link-local one; on a global
/// unicast address the scope has no effect.
fn nameable(target: SocketAddr) -> bool {
    !matches!(target, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local())
}

/// Where a client on this host reaches the server: the first listen
/// address, the loopback address of its family for a wildcard.
fn local_server(config: &Config) -> Result<SocketAddr, String> {
    let mut listen = *config.listen.first().ok_or("no listen address")?;
    if listen.port() == 0 {
        return Err(format!(
            "listen {listen} has no fixed port: ssp probe --server names the address"
        ));
    }
    if listen.ip().is_unspecified() {
        let loopback: IpAddr = if listen.is_ipv6() {
            Ipv6Addr::LOCALHOST.into()
        } else {
            Ipv4Addr::LOCALHOST.into()
        };
        listen = SocketAddr::new(loopback, listen.port());
    }
    Ok(listen)
}

/// What to probe and how.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) server: SocketAddr,
    /// The DNS server the query goes to, through the server.
    pub(crate) target: SocketAddr,
    pub(crate) name: String,
    pub(crate) timeout: Duration,
    pub(crate) tcp: bool,
    pub(crate) udp: bool,
    /// The configuration keeps clients from `target`.
    pub(crate) forbidden: bool,
}

impl Options {
    /// Defaults from the configuration: its first listen address (loopback
    /// for a wildcard), and the first DNS server it names that the server
    /// may connect to and that is not link-local, else 1.1.1.1:53.
    pub(crate) fn from_config(config: &Config, server: Option<SocketAddr>) -> Result<Self, String> {
        let server = match server {
            Some(server) => server,
            None => local_server(config)?,
        };
        let target = config
            .dns
            .servers
            .iter()
            .map(|s| s.0)
            .find(|s| nameable(*s) && !forbidden(config, *s))
            .unwrap_or(FALLBACK_TARGET);
        Ok(Self {
            server,
            target,
            name: "example.com".to_owned(),
            timeout: Duration::from_secs(5),
            tcp: true,
            udp: config.udp.enabled,
            forbidden: false,
        })
    }

    /// `error`, and what else may be behind it.
    fn explain(&self, error: String) -> String {
        if !self.forbidden {
            return error;
        }
        format!(
            "{error}; outbound.block_private is on, which keeps clients from {}",
            self.target
        )
    }
}

fn forbidden(config: &Config, target: SocketAddr) -> bool {
    config.outbound.block_private && ssp::is_forbidden(target.ip())
}

#[derive(Debug, Serialize)]
pub(crate) struct Probed {
    pub(crate) server: SocketAddr,
    pub(crate) target: SocketAddr,
    pub(crate) name: String,
    /// Null when not probed.
    pub(crate) tcp: Option<Leg>,
    pub(crate) udp: Option<Leg>,
}

impl Probed {
    pub(crate) fn ok(&self) -> bool {
        [&self.tcp, &self.udp]
            .into_iter()
            .flatten()
            .all(|leg| leg.ok)
    }
}

/// One transport's round trip.
#[derive(Debug, Serialize)]
pub(crate) struct Leg {
    /// A DNS reply came back through the server; `note` says when it held
    /// no address, or was not a usable answer.
    pub(crate) ok: bool,
    /// From connecting (TCP) or sending (UDP) to the answer.
    pub(crate) ms: Option<u64>,
    pub(crate) addrs: Vec<IpAddr>,
    /// Why the reply held no address: a negative answer, or a reply that
    /// was not a usable answer.
    pub(crate) note: Option<String>,
    /// Why no answer came back.
    pub(crate) error: Option<String>,
}

impl Leg {
    /// `23 ms, example.com: 93.184.215.14`, or why it failed.
    pub(crate) fn summary(&self, name: &str) -> String {
        if let Some(error) = &self.error {
            return error.clone();
        }
        let mut text = format!("{} ms, {name}: ", self.ms.unwrap_or_default());
        if let Some(note) = &self.note {
            text.push_str(note);
        } else {
            text.push_str(&join(&self.addrs, " "));
        }
        text
    }
}

/// `ssp probe`: the configuration's defaults, overridden by the arguments.
pub(crate) fn command(out: Out, args: ProbeArgs) -> Result<(), Failure> {
    if let Some(target) = args.target.filter(|t| !nameable(*t)) {
        return Err(Failure::usage(format!(
            "--target {target}: a request cannot carry the interface a link-local address needs"
        )));
    }
    for (option, addr) in [("--server", args.server), ("--target", args.target)] {
        let fault = addr.and_then(|addr| match addr.port() {
            0 => Some("has port 0, which nothing listens on"),
            _ => ssp::config::unreachable(&addr),
        });
        if let Some((addr, fault)) = addr.zip(fault) {
            return Err(Failure::usage(format!("{option} {addr} {fault}")));
        }
    }
    let config = crate::config::load(&args.config.config)?;
    let mut options = Options::from_config(&config, args.server).map_err(Failure::usage)?;
    if args.tcp || args.udp {
        options.tcp = args.tcp;
        options.udp = args.udp;
    }
    options.target = args.target.unwrap_or(options.target);
    options.forbidden = forbidden(&config, options.target);
    if encode_query(0, &args.name, Family::V4, &mut [0u8; MAX_QUERY_LEN]).is_none() {
        return Err(Failure::usage(format!(
            "--name {:?} is not a host name",
            args.name
        )));
    }
    options.name = args.name;
    options.timeout = Duration::from_secs(args.timeout);
    let probed = probe(&config.psk, &options);
    let ok = probed.ok();
    out.emit(&probed, |p, text| {
        writeln!(
            text,
            "server {}, DNS query for {} to {}",
            p.server, p.name, p.target
        )?;
        for (transport, leg) in [("tcp", &p.tcp), ("udp", &p.udp)] {
            match leg {
                Some(leg) if leg.ok => writeln!(text, "{transport} ok: {}", leg.summary(&p.name)),
                Some(leg) => writeln!(text, "{transport} failed: {}", leg.summary(&p.name)),
                None => writeln!(text, "{transport} not probed"),
            }?;
        }
        Ok(())
    })?;
    if ok { Ok(()) } else { Err(Failure::reported()) }
}

/// Probes each transport `options` asks for.
pub(crate) fn probe(psk: &Psk, options: &Options) -> Probed {
    Probed {
        server: options.server,
        target: options.target,
        name: mask::within(&options.name),
        tcp: options.tcp.then(|| {
            leg(
                options,
                asked(options, |edns, deadline| tcp(psk, options, edns, deadline)),
            )
        }),
        udp: options.udp.then(|| {
            leg(
                options,
                asked(options, |edns, deadline| udp(psk, options, edns, deadline)),
            )
        }),
    }
}

type RoundTrip = Result<(Duration, Result<Answer, ResponseError>), String>;

/// Asks with EDNS, and again without if the DNS server refuses that, as the
/// server does for its own lookups. One deadline bounds both.
fn asked(options: &Options, ask: impl Fn(bool, Instant) -> RoundTrip) -> RoundTrip {
    let deadline = Instant::now() + options.timeout;
    let first = ask(true, deadline)?;
    if first.1.as_ref().is_err_and(|e| e.refuses_edns()) {
        return ask(false, deadline).or(Ok(first));
    }
    Ok(first)
}

fn leg(options: &Options, result: RoundTrip) -> Leg {
    let (elapsed, answer) = match result {
        Ok(reply) => reply,
        Err(error) => {
            return Leg {
                ok: false,
                ms: None,
                addrs: Vec::new(),
                note: None,
                error: Some(options.explain(error)),
            };
        }
    };
    let (addrs, note) = match answer {
        Ok(Answer::Addresses { addrs, .. }) => (addrs, None),
        Ok(Answer::Negative { .. }) => (Vec::new(), Some("no address for the name".to_owned())),
        Err(e) => (
            Vec::new(),
            Some(format!("the DNS server answered, but {e}")),
        ),
    };
    Leg {
        ok: true,
        ms: Some(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
        addrs,
        note,
        error: None,
    }
}

/// A query for `name` with a random ID.
fn query(name: &str, edns: bool) -> Result<(u16, Vec<u8>), String> {
    let mut id = [0u8; 2];
    random::fill(&mut id).map_err(|e| e.to_string())?;
    let id = u16::from_be_bytes(id);
    let mut buf = [0u8; MAX_QUERY_LEN];
    let mut len = encode_query(id, name, Family::V4, &mut buf)
        .ok_or_else(|| format!("{name:?} is not a host name"))?;
    if !edns {
        (buf, len) = without_edns(buf, len);
    }
    Ok((id, buf[..len].to_vec()))
}

/// What a silent server most likely means.
fn no_reply(options: &Options) -> String {
    format!(
        "no reply within {}s: the server answers nothing to a PSK that does not match, \
         or {} did not answer",
        options.timeout.as_secs(),
        options.target
    )
}

/// The time left until `deadline`, as an error once there is none. One
/// deadline bounds a whole leg: each call on its socket gets only what is
/// left, so a reply trickling in cannot stretch it.
fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

/// Whether a socket call ran out of time.
fn timed_out(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// DNS over TCP inside one ss stream: the query rides in the request header.
fn tcp(psk: &Psk, options: &Options, edns: bool, deadline: Instant) -> RoundTrip {
    let (id, query) = query(&options.name, edns)?;
    let start = Instant::now();
    let mut stream = left(deadline)
        .and_then(|left| TcpStream::connect_timeout(&options.server, left))
        .map_err(|e| format!("connect {}: {e}", options.server))?;
    let salt = random::salt(psk.method()).map_err(|e| e.to_string())?;
    let request = tcp_request(psk, salt, options.target, &query)?;
    left(deadline)
        .and_then(|left| stream.set_write_timeout(Some(left)))
        .and_then(|()| stream.write_all(&request))
        .map_err(|e| format!("send: {e}"))?;

    let mut head = vec![0u8; response_fixed_len(psk.method())];
    read_exact(&mut stream, &mut head, deadline).map_err(|e| no_head(&e, options))?;
    let unauthentic = |e| format!("the reply did not authenticate: {e}");
    let mut reader = open_response_head(psk, &mut head, &salt, unix_time()).map_err(unauthentic)?;
    let mut message = Vec::new();
    let mut buf = vec![0u8; 0xFFFF + TAG_LEN];
    loop {
        if let [a, b, rest @ ..] = message.as_slice() {
            let len = usize::from(u16::from_be_bytes([*a, *b]));
            if let Some(response) = rest.get(..len) {
                let answer = parse_response(response, id, &options.name, Family::V4);
                return Ok((start.elapsed(), answer));
            }
        }
        let chunk = &mut buf[..reader.needed()];
        read_exact(&mut stream, chunk, deadline).map_err(|e| stopped_partway(&e, options))?;
        if let Chunk::Payload(plain) = reader.open(chunk).map_err(unauthentic)? {
            message.extend_from_slice(plain);
        }
    }
}

/// The ss request that opens a stream to `target` and carries `query`, with
/// the length DNS over TCP puts before it.
fn tcp_request(psk: &Psk, salt: Salt, target: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let len = u16::try_from(query.len()).map_err(|_| "query too long")?;
    let payload = [&len.to_be_bytes()[..], query].concat();
    let mut request = Vec::new();
    RequestSealer::new(psk, salt)
        .seal_head(&Address::Ip(target), 0, &payload, unix_time(), &mut request)
        .map_err(|e| e.to_string())?;
    Ok(request)
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        stream.set_read_timeout(Some(left(deadline)?))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Why the reply's head did not come: until it has, the key is unproven.
fn no_head(e: &io::Error, options: &Options) -> String {
    match e.kind() {
        _ if timed_out(e) => no_reply(options),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => format!(
            "the server closed the connection without a reply: it could not reach {}, \
             or, after tcp.reject_hold, the PSK does not match",
            options.target
        ),
        _ => e.to_string(),
    }
}

/// Why the reply ended early: past its head only the way out can be at fault.
fn stopped_partway(e: &io::Error, options: &Options) -> String {
    let target = options.target;
    match e.kind() {
        _ if timed_out(e) => format!(
            "the reply stopped partway: {target} did not finish answering within {}s",
            options.timeout.as_secs()
        ),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset => {
            format!("the reply stopped partway: {target} closed the connection")
        }
        _ => e.to_string(),
    }
}

/// Least time to read a reply in once the probe, stopped for a while, goes on.
const AFTER_A_STOP: Duration = Duration::from_millis(100);

/// One ss UDP packet each way. Packets that are not the answer, or not
/// for this session, are passed over until the time is up.
fn udp(psk: &Psk, options: &Options, edns: bool, mut deadline: Instant) -> RoundTrip {
    let (id, query) = query(&options.name, edns)?;
    let session = random::number().map_err(|e| e.to_string())?;
    let socket = udp_socket(options.server)
        .map_err(|e| format!("udp socket for {}: {e}", options.server))?;
    let key = HeaderKey::new(psk);
    let packet = seal_client_packet(
        &key,
        &SessionKey::new(psk, session),
        SeparateHeader {
            session_id: session,
            packet_id: 0,
        },
        &Address::Ip(options.target),
        0,
        &query,
        unix_time(),
    );
    let start = Instant::now();
    socket
        .send(&packet)
        .map_err(|e| format!("send to {}: {e}", options.server))?;
    let mut buf = vec![0u8; 0xFFFF];
    loop {
        let received = left(deadline)
            .and_then(|left| socket.set_read_timeout(Some(left)))
            .and_then(|()| socket.recv(&mut buf));
        let n = match received {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                // Stopped and continued: a reply may have come meanwhile.
                deadline = deadline.max(Instant::now() + AFTER_A_STOP);
                continue;
            }
            Err(e) if timed_out(&e) => return Err(no_reply(options)),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                return Err(format!(
                    "nothing receives UDP at {} (udp.enabled = false?)",
                    options.server
                ));
            }
            Err(e) => return Err(e.to_string()),
        };
        let Ok(packet) = open_server_packet(&key, psk, &mut buf[..n], unix_time()) else {
            continue;
        };
        if packet.client_session_id != session {
            continue;
        }
        match parse_response(packet.payload, id, &options.name, Family::V4) {
            Err(ResponseError::Mismatch) => {}
            answer => return Ok((start.elapsed(), answer)),
        }
    }
}

fn udp_socket(server: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(server)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn a_dns_server_that_refuses_edns_is_asked_without() {
        let options = Options {
            server: FALLBACK_TARGET,
            target: FALLBACK_TARGET,
            name: "a.test".to_owned(),
            timeout: Duration::from_secs(5),
            tcp: true,
            udp: true,
            forbidden: false,
        };
        let refused = || Ok((Duration::ZERO, Err(ResponseError::Rcode(1))));
        let answered = || Ok((Duration::ZERO, Ok(Answer::Negative { ttl: None })));
        let asked = |first: &dyn Fn() -> RoundTrip, second: &dyn Fn() -> RoundTrip| {
            let started = std::cell::Cell::new(None);
            asked(&options, |edns, deadline| {
                assert_eq!(*started.get().get_or_insert(deadline), deadline);
                started.set(Some(deadline));
                if edns { first() } else { second() }
            })
        };
        assert_eq!(asked(&refused, &answered), answered());
        // The refusal says more than a retry that fails.
        assert_eq!(asked(&refused, &|| Err("lost".to_owned())), refused());
        assert_eq!(asked(&answered, &refused), answered());
    }

    #[test]
    fn a_leg_is_summed_up_by_its_answer_or_its_failure() {
        let answered = Leg {
            ok: true,
            ms: Some(23),
            addrs: vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()],
            note: None,
            error: None,
        };
        assert_eq!(
            answered.summary("example.com"),
            "23 ms, example.com: 192.0.2.1 2001:db8::1"
        );
        let negative = Leg {
            addrs: Vec::new(),
            note: Some("no such name".to_owned()),
            ..answered
        };
        assert_eq!(
            negative.summary("example.com"),
            "23 ms, example.com: no such name"
        );
        let failed = Leg {
            ok: false,
            ms: None,
            addrs: Vec::new(),
            note: None,
            error: Some("no reply".to_owned()),
        };
        assert_eq!(failed.summary("example.com"), "no reply");
    }

    #[test]
    fn the_default_target_is_never_link_local() {
        let config = |servers: &str, block_private: bool| {
            Config::parse(
                &format!(
                    "listen = [\"127.0.0.1:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
                     psk = \"AAAAAAAAAAAAAAAAAAAAAA==\"\n[dns]\nservers = [{servers}]\n\
                     [outbound]\nblock_private = {block_private}\n"
                ),
                Path::new("/"),
            )
            .unwrap()
        };
        let target = |servers: &str| {
            Options::from_config(&config(servers, false), None)
                .unwrap()
                .target
        };
        assert_eq!(
            target(r#""[fe80::1%2]:53", "[2001:db8::2]:5353""#),
            "[2001:db8::2]:5353".parse().unwrap()
        );
        // The scope of a global address does not matter.
        assert_eq!(
            target(r#""[2001:db8::3%2]:53""#),
            "[2001:db8::3%2]:53".parse().unwrap()
        );
        assert_eq!(target("\"[fe80::1%2]:53\""), FALLBACK_TARGET);
        // With block_private on, the first server it may connect to.
        let guarded = config(r#""127.0.0.1:53", "9.9.9.9:53""#, true);
        assert_eq!(
            Options::from_config(&guarded, None).unwrap().target,
            "9.9.9.9:53".parse().unwrap()
        );
    }
}
