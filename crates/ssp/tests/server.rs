//! The server end to end, in process, driven by the ss2022 client half.

#![allow(clippy::unwrap_used)]

mod common;

use std::{
    cell::{Cell, RefCell},
    net::SocketAddr,
    path::Path,
    rc::Rc,
    time::Duration,
};

use ss2022::{
    Address, Method, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head, open_server_packet, seal_client_packet},
    tcp::{Chunk, ChunkReader, ChunkSealer, request_fixed_len, response_fixed_len},
    udp::{HeaderKey, SeparateHeader, SessionKey},
};
use ssp::{
    Listeners, Reloader,
    config::{Config, DnsServer},
    control::{
        Closed, Conns, Request, RuleSetKind, RuleSetUpdates, RuleSets, Status, Transport,
        UpdateResult,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::LocalSet,
    time::timeout,
};

use crate::common::{Scratch, free_port};

const PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const METHOD: Method = Method::Aes128Gcm;

fn psk() -> Psk {
    Psk::from_base64(METHOD, PSK).unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Running {
    tcp: SocketAddr,
    udp: SocketAddr,
    /// Every UDP listen address, `udp` first.
    udps: Vec<SocketAddr>,
    reloader: Reloader,
    /// Dropping it starts shutdown.
    stop: oneshot::Sender<()>,
    /// Ends when `serve` returns.
    served: tokio::task::JoinHandle<()>,
}

/// Test targets live on loopback, so the private-address guard is off
/// unless a test turns it on.
const OPEN_ROUTE: &str = "[route]\nblock_private = false\n";

fn start() -> Running {
    start_with_dns("127.0.0.1:9".parse().unwrap())
}

fn start_with_dns(dns: SocketAddr) -> Running {
    start_with(dns, OPEN_ROUTE)
}

/// Port 9 (discard) as the DNS server: nothing answers, so a test that
/// needs DNS must bring its own.
fn start_with(dns: SocketAddr, route: &str) -> Running {
    start_config(config_with(&["127.0.0.1:0"], dns, route))
}

/// Extra `[tcp]` settings on top of the test defaults.
fn start_tcp(tcp: &str) -> Running {
    start_config(config_with_tcp(
        &["127.0.0.1:0"],
        "127.0.0.1:9".parse().unwrap(),
        tcp,
        OPEN_ROUTE,
    ))
}

fn start_config(config: Config) -> Running {
    let listeners = Listeners::bind(&config).unwrap();
    let tcp = listeners.tcp_addrs().unwrap()[0];
    let udps = listeners.udp_addrs().unwrap();
    let udp = udps[0];
    let (stop, stopped) = oneshot::channel();
    let (reloader, reloads) = ssp::reloader();
    let served = tokio::task::spawn_local(async move {
        listeners
            .serve(config, reloads, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Running {
        tcp,
        udp,
        udps,
        reloader,
        stop,
        served,
    }
}

fn config_with(listen: &[&str], dns: SocketAddr, route: &str) -> Config {
    config_with_tcp(listen, dns, "", route)
}

fn config_with_tcp(listen: &[&str], dns: SocketAddr, tcp: &str, route: &str) -> Config {
    let listen: Vec<String> = listen.iter().map(|a| format!("\"{a}\"")).collect();
    Config::parse(
        &format!(
            "listen = [{}]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
             [tcp]\nhandshake_timeout = \"1s\"\nreject_hold = \"2s\"\n{tcp}\
             [dns]\nservers = [\"{dns}\"]\ntimeout = \"1s\"\n{route}",
            listen.join(", "),
            METHOD.name()
        ),
        Path::new("."),
    )
    .unwrap()
}

async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::task::spawn_local(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    addr
}

/// A target that reads and discards, and never writes or closes.
async fn tcp_sink() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::task::spawn_local(async move {
                let mut buf = [0u8; 1024];
                while stream.read(&mut buf).await.is_ok_and(|n| n > 0) {}
                std::future::pending::<()>().await;
            });
        }
    });
    addr
}

/// Asserts the server ends `stream` no sooner than `min` and no later than `max`.
async fn ends_between(stream: &mut TcpStream, min: Duration, max: Duration) {
    let mut buf = [0u8; 4096];
    let started = tokio::time::Instant::now();
    let deadline = started + max;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            Ok(_) => break,
            Err(elapsed) => panic!("still open: {elapsed} ({max:?})"),
        }
    }
    let took = started.elapsed();
    assert!(took >= min, "ended after {took:?}, before {min:?}");
}

async fn udp_echo() -> SocketAddr {
    udp_echo_at("127.0.0.1:0").await.unwrap()
}

async fn udp_echo_at(bind: &str) -> std::io::Result<SocketAddr> {
    let socket = UdpSocket::bind(bind).await?;
    let addr = socket.local_addr()?;
    tokio::task::spawn_local(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    Ok(addr)
}

fn request(target: SocketAddr, salt_fill: u8, payload: &[u8], extra: &[&[u8]]) -> Vec<u8> {
    request_to(&Address::Ip(target), salt_fill, payload, extra)
}

fn request_to(target: &Address<'_>, salt_fill: u8, payload: &[u8], extra: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut sealer = RequestSealer::new(&psk(), Salt::new(&[salt_fill; 16]))
        .seal_head(target, 0, payload, now(), &mut wire)
        .unwrap();
    for chunk in extra {
        let start = wire.len();
        wire.resize(start + ChunkSealer::PREFIX_LEN + chunk.len() + TAG_LEN, 0);
        wire[start + ChunkSealer::PREFIX_LEN..start + ChunkSealer::PREFIX_LEN + chunk.len()]
            .copy_from_slice(chunk);
        sealer.seal(&mut wire[start..]).unwrap();
    }
    wire
}

/// A request whose header carries padding and no payload; data follows in chunks.
fn padded_request(target: SocketAddr, salt_fill: u8, chunks: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut sealer = RequestSealer::new(&psk(), Salt::new(&[salt_fill; 16]))
        .seal_head(&Address::Ip(target), 16, b"", now(), &mut wire)
        .unwrap();
    for chunk in chunks {
        let start = wire.len();
        wire.resize(start + ChunkSealer::PREFIX_LEN + chunk.len() + TAG_LEN, 0);
        wire[start + ChunkSealer::PREFIX_LEN..start + ChunkSealer::PREFIX_LEN + chunk.len()]
            .copy_from_slice(chunk);
        sealer.seal(&mut wire[start..]).unwrap();
    }
    wire
}

async fn read_response(stream: &mut TcpStream, salt_fill: u8, want: usize) -> Vec<u8> {
    let mut head = vec![0u8; response_fixed_len(METHOD)];
    stream.read_exact(&mut head).await.unwrap();
    let mut reader: ChunkReader =
        open_response_head(&psk(), &mut head, &Salt::new(&[salt_fill; 16]), now()).unwrap();
    let mut received = Vec::new();
    let mut buf = vec![0u8; 0x1_0000 + TAG_LEN];
    while received.len() < want {
        let chunk = &mut buf[..reader.needed()];
        stream.read_exact(chunk).await.unwrap();
        if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
            received.extend_from_slice(plain);
        }
    }
    received
}

fn run(test: impl AsyncFnOnce()) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    LocalSet::new().block_on(&runtime, test());
}

/// On a paused clock that jumps to the next timer whenever every task
/// waits: minutes of session timeouts pass at once. Packet timestamps still
/// follow the wall clock.
fn run_paused(test: impl AsyncFnOnce()) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    LocalSet::new().block_on(&runtime, test());
}

#[test]
fn tcp_relays_both_ways_and_half_closes() {
    run(async || {
        let server = start();
        let echo = tcp_echo().await;
        let bulk: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let chunks: Vec<&[u8]> = bulk.chunks(65_535).collect();
        let wire = request(echo, 1, b"hello", &chunks);
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
        let received = read_response(&mut stream, 1, 5 + bulk.len()).await;
        assert_eq!(&received[..5], b"hello");
        assert_eq!(&received[5..], &bulk[..]);
        // Our FIN reached the echo server, its FIN came back: a clean end of stream.
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, Vec::<u8>::new());
    });
}

#[test]
fn tcp_relays_small_chunk_batches_and_backpressured_bulk() {
    run(async || {
        let server = start();
        let echo = tcp_echo().await;
        // 64 small chunks (batched via writev upstream) followed by 4 MiB of
        // full chunks (filling loopback buffers to force upstream & downstream
        // write backpressure spilling and two-chunk downstream batching).
        let small: Vec<u8> = (0..64 * 512u32).map(|i| (i % 241) as u8).collect();
        let large: Vec<u8> = (0..4 * 1024 * 1024u32).map(|i| (i % 239) as u8).collect();
        let mut chunks: Vec<&[u8]> = small.chunks(512).collect();
        chunks.extend(large.chunks(65_535));
        let wire = request(echo, 7, b"go", &chunks);

        let total = 2 + small.len() + large.len();
        let stream = TcpStream::connect(server.tcp).await.unwrap();
        let writer = tokio::task::spawn_local({
            // Write and read concurrently so full TCP buffers backpressure both sides.
            let mut half = stream;
            async move {
                let (mut r, mut w) = half.split();
                let write_fut = async {
                    w.write_all(&wire).await.unwrap();
                    w.shutdown().await.unwrap();
                };
                let read_fut = async {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let mut head = vec![0u8; response_fixed_len(METHOD)];
                    r.read_exact(&mut head).await.unwrap();
                    let mut reader =
                        open_response_head(&psk(), &mut head, &Salt::new(&[7; 16]), now()).unwrap();
                    let mut out = Vec::with_capacity(total);
                    let mut buf = vec![0u8; 65_535 + TAG_LEN];
                    while out.len() < total {
                        let need = reader.needed();
                        r.read_exact(&mut buf[..need]).await.unwrap();
                        if let Chunk::Payload(p) = reader.open(&mut buf[..need]).unwrap() {
                            out.extend_from_slice(p);
                        }
                    }
                    let mut tail = Vec::new();
                    r.read_to_end(&mut tail).await.unwrap();
                    assert_eq!(tail, Vec::<u8>::new());
                    out
                };
                let ((), received) = tokio::join!(write_fut, read_fut);
                received
            }
        });
        let received = writer.await.unwrap();
        assert_eq!(&received[..2], b"go");
        assert_eq!(&received[2..2 + small.len()], &small[..]);
        assert_eq!(&received[2 + small.len()..], &large[..]);
    });
}

/// Outcome of a probe: bytes received before the server ended the connection, and how it ended.
async fn probe(server: SocketAddr, bytes: &[u8]) -> (usize, &'static str) {
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    // Nothing comes back while we keep the connection open.
    let mut buf = [0u8; 64];
    let early = timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
    assert!(early.is_err(), "server answered or closed early: {early:?}");
    stream.shutdown().await.unwrap();
    match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) => (n, if n == 0 { "fin" } else { "data" }),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => (0, "rst"),
        other => panic!("unexpected end: {other:?}"),
    }
}

#[test]
fn every_failed_handshake_looks_the_same() {
    run(async || {
        let server = start();
        let echo = tcp_echo().await;
        let fixed = request_fixed_len(METHOD);
        let valid = request(echo, 2, b"x", &[]);
        let mut stale = Vec::new();
        RequestSealer::new(&psk(), Salt::new(&[3; 16]))
            .seal_head(&Address::Ip(echo), 0, b"x", now() - 120, &mut stale)
            .unwrap();
        let mut tampered = valid.clone();
        tampered[20] ^= 1;
        let random: Vec<u8> = (0..fixed + 100).map(|i| (i * 7).to_le_bytes()[0]).collect();

        // The valid request goes through once; its replay is a probe like any other.
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream.write_all(&valid).await.unwrap();
        assert_eq!(read_response(&mut stream, 2, 1).await, b"x");

        for (name, bytes) in [
            ("one byte", &valid[..1]),
            ("short", &valid[..fixed - 1]),
            ("random", &random[..]),
            ("tampered", &tampered[..]),
            ("stale", &stale[..]),
            ("replay", &valid[..]),
        ] {
            assert_eq!(probe(server.tcp, bytes).await, (0, "rst"), "{name}");
        }
    });
}

/// Opens a connection, sends `bytes` and waits up to 4 s for the server to
/// end it: how long that took from the connect, and how it ended.
async fn held_for(
    server: SocketAddr,
    bytes: &[u8],
) -> (Duration, Option<Result<usize, std::io::ErrorKind>>) {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let opened = tokio::time::Instant::now();
    stream.write_all(bytes).await.unwrap();
    let mut buf = [0u8; 16];
    let end = timeout(Duration::from_secs(4), stream.read(&mut buf)).await;
    (opened.elapsed(), end.ok().map(|r| r.map_err(|e| e.kind())))
}

#[test]
fn failed_handshakes_end_reject_hold_after_accept() {
    run(async || {
        let server = start();
        let echo = tcp_echo().await;
        let authenticated = request(echo, 36, b"x", &[]);
        // reject_hold is 2 s and handshake_timeout 1 s: whether the
        // handshake failed at once, timed out with nothing sent, or timed
        // out after a fixed header that authenticated, the reset comes
        // reject_hold after accept, not after the failure. Timed from the
        // failure, the timeouts would end at 3 s or later.
        let (garbage, silent, cut) = tokio::join!(
            held_for(server.tcp, &[0x5a]),
            held_for(server.tcp, &[]),
            held_for(server.tcp, &authenticated[..=request_fixed_len(METHOD)]),
        );
        for (name, (took, end)) in [("garbage", garbage), ("silent", silent), ("cut", cut)] {
            assert_eq!(
                end,
                Some(Err(std::io::ErrorKind::ConnectionReset)),
                "{name}"
            );
            assert!(
                (Duration::from_millis(1800)..Duration::from_millis(2950)).contains(&took),
                "{name} ended after {took:?}"
            );
        }
    });
}

#[test]
fn held_probes_do_not_lock_out_users() {
    run(async || {
        let server = start_with(
            "127.0.0.1:9".parse().unwrap(),
            "[route]\nblock_private = false\n[limits]\nmax_connections = 8\n",
        );
        let echo = tcp_echo().await;
        let mut probes = Vec::new();
        for _ in 0..8 {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            stream.write_all(&[0]).await.unwrap();
            probes.push(stream);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(echo, 4, b"hi", &[]))
            .await
            .unwrap();
        assert_eq!(read_response(&mut stream, 4, 2).await, b"hi");
        // One probe made room, ending the way a hold ends; the rest are still
        // held (the 2 s hold has not run out).
        let mut buf = [0u8; 16];
        let evicted = timeout(Duration::from_millis(500), probes[0].read(&mut buf)).await;
        assert_eq!(
            evicted.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        let held = timeout(Duration::from_millis(100), probes[1].read(&mut buf)).await;
        assert!(held.is_err(), "{held:?}");
    });
}

#[test]
fn held_probes_are_evicted_before_older_handshakes() {
    run(async || {
        let server = start_with(
            "127.0.0.1:9".parse().unwrap(),
            "[route]\nblock_private = false\n[limits]\nmax_connections = 2\n",
        );
        let echo = tcp_echo().await;
        // Older, still in handshake: it has sent nothing.
        let mut silent = TcpStream::connect(server.tcp).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Newer, held: a whole header that fails authentication.
        let mut probe = TcpStream::connect(server.tcp).await.unwrap();
        probe.write_all(&[0x5a; 128]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(echo, 4, b"hi", &[]))
            .await
            .unwrap();
        assert_eq!(read_response(&mut stream, 4, 2).await, b"hi");
        let mut buf = [0u8; 16];
        let evicted = timeout(Duration::from_millis(500), probe.read(&mut buf)).await;
        assert_eq!(
            evicted.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        let waiting = timeout(Duration::from_millis(100), silent.read(&mut buf)).await;
        assert!(waiting.is_err(), "{waiting:?}");
    });
}

#[test]
fn authenticated_connections_are_never_evicted() {
    run(async || {
        let server = start_with(
            "127.0.0.1:9".parse().unwrap(),
            "[route]\nblock_private = false\n[limits]\nmax_connections = 2\n",
        );
        let echo = tcp_echo().await;
        let mut users = Vec::new();
        for salt in [5, 6] {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            stream
                .write_all(&request(echo, salt, b"hi", &[]))
                .await
                .unwrap();
            assert_eq!(read_response(&mut stream, salt, 2).await, b"hi");
            users.push(stream);
        }
        // Full of users: a newcomer is refused at once.
        let mut late = TcpStream::connect(server.tcp).await.unwrap();
        // The reset may already be on its way.
        let _ = late.write_all(&[0]).await;
        let mut buf = [0u8; 16];
        let refused = timeout(Duration::from_millis(500), late.read(&mut buf)).await;
        assert_eq!(
            refused.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        for user in &mut users {
            let open = timeout(Duration::from_millis(100), user.read(&mut buf)).await;
            assert!(open.is_err(), "{open:?}");
        }
    });
}

#[test]
fn slow_clients_finish_the_handshake_and_sniff_in_time() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\ntimeout = \"5s\"\n\
             [[route.rules]]\ndomain = \"sniffed.test\"\naction = \"reject\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        // The variable header may trail the fixed one within the handshake timeout.
        let wire = request(echo, 31, b"late", &[]);
        let (fixed, rest) = wire.split_at(request_fixed_len(METHOD));
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream.write_all(fixed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        stream.write_all(rest).await.unwrap();
        assert_eq!(read_response(&mut stream, 31, 4).await, b"late");
        // A first chunk that trails a payload-less header is still sniffed.
        let http = b"GET / HTTP/1.1\r\nHost: sniffed.test\r\n\r\n";
        let wire = padded_request(echo, 32, &[http]);
        let head_len = request_fixed_len(METHOD) + (wire.len() - request_fixed_len(METHOD))
            - (ChunkSealer::PREFIX_LEN + http.len() + TAG_LEN);
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream.write_all(&wire[..head_len]).await.unwrap();
        // Well inside the rule's sniff wait, so a busy machine does not flake.
        tokio::time::sleep(Duration::from_millis(50)).await;
        stream.write_all(&wire[head_len..]).await.unwrap();
        let mut buf = [0u8; 16];
        let end = timeout(Duration::from_secs(2), stream.read(&mut buf)).await;
        assert_eq!(
            end.unwrap().unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
    });
}

#[test]
fn rule_drop_holds_the_connection() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\n\
             [[route.rules]]\ndomain = \"dropped.test\"\naction = \"reject\"\nmethod = \"drop\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        let http = b"GET / HTTP/1.1\r\nHost: dropped.test\r\n\r\n";
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(echo, 33, http, &[]))
            .await
            .unwrap();
        // Held silently until reject_hold (2 s), then reset.
        ends_between(
            &mut stream,
            Duration::from_millis(1500),
            Duration::from_secs(4),
        )
        .await;
    });
}

#[test]
fn idle_and_half_closed_connections_time_out() {
    run(async || {
        let sink = tcp_sink().await;
        let server = start_tcp("idle_timeout = \"1s\"\n");
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(sink, 34, b"x", &[]))
            .await
            .unwrap();
        ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;

        // Idle limits off; once one side has finished, the other gets 1 s.
        let server = start_tcp("half_close_timeout = \"1s\"\n");
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(sink, 35, b"x", &[]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        stream.shutdown().await.unwrap();
        ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;

        // No half-close limit: the idle limit still ends a half-closed connection.
        let server = start_tcp("idle_timeout = \"1s\"\nhalf_close_timeout = \"0s\"\n");
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(sink, 36, b"x", &[]))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;
    });
}

#[test]
fn silent_connection_times_out_into_the_same_hold() {
    run(async || {
        let server = start();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let mut buf = [0u8; 16];
        // Past the 1 s handshake timeout the connection is held, not closed.
        let early = timeout(Duration::from_millis(1500), stream.read(&mut buf)).await;
        assert!(early.is_err(), "{early:?}");
        // The hold ends at 2 s after accept with RST.
        let end = timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap();
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    });
}

/// Response salts and server session IDs come from the system RNG; were
/// either constant, connections would share keys and reuse AEAD nonces.
#[test]
fn salts_and_session_ids_differ_per_connection() {
    run(async || {
        let server = start();
        let tcp_target = tcp_echo().await;
        let mut salts = Vec::new();
        for fill in [21, 22] {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            stream
                .write_all(&request(tcp_target, fill, b"x", &[]))
                .await
                .unwrap();
            let mut head = vec![0u8; response_fixed_len(METHOD)];
            stream.read_exact(&mut head).await.unwrap();
            head.truncate(METHOD.salt_len());
            salts.push(head);
        }
        assert_ne!(salts[0], salts[1]);

        let udp_target = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let psk = psk();
        let key = HeaderKey::new(&psk);
        let mut buf = vec![0u8; 2048];
        let mut sessions = Vec::new();
        for client_session in [31, 32] {
            let packet = client_packet(client_session, 0, udp_target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let reply = open_server_packet(&key, &psk, &mut buf[..n], now()).unwrap();
            sessions.push(reply.separate.session_id);
        }
        assert_ne!(sessions[0], sessions[1]);
    });
}

/// Shutdown closes the listener at once, lets relays carry on for the
/// 5 s grace, then returns with them still open.
#[test]
fn shutdown_gives_open_relays_a_grace_period() {
    run_paused(async || {
        let server = start();
        let target = tcp_echo().await;
        let mut relay = TcpStream::connect(server.tcp).await.unwrap();
        // The request carries "a"; the chunk after it, "b", is sent once
        // shutdown has begun.
        let wire = request(target, 23, b"a", &[b"b"]);
        let (head_part, later) = wire.split_at(request(target, 23, b"a", &[]).len());
        relay.write_all(head_part).await.unwrap();
        let mut head = vec![0u8; response_fixed_len(METHOD)];
        relay.read_exact(&mut head).await.unwrap();
        let mut reader: ChunkReader =
            open_response_head(&psk(), &mut head, &Salt::new(&[23; 16]), now()).unwrap();

        let started = tokio::time::Instant::now();
        drop(server.stop);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(server.tcp).await.is_err());
        // The relay still carries data both ways during the grace.
        relay.write_all(later).await.unwrap();
        let mut buf = vec![0u8; 0x1_0000 + TAG_LEN];
        let mut echoed = Vec::new();
        while echoed.len() < 2 {
            let chunk = &mut buf[..reader.needed()];
            relay.read_exact(chunk).await.unwrap();
            if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
                echoed.extend_from_slice(plain);
            }
        }
        assert_eq!(echoed, b"ab");
        server.served.await.unwrap();
        let took = started.elapsed();
        assert!(
            (Duration::from_secs(5)..Duration::from_secs(6)).contains(&took),
            "serve returned after {took:?}"
        );
    });
}

/// Probes held after a failed handshake are dropped at shutdown rather
/// than waited for.
#[test]
fn shutdown_does_not_wait_for_held_probes() {
    run_paused(async || {
        let server = start();
        let mut probe = TcpStream::connect(server.tcp).await.unwrap();
        probe.write_all(&[0; 100]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let started = tokio::time::Instant::now();
        drop(server.stop);
        server.served.await.unwrap();
        let took = started.elapsed();
        // The hold would last 2 s.
        assert!(
            took < Duration::from_millis(500),
            "serve returned after {took:?}"
        );
    });
}

fn client_packet(session: u64, packet_id: u64, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    client_packet_to(session, packet_id, &Address::Ip(target), payload)
}

fn client_packet_to(session: u64, packet_id: u64, target: &Address<'_>, payload: &[u8]) -> Vec<u8> {
    let psk = psk();
    seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, session),
        SeparateHeader {
            session_id: session,
            packet_id,
        },
        target,
        0,
        payload,
        now(),
    )
}

#[test]
fn udp_relays_and_rejects_replays() {
    run(async || {
        let server = start();
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let psk = psk();
        let key = HeaderKey::new(&psk);
        let mut buf = vec![0u8; 2048];
        let mut server_session = None;
        for id in 0..3u64 {
            let payload = format!("packet {id}");
            let packet = client_packet(7, id, echo, payload.as_bytes());
            socket.send_to(&packet, server.udp).await.unwrap();
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let reply = open_server_packet(&key, &psk, &mut buf[..n], now()).unwrap();
            assert_eq!(reply.client_session_id, 7);
            assert_eq!(reply.payload, payload.as_bytes());
            assert_eq!(reply.source, Address::Ip(echo));
            assert_eq!(reply.separate.packet_id, id);
            assert_eq!(
                *server_session.get_or_insert(reply.separate.session_id),
                reply.separate.session_id
            );
        }
        // Replaying packet 1 gets no answer.
        let replay = client_packet(7, 1, echo, b"packet 1");
        socket.send_to(&replay, server.udp).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), socket.recv(&mut buf))
                .await
                .is_err()
        );
    });
}

#[test]
fn udp_relays_to_ipv6_destinations() {
    run(async || {
        // Without IPv6 loopback the host has nothing to show here.
        let Ok(echo) = udp_echo_at("[::1]:0").await else {
            return;
        };
        let server = start();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        socket
            .send_to(&client_packet(91, 0, echo, b"v6"), server.udp)
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open_reply(&mut buf[..n]), (Address::Ip(echo), &b"v6"[..]));
    });
}

/// Opens a reply from the server and returns its source and payload.
fn open_reply(buf: &mut [u8]) -> (Address<'_>, &[u8]) {
    let psk = psk();
    let reply = open_server_packet(&HeaderKey::new(&psk), &psk, buf, now()).unwrap();
    (reply.source, reply.payload)
}

#[test]
fn udp_routes_many_new_destinations_at_once() {
    run(async || {
        let server = start();
        let mut echoes = Vec::new();
        for _ in 0..8 {
            echoes.push(udp_echo().await);
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // One burst: the server reads all eight before any task of its own runs.
        for (id, echo) in echoes.iter().enumerate() {
            let packet = client_packet(51, id as u64, *echo, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        let mut buf = vec![0u8; 2048];
        let mut sources = Vec::new();
        for _ in &echoes {
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (Address::Ip(source), _) = open_reply(&mut buf[..n]) else {
                panic!("reply from a domain");
            };
            sources.push(source);
        }
        sources.sort_unstable();
        echoes.sort_unstable();
        assert_eq!(sources, echoes);
    });
}

#[test]
fn udp_drops_oversized_replies_whole() {
    run(async || {
        let server = start();
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 70_000];
        // One byte more than a reply can carry: dropped, not cut short.
        let packet = client_packet(52, 0, echo, &vec![1; 65_438]);
        socket.send_to(&packet, server.udp).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), socket.recv(&mut buf))
                .await
                .is_err()
        );
        // The longest that fits comes back whole.
        let packet = client_packet(52, 1, echo, &vec![2; 65_437]);
        socket.send_to(&packet, server.udp).await.unwrap();
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open_reply(&mut buf[..n]).1, vec![2; 65_437]);
    });
}

/// A DNS server answering every A query with 127.0.0.1, and anything else
/// with NODATA, after `delay`; keeps the questions it gets.
async fn slow_dns(delay: Duration) -> (SocketAddr, Rc<RefCell<Vec<Vec<u8>>>>) {
    let socket = Rc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let asked: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let questions = Rc::clone(&asked);
    tokio::task::spawn_local(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            // Header, question, then an 11-byte OPT record.
            let question = buf[12..n - 11].to_vec();
            let qtype =
                u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
            let hit = qtype == 1;
            questions.borrow_mut().push(question.clone());
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(hit), 0, 0, 0, 0]);
            reply.extend_from_slice(&question);
            if hit {
                reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            let socket = Rc::clone(&socket);
            tokio::task::spawn_local(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&reply, from).await;
            });
        }
    });
    (addr, asked)
}

#[test]
fn udp_route_outlives_its_outbound_closing_meanwhile() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(800)).await;
        let started = tokio::time::Instant::now();
        let route = format!(
            "[udp]\ntimeout = \"1s\"\n{OPEN_ROUTE}\
             [[route.rules]]\ndomain = \"echo.test\"\naction = \"resolve\"\nstrategy = \"ipv4_only\"\n"
        );
        let server = start_with(dns, &route);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        // The first sweep runs 5 s after the start; an outbound socket last
        // used at 3.2 s is past its 1 s timeout then.
        tokio::time::sleep_until(started + Duration::from_millis(3200)).await;
        socket
            .send_to(&client_packet(53, 0, echo, b"ip"), server.udp)
            .await
            .unwrap();
        timeout(Duration::from_secs(1), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        // A new destination at 4.5 s: its lookup (0.8 s) spans that sweep.
        tokio::time::sleep_until(started + Duration::from_millis(4500)).await;
        let target = Address::Domain("echo.test", echo.port());
        for id in 1..=2 {
            socket
                .send_to(&client_packet_to(53, id, &target, b"name"), server.udp)
                .await
                .unwrap();
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .expect("the queued packet and the next one both go out")
                .unwrap();
            assert_eq!(open_reply(&mut buf[..n]).1, b"name");
        }
    });
}

#[test]
fn udp_holds_up_to_four_waiting_destinations() {
    run_paused(async || {
        let (dns, asked) = slow_dns(Duration::from_millis(800)).await;
        let server = start_with(dns, OPEN_ROUTE);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let send_to = async |id: u64, target: &Address<'_>| {
            let packet = client_packet_to(57, id, target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        };
        let names = ["a.test", "b.test", "c.test", "d.test"];
        for (id, name) in (1..).zip(names) {
            send_to(id, &Address::Domain(name, echo.port())).await;
        }
        // Four wait on their lookups; a destination decided on the spot
        // still goes out, at once, and a fifth that would wait is dropped.
        send_to(5, &Address::Ip(echo)).await;
        send_to(6, &Address::Domain("e.test", echo.port())).await;
        let started = tokio::time::Instant::now();
        let n = timeout(Duration::from_secs(3), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open_reply(&mut buf[..n]).0, Address::Ip(echo));
        assert!(started.elapsed() < Duration::from_millis(800));
        let mut answered = 0;
        while timeout(Duration::from_secs(3), socket.recv(&mut buf))
            .await
            .is_ok()
        {
            answered += 1;
        }
        assert_eq!(answered, 4, "a.test to d.test, not e.test");
        // The dropped one was never looked up, so it held no resolver slot.
        let e_test = b"\x01e\x04test";
        assert!(!asked.borrow().iter().any(|q| q.starts_with(e_test)));
    });
}

/// A server with `max_udp_sessions` across two listen addresses.
fn start_two_listeners(max_udp_sessions: usize, dns: SocketAddr) -> Running {
    let listen = [0; 2].map(|_| format!("127.0.0.1:{}", free_port()));
    start_config(config_with(
        &[&listen[0], &listen[1]],
        dns,
        &format!("[limits]\nmax_udp_sessions = {max_udp_sessions}\n{OPEN_ROUTE}"),
    ))
}

#[test]
fn udp_session_ended_while_its_route_waits_sends_nothing() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(800)).await;
        let server = start_two_listeners(16, dns);
        let (a, b) = (server.udps[0], server.udps[1]);
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("x.test", sink.local_addr().unwrap().port());
        socket
            .send_to(&client_packet_to(75, 0, &target, b"late"), b)
            .await
            .unwrap();
        // Idle until the session exists and its lookup is out (0.8 s to answer).
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The listener goes while the lookup runs, and can come straight
        // back: the session waiting on its route does not keep it bound.
        let config = |listen: &[&str]| config_with(listen, dns, OPEN_ROUTE);
        let (a, b) = (a.to_string(), b.to_string());
        server.reloader.reload(config(&[&a])).await.unwrap();
        tokio::task::yield_now().await;
        server.reloader.reload(config(&[&a, &b])).await.unwrap();
        // Once the lookup answers, the ended session sends nothing.
        let mut buf = [0u8; 64];
        assert!(
            timeout(Duration::from_secs(2), sink.recv(&mut buf))
                .await
                .is_err()
        );
    });
}

#[test]
fn udp_session_limit_evicts_across_listeners() {
    run_paused(async || {
        let echo = udp_echo().await;
        let server = start_two_listeners(1, NO_DNS.parse().unwrap());
        let (a, b) = (server.udps[0], server.udps[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let mut answered = async |listener: SocketAddr, session: u64, id: u64| {
            let packet = client_packet(session, id, echo, b"x");
            socket.send_to(&packet, listener).await.unwrap();
            timeout(Duration::from_millis(500), socket.recv(&mut buf))
                .await
                .is_ok()
        };
        let first = tokio::time::Instant::now();
        assert!(answered(a, 71, 0).await);
        assert!(!answered(b, 72, 0).await);
        tokio::time::sleep_until(first + Duration::from_secs(60)).await;
        assert!(!answered(b, 72, 1).await);
        // Silent for exactly the 61 s it is kept, the session on the first
        // listener gives way to one on the second.
        tokio::time::sleep_until(first + Duration::from_secs(61)).await;
        assert!(answered(b, 72, 2).await);
    });
}

#[test]
fn udp_sessions_span_listeners() {
    run(async || {
        let echo = udp_echo().await;
        let server = start_two_listeners(16, NO_DNS.parse().unwrap());
        let (a, b) = (server.udps[0], server.udps[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let packet = client_packet(73, 0, echo, b"x");
        socket.send_to(&packet, a).await.unwrap();
        let (_, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from, a);
        // The same packet replayed to the other listener meets the same window.
        socket.send_to(&packet, b).await.unwrap();
        assert!(
            timeout(Duration::from_millis(300), socket.recv(&mut buf))
                .await
                .is_err()
        );
        // A client moving to the other listener gets its replies from there.
        socket
            .send_to(&client_packet(73, 1, echo, b"y"), b)
            .await
            .unwrap();
        let (n, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((from, open_reply(&mut buf[..n]).1), (b, &b"y"[..]));

        // Closing that listener ends the session, releasing the socket so
        // the address can come back, but keeps its window.
        let only_a = config_with(&[&a.to_string()], NO_DNS.parse().unwrap(), OPEN_ROUTE);
        server.reloader.reload(only_a).await.unwrap();
        tokio::task::yield_now().await;
        let both = config_with(
            &[&a.to_string(), &b.to_string()],
            NO_DNS.parse().unwrap(),
            OPEN_ROUTE,
        );
        server.reloader.reload(both).await.unwrap();
        socket
            .send_to(&client_packet(73, 1, echo, b"y"), a)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(300), socket.recv(&mut buf))
                .await
                .is_err()
        );
        socket
            .send_to(&client_packet(73, 2, echo, b"z"), a)
            .await
            .unwrap();
        let (n, from) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((from, open_reply(&mut buf[..n]).1), (a, &b"z"[..]));
    });
}

#[test]
fn udp_outbound_closes_once_idle() {
    run_paused(async || {
        let server = start_with(
            NO_DNS.parse().unwrap(),
            &format!("[udp]\ntimeout = \"1s\"\n{OPEN_ROUTE}"),
        );
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let packet = client_packet(54, 0, target.local_addr().unwrap(), b"hi");
        client.send_to(&packet, server.udp).await.unwrap();
        let (_, outbound) = timeout(Duration::from_secs(1), target.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        target.send_to(b"early", outbound).await.unwrap();
        let n = timeout(Duration::from_secs(1), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(open_reply(&mut buf[..n]).1, b"early");
        // Idle past 1 s when the sweep runs at 5 s: the socket is gone.
        tokio::time::sleep(Duration::from_secs(6)).await;
        target.send_to(b"late", outbound).await.unwrap();
        assert!(
            timeout(Duration::from_secs(1), client.recv(&mut buf))
                .await
                .is_err()
        );
    });
}

#[test]
fn udp_session_limit_evicts_only_silent_clients() {
    run_paused(async || {
        let echo = udp_echo().await;
        let dir = Scratch::new("udp-limit");
        let control = dir.join("control.sock");
        let config = Config::parse(
            &format!(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
                 [limits]\nmax_udp_sessions = 1\n\
                 [dns]\nservers = [\"{NO_DNS}\"]\n[control]\nsocket = \"{}\"\n{OPEN_ROUTE}",
                METHOD.name(),
                control.display()
            ),
            Path::new("."),
        )
        .unwrap();
        let server = start_config(config);
        let status = async || {
            let status: Status = self::control(&control, Request::Status).await.unwrap();
            format!(
                "udp sessions={} rejected: {}",
                status.udp.sessions, status.udp.rejected
            )
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let mut answered = async |session: u64, id: u64| {
            let packet = client_packet(session, id, echo, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
            timeout(Duration::from_millis(500), socket.recv(&mut buf))
                .await
                .is_ok()
        };
        assert!(answered(61, 0).await);
        // While its client is recent the one session holds its slot. A
        // packet that does not validate is counted as such, not as the limit.
        assert!(!answered(62, 0).await);
        socket.send_to(&[0x55; 64], server.udp).await.unwrap();
        assert_eq!(status().await, "udp sessions=1 rejected: auth=1 limit=1");
        // Its client silent for over a minute, the session gives way, though
        // its outbound socket (5 min timeout) is still open.
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(answered(62, 1).await);
        assert_eq!(status().await, "udp sessions=1 rejected: auth=1 limit=2");
        assert!(!answered(61, 1).await);
    });
}

#[test]
fn udp_sniff_waits_only_for_quic_and_only_once() {
    run_paused(async || {
        let echo = udp_echo().await;
        let chrome = quic_datagrams("chrome");
        // The first half of a ClientHello: a QUIC sniff waits its 300 ms out.
        // A second sniff rule does not wait again; one for HTTP only does not wait.
        let sniff_twice = format!(
            "{OPEN_ROUTE}[[route.rules]]\naction = \"sniff\"\n[[route.rules]]\naction = \"sniff\"\n"
        );
        let http_only =
            format!("{OPEN_ROUTE}[[route.rules]]\naction = \"sniff\"\nsniffer = [\"http\"]\n");
        for (route, waits) in [(sniff_twice, true), (http_only, false)] {
            let server = start_with(NO_DNS.parse().unwrap(), &route);
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = vec![0u8; 4096];
            let started = tokio::time::Instant::now();
            socket
                .send_to(&client_packet(55, 0, echo, &chrome[0]), server.udp)
                .await
                .unwrap();
            timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let took = started.elapsed();
            if waits {
                assert!(took >= Duration::from_millis(300), "{took:?}");
                assert!(took < Duration::from_millis(600), "waited twice: {took:?}");
            } else {
                assert!(took < Duration::from_millis(300), "{took:?}");
            }
        }
    });
}

#[test]
fn udp_override_port_redirects_the_destination() {
    run(async || {
        let echo = udp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}[[route.rules]]\nport = 9\naction = \"route-options\"\noverride_port = {}\n",
            echo.port()
        );
        let server = start_with(NO_DNS.parse().unwrap(), &route);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = vec![0u8; 2048];
        let discard: SocketAddr = "127.0.0.1:9".parse().unwrap();
        socket
            .send_to(&client_packet(56, 0, discard, b"moved"), server.udp)
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            open_reply(&mut buf[..n]),
            (Address::Ip(echo), &b"moved"[..])
        );
    });
}

/// A DNS server answering A queries for `echo.test` with 127.0.0.1 and
/// everything else with NODATA; counts the queries it gets.
async fn fake_dns() -> (SocketAddr, Rc<Cell<u32>>) {
    fake_dns_server(false).await
}

/// `fake_dns`, or with `refer` a server that does not recurse: it answers
/// every query as an authoritative-only server does, with a referral to the
/// `test` zone's name server, its glue and an EDNS OPT record.
async fn fake_dns_server(refer: bool) -> (SocketAddr, Rc<Cell<u32>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let queries = Rc::new(Cell::new(0));
    let count = Rc::clone(&queries);
    tokio::task::spawn_local(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            count.set(count.get() + 1);
            // Header, question, then an 11-byte OPT record.
            let question = &buf[12..n - 11];
            let qtype =
                u16::from_be_bytes([question[question.len() - 4], question[question.len() - 3]]);
            let hit = !refer && qtype == 1 && &question[..11] == b"\x04echo\x04test\x00";
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(if refer { &[0x80, 0x00] } else { &[0x81, 0x80] });
            let (ns, ar) = (u8::from(refer), 2 * u8::from(refer));
            reply.extend_from_slice(&[0, 1, 0, u8::from(hit), 0, ns, 0, ar]);
            reply.extend_from_slice(question);
            if hit {
                reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            }
            if refer {
                reply.extend_from_slice(
                    b"\x04test\x00\x00\x02\x00\x01\x00\x02\xa3\x00\x00\x09\x02ns\x04test\x00",
                );
                reply.extend_from_slice(
                    b"\x02ns\x04test\x00\x00\x01\x00\x01\x00\x02\xa3\x00\x00\x04\xc0\x00\x02\x35",
                );
                reply.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
            }
            let _ = socket.send_to(&reply, from).await;
        }
    });
    (addr, queries)
}

#[test]
fn a_server_that_does_not_recurse_is_skipped() {
    run(async || {
        let (lame, lame_queries) = fake_dns_server(true).await;
        let (good, good_queries) = fake_dns().await;
        let mut config = config_with(&["127.0.0.1:0"], lame, OPEN_ROUTE);
        config.dns.servers.push(DnsServer(good));
        let server = start_config(config);
        let echo = tcp_echo().await;
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let wire = request_to(&Address::Domain("echo.test", echo.port()), 11, b"hi", &[]);
        stream.write_all(&wire).await.unwrap();
        assert_eq!(read_response(&mut stream, 11, 2).await, b"hi");
        assert_eq!((lame_queries.get(), good_queries.get()), (2, 2));
    });
}

#[test]
fn domains_resolve_through_the_cache() {
    run(async || {
        let (dns, queries) = fake_dns().await;
        let server = start_with_dns(dns);
        let echo = tcp_echo().await;
        for salt in [11, 12] {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            let wire = request_to(&Address::Domain("Echo.Test", echo.port()), salt, b"hi", &[]);
            stream.write_all(&wire).await.unwrap();
            assert_eq!(read_response(&mut stream, salt, 2).await, b"hi");
        }
        // One A and one AAAA query for both connections.
        assert_eq!(queries.get(), 2);

        let udp_echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = client_packet_to(
            9,
            0,
            &Address::Domain("echo.test", udp_echo.port()),
            b"ping",
        );
        socket.send_to(&packet, server.udp).await.unwrap();
        let mut buf = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let psk = psk();
        let reply = open_server_packet(&HeaderKey::new(&psk), &psk, &mut buf[..n], now()).unwrap();
        assert_eq!(reply.payload, b"ping");
        assert_eq!(queries.get(), 2);

        // An unknown name fails the connection without hanging.
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let wire = request_to(&Address::Domain("nowhere.test", 80), 13, b"x", &[]);
        stream.write_all(&wire).await.unwrap();
        let mut rest = Vec::new();
        let end = timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
            .await
            .unwrap();
        assert!(end.is_ok_and(|n| n == 0) || rest.is_empty());
    });
}

/// How a routed TCP connection ended: the echoed bytes, or the error kind.
async fn tcp_outcome(
    server: SocketAddr,
    target: &Address<'_>,
    salt: u8,
    payload: &[u8],
) -> Result<Vec<u8>, std::io::ErrorKind> {
    let wire = request_to(target, salt, payload, &[]);
    wire_outcome(server, &wire, salt, payload.len()).await
}

/// Like [`tcp_outcome`] for a request already on the wire, expecting `want` bytes back.
async fn wire_outcome(
    server: SocketAddr,
    wire: &[u8],
    salt: u8,
    want: usize,
) -> Result<Vec<u8>, std::io::ErrorKind> {
    let mut stream = TcpStream::connect(server).await.unwrap();
    stream.write_all(wire).await.unwrap();
    let mut head = vec![0u8; response_fixed_len(METHOD)];
    match timeout(Duration::from_secs(3), stream.read_exact(&mut head))
        .await
        .unwrap()
    {
        Ok(_) => {}
        Err(e) => return Err(e.kind()),
    }
    let mut reader: ChunkReader =
        open_response_head(&psk(), &mut head, &Salt::new(&[salt; 16]), now()).unwrap();
    let mut received = Vec::new();
    let mut buf = vec![0u8; 0x1_0000 + TAG_LEN];
    while received.len() < want {
        let chunk = &mut buf[..reader.needed()];
        stream.read_exact(chunk).await.map_err(|e| e.kind())?;
        if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
            received.extend_from_slice(plain);
        }
    }
    Ok(received)
}

#[test]
fn private_destinations_are_blocked_by_default() {
    run(async || {
        let server = start_with("127.0.0.1:9".parse().unwrap(), "");
        let echo = tcp_echo().await;
        let outcome = tcp_outcome(server.tcp, &Address::Ip(echo), 21, b"hi").await;
        assert_eq!(outcome, Err(std::io::ErrorKind::UnexpectedEof));
    });
}

#[test]
fn rules_reject_block_and_sniff() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\n\
             [[route.rules]]\ndomain = \"sniffed.test\"\naction = \"reject\"\n\
             [[route.rules]]\nnetwork = \"udp\"\nrule_set = \"loopback\"\noutbound = \"block\"\n\
             [[route.rule_set]]\ntag = \"loopback\"\ntype = \"inline\"\nrules = [{{ ip_cidr = \"127.0.0.0/8\" }}]\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        // Plain data passes.
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 22, b"plain")
                .await
                .unwrap(),
            b"plain"
        );
        // An HTTP request naming a rejected host gets a reset.
        let http = b"GET / HTTP/1.1\r\nHost: Sniffed.Test\r\n\r\n";
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 23, http).await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        let other = b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n";
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 24, other)
                .await
                .unwrap(),
            other
        );
        // A header with only padding: the first chunk is what gets sniffed,
        // and it still reaches the target exactly once.
        let wire = padded_request(echo, 25, &[http]);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 25, http.len()).await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        let wire = padded_request(echo, 26, &[other, b"more"]);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 26, other.len() + 4)
                .await
                .unwrap(),
            [&other[..], b"more"].concat()
        );
        // UDP to loopback is blocked by the rule-set: no reply.
        let udp_echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&client_packet(5, 0, udp_echo, b"x"), server.udp)
            .await
            .unwrap();
        let mut buf = [0u8; 2048];
        assert!(
            timeout(Duration::from_millis(300), socket.recv(&mut buf))
                .await
                .is_err()
        );
    });
}

/// A target that speaks first: it greets, then echoes.
async fn tcp_greeter() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::task::spawn_local(async move {
                let (mut r, mut w) = stream.split();
                if w.write_all(b"220 hello\r\n").await.is_ok() {
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
                let _ = w.shutdown().await;
            });
        }
    });
    addr
}

#[test]
fn tcp_sniff_reads_on_while_the_head_is_incomplete() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\ntimeout = \"2s\"\n\
             [[route.rules]]\ndomain = \"split.test\"\naction = \"reject\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        // The request head arrives over three chunks, the Host header split.
        let parts: [&[u8]; 3] = [b"GET / HTTP/1.1\r\nHo", b"st: Split.", b"Test\r\n\r\n"];
        let wire = padded_request(echo, 41, &parts);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 41, 0).await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        // The same split for another host: every chunk reaches the target once, in order.
        let parts: [&[u8]; 3] = [b"GET / HTTP/1.1\r\nHo", b"st: other.", b"test\r\n\r\n"];
        let wire = padded_request(echo, 42, &parts);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 42, parts.concat().len())
                .await
                .unwrap(),
            parts.concat()
        );
    });
}

#[test]
fn tcp_sniff_keeps_a_recognized_protocol_when_the_rest_is_late() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\ntimeout = \"100ms\"\n\
             [[route.rules]]\nprotocol = \"http\"\naction = \"reject\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        // A request line, and neither Host nor the end of the head in time.
        let wire = padded_request(echo, 44, &[b"GET / HTTP/1.1\r\nUser-Agent: x\r\n"]);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 44, 0).await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
    });
}

#[test]
fn tcp_sniff_work_is_bounded() {
    run(async || {
        let echo = tcp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\ntimeout = \"2s\"\n\
             [[route.rules]]\ndomain = \"split.test\"\naction = \"reject\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        let head = |pad: usize| {
            format!(
                "GET / HTTP/1.1\r\nX-Pad: {}\r\nHost: split.test\r\n\r\n",
                "x".repeat(pad)
            )
        };
        // 8 bytes a chunk, about 80 chunks: sniffed.
        let small = head(600);
        let parts: Vec<&[u8]> = small.as_bytes().chunks(8).collect();
        let wire = padded_request(echo, 45, &parts);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 45, 0).await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        // A byte a chunk: the sniffers' budget runs out about 1.4 KiB in,
        // before the Host header, and the head is relayed as it came.
        let tiny = head(2000);
        let parts: Vec<&[u8]> = tiny.as_bytes().chunks(1).collect();
        let wire = padded_request(echo, 46, &parts);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 46, tiny.len())
                .await
                .unwrap(),
            tiny.as_bytes()
        );
    });
}

#[test]
fn tcp_waits_for_data_only_when_a_sniff_rule_is_reached() {
    run(async || {
        let greeter = tcp_greeter().await;
        // A sniff rule this connection never reaches, with a long timeout.
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\nport = 1\naction = \"sniff\"\ntimeout = \"30s\"\n"
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        let started = tokio::time::Instant::now();
        let greeting = b"220 hello\r\n";
        let wire = padded_request(greeter, 43, &[]);
        assert_eq!(
            wire_outcome(server.tcp, &wire, 43, greeting.len())
                .await
                .unwrap(),
            greeting
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    });
}

/// Datagrams of one client from the sniffer's QUIC test vectors.
fn quic_datagrams(name: &str) -> Vec<Vec<u8>> {
    let data = include_str!("../../ssp-route/tests/data/quic.json");
    let case = &data[data.find(&format!("\"name\": \"{name}\"")).unwrap()..];
    let list = &case[case.find("\"datagrams\"").unwrap()..];
    let list = &list[..list.find(']').unwrap()];
    list.split('"')
        .skip(3)
        .step_by(2)
        .map(|hex| {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        })
        .collect()
}

#[test]
fn udp_sniffs_quic_across_datagrams() {
    run(async || {
        let blocked = udp_echo().await;
        let open = udp_echo().await;
        let route = format!(
            "{OPEN_ROUTE}\
             [[route.rules]]\naction = \"sniff\"\n\
             [[route.rules]]\nprotocol = \"quic\"\ndomain = \"quic-sniff.test\"\nport = {}\naction = \"reject\"\n",
            blocked.port()
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        let chrome = quic_datagrams("chrome");
        assert_eq!(chrome.len(), 6);
        let psk = psk();
        let key = HeaderKey::new(&psk);
        let mut buf = vec![0u8; 4096];
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The ClientHello spans two datagrams; the rule needs both to match.
        for (id, datagram) in chrome.iter().enumerate() {
            let packet = client_packet(11, id as u64, blocked, datagram);
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(500), socket.recv(&mut buf))
                .await
                .is_err()
        );
        // To another port the same flow passes, every datagram in order.
        for (id, datagram) in chrome.iter().enumerate() {
            let packet = client_packet(12, id as u64, open, datagram);
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        for datagram in &chrome {
            let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let reply = open_server_packet(&key, &psk, &mut buf[..n], now()).unwrap();
            assert_eq!(reply.payload, &datagram[..]);
        }
        // Not QUIC: no wait, no match.
        let start = std::time::Instant::now();
        socket
            .send_to(&client_packet(13, 0, blocked, b"plain"), server.udp)
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = open_server_packet(&key, &psk, &mut buf[..n], now()).unwrap();
        assert_eq!(reply.payload, b"plain");
        assert!(start.elapsed() < Duration::from_millis(200));
        // A hello whose second half never comes still counts as QUIC once
        // the sniff times out, but without a host the rule does not match.
        let start = std::time::Instant::now();
        socket
            .send_to(&client_packet(14, 0, blocked, &chrome[0]), server.udp)
            .await
            .unwrap();
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let reply = open_server_packet(&key, &psk, &mut buf[..n], now()).unwrap();
        assert_eq!(reply.payload, &chrome[0][..]);
        assert!(start.elapsed() >= Duration::from_millis(300));
    });
}

/// Serves one JSON rule-set, with `etag` when given, and answers 304 to a
/// request naming it.
async fn rule_set_server(body: &'static str, etag: Option<&'static str>) -> RuleSetServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = RuleSetServer {
        addr: listener.local_addr().unwrap(),
        full: Rc::default(),
        revalidated: Rc::default(),
        requests: Rc::default(),
    };
    let (full, revalidated, requests) = (
        Rc::clone(&upstream.full),
        Rc::clone(&upstream.revalidated),
        Rc::clone(&upstream.requests),
    );
    tokio::task::spawn_local(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            let header = etag.map_or_else(String::new, |e| format!("ETag: {e}\r\n"));
            let reply = if etag.is_some_and(|e| text.contains(&format!("If-None-Match: {e}"))) {
                revalidated.set(revalidated.get() + 1);
                format!("HTTP/1.1 304 Not Modified\r\n{header}\r\n")
            } else {
                full.set(full.get() + 1);
                format!(
                    "HTTP/1.1 200 OK\r\n{header}Content-Length: {}\r\n\r\n{body}",
                    body.len()
                )
            };
            requests.borrow_mut().push(text);
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    upstream
}

struct RuleSetServer {
    addr: SocketAddr,
    /// 200 answers.
    full: Rc<Cell<u32>>,
    /// 304 answers.
    revalidated: Rc<Cell<u32>>,
    /// Every request head, in order.
    requests: Rc<RefCell<Vec<String>>>,
}

const LOOPBACK_SET: &str = r#"{"version":3,"rules":[{"ip_cidr":"127.0.0.0/8"}]}"#;
const OTHER_SET: &str = r#"{"version":3,"rules":[{"domain":"other.test"}]}"#;

/// A remote set `loopback` from `http`, cached in `dir`, that rejects
/// connections to loopback.
fn loopback_route(dir: &Path, http: SocketAddr, update_interval: &str) -> String {
    format!(
        "[route]\nblock_private = false\ncache_dir = \"{}\"\n\
         [[route.rules]]\nrule_set = \"loopback\"\naction = \"reject\"\n\
         [[route.rule_set]]\ntag = \"loopback\"\ntype = \"remote\"\n\
         url = \"http://{http}/loopback.json\"\nupdate_interval = \"{update_interval}\"\n",
        dir.display()
    )
}

/// Whether a connection to `echo` is rejected within about 3 s; each try
/// takes the next salt from `salts`.
async fn rejected_soon(server: SocketAddr, echo: SocketAddr, salts: std::ops::Range<u8>) -> bool {
    for salt in salts.take(30) {
        if tcp_outcome(server, &Address::Ip(echo), salt, b"x").await
            == Err(std::io::ErrorKind::ConnectionReset)
        {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[test]
fn remote_rule_sets_download_revalidate_and_apply() {
    run(async || {
        let dir = Scratch::new("remote");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        let (http, full, revalidated) = (upstream.addr, upstream.full, upstream.revalidated);
        let echo = tcp_echo().await;
        let route = format!(
            "[route]\nblock_private = false\ncache_dir = \"{}\"\n\
             [[route.rules]]\nrule_set = \"loopback\"\naction = \"reject\"\n\
             [[route.rule_set]]\ntag = \"loopback\"\ntype = \"remote\"\n\
             url = \"http://{http}/loopback.json\"\nupdate_interval = \"300ms\"\n",
            dir.display()
        );
        let server = start_with("127.0.0.1:9".parse().unwrap(), &route);
        // Until the download lands the set matches nothing; then loopback is rejected.
        let mut rejected = false;
        for salt in 30..60 {
            if tcp_outcome(server.tcp, &Address::Ip(echo), salt, b"x").await
                == Err(std::io::ErrorKind::ConnectionReset)
            {
                rejected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(rejected, "the downloaded rule-set never applied");
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert_eq!(full.get(), 1);
        assert!(revalidated.get() >= 1, "no revalidation");
        assert!(
            std::fs::read(dir.join("loopback.json"))
                .unwrap()
                .starts_with(b"{")
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("loopback.json.etag")).unwrap(),
            "\"v1\""
        );
    });
}

#[test]
fn remote_rule_sets_without_a_usable_copy_download_at_once() {
    run(async || {
        let echo = tcp_echo().await;
        for (round, (case, cache, origin)) in [
            ("corrupt", "garbage", true),
            ("unrecorded", OTHER_SET, false),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = Scratch::new(&format!("remote-{case}"));
            let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
            let url = format!("http://{}/loopback.json", upstream.addr);
            // Fresh copies: by their age alone none would be downloaded for an hour.
            std::fs::write(dir.join("loopback.json"), cache).unwrap();
            if origin {
                std::fs::write(dir.join("loopback.json.url"), &url).unwrap();
            }
            let server = start_with(
                NO_DNS.parse().unwrap(),
                &loopback_route(&dir, upstream.addr, "1h"),
            );
            let salts = u8::try_from(round * 40 + 10).unwrap()..200;
            assert!(
                rejected_soon(server.tcp, echo, salts).await,
                "{case}: never downloaded"
            );
            assert_eq!(upstream.full.get(), 1, "{case}");
            assert_eq!(
                std::fs::read_to_string(dir.join("loopback.json.url")).unwrap(),
                url
            );
        }

        // A copy from the URL the configuration named before.
        let dir = Scratch::new("remote-moved");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        std::fs::write(dir.join("loopback.json"), OTHER_SET).unwrap();
        std::fs::write(
            dir.join("loopback.json.url"),
            "http://127.0.0.1:1/loopback.json",
        )
        .unwrap();
        let server = start_with(
            NO_DNS.parse().unwrap(),
            &loopback_route(&dir, upstream.addr, "1h"),
        );
        assert!(
            rejected_soon(server.tcp, echo, 100..200).await,
            "moved: never downloaded"
        );
        assert_eq!(upstream.full.get(), 1);
    });
}

#[test]
fn remote_rule_set_saved_while_loading_is_read_at_start() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("remote-raced");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        std::fs::write(dir.join("loopback.json"), OTHER_SET).unwrap();
        std::fs::write(
            dir.join("loopback.json.url"),
            format!("http://{}/loopback.json", upstream.addr),
        )
        .unwrap();
        let config = config_with(
            &["127.0.0.1:0"],
            NO_DNS.parse().unwrap(),
            &loopback_route(&dir, upstream.addr, "1h"),
        );
        // A download lands between loading the configuration and serving it.
        std::fs::write(dir.join("loopback.json"), LOOPBACK_SET).unwrap();
        let server = start_config(config);
        assert!(rejected_soon(server.tcp, echo, 10..60).await);
        assert_eq!(upstream.full.get(), 0, "read from disk, not downloaded");
    });
}

#[test]
fn rule_set_update_downloads_now_and_reports_each_check() {
    run(async || {
        let dir = Scratch::new("remote-update");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        let socket = dir.join("control.sock");
        let route = format!(
            "{}[control]\nsocket = \"{}\"\n",
            loopback_route(&dir, upstream.addr, "1h"),
            socket.display()
        );
        let _server = start_config(config_with(
            &["127.0.0.1:0"],
            NO_DNS.parse().unwrap(),
            &route,
        ));
        // No copy yet: downloaded at once.
        let mut set = None;
        for _ in 0..100 {
            let sets: RuleSets = control(&socket, Request::RuleSets).await.unwrap();
            if sets.rule_sets[0].last_result.is_some() {
                set = Some(sets.rule_sets[0].clone());
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let set = set.expect("never checked");
        assert_eq!(set.kind, RuleSetKind::Remote);
        assert_eq!(set.last_result, Some(UpdateResult::Updated), "{set:?}");
        assert_eq!(
            set.source,
            Some(format!("http://{}/loopback.json", upstream.addr))
        );
        assert_eq!(set.rules, 1);
        let next = set.next_check_at.unwrap() - set.checked_at.unwrap();
        assert!((3_599..=3_601).contains(&next), "{set:?}");

        // Forced: revalidated with the stored ETag, long before the hour is up.
        let updates: RuleSetUpdates = control(&socket, Request::UpdateRuleSets { tags: vec![] })
            .await
            .unwrap();
        assert_eq!(updates.results.len(), 1);
        assert_eq!(updates.results[0].result, UpdateResult::Unchanged);
        assert_eq!((upstream.full.get(), upstream.revalidated.get()), (1, 1));
        let updates: RuleSetUpdates = control(
            &socket,
            Request::UpdateRuleSets {
                tags: vec!["loopback".into()],
            },
        )
        .await
        .unwrap();
        assert_eq!(updates.results[0].result, UpdateResult::Unchanged);
        assert_eq!(upstream.revalidated.get(), 2);
        let err = control::<RuleSetUpdates>(
            &socket,
            Request::UpdateRuleSets {
                tags: vec!["nope".into()],
            },
        )
        .await
        .unwrap_err();
        assert!(err.contains("no rule-set"), "{err}");
    });
}

#[test]
fn remote_rule_sets_send_only_a_stored_etag() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("remote-etag");
        let upstream = rule_set_server(LOOPBACK_SET, None).await;
        std::fs::write(dir.join("loopback.json"), OTHER_SET).unwrap();
        std::fs::write(
            dir.join("loopback.json.url"),
            format!("http://{}/loopback.json", upstream.addr),
        )
        .unwrap();
        std::fs::write(dir.join("loopback.json.etag"), " \n").unwrap();
        let server = start_with(
            NO_DNS.parse().unwrap(),
            &loopback_route(&dir, upstream.addr, "300ms"),
        );
        assert!(rejected_soon(server.tcp, echo, 10..60).await);
        let first = upstream.requests.borrow()[0].clone();
        assert!(!first.contains("If-None-Match"), "{first}");
        // The answer had no ETag, so none is kept.
        assert!(!dir.join("loopback.json.etag").exists());
    });
}

#[test]
fn remote_rule_set_copy_gone_after_loading_is_downloaded_without_its_etag() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("remote-gone");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        std::fs::write(dir.join("loopback.json"), LOOPBACK_SET).unwrap();
        std::fs::write(
            dir.join("loopback.json.url"),
            format!("http://{}/loopback.json", upstream.addr),
        )
        .unwrap();
        std::fs::write(dir.join("loopback.json.etag"), "\"v1\"").unwrap();
        let config = config_with(
            &["127.0.0.1:0"],
            NO_DNS.parse().unwrap(),
            &loopback_route(&dir, upstream.addr, "1h"),
        );
        // The copy goes between loading the configuration and serving it: a
        // 304 would leave nothing on disk.
        std::fs::remove_file(dir.join("loopback.json")).unwrap();
        let server = start_config(config);
        // The rules loaded with the configuration stay in force meanwhile.
        assert!(rejected_soon(server.tcp, echo, 10..60).await);
        for _ in 0..100 {
            if upstream.full.get() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(upstream.full.get() > 0, "never downloaded");
        let first = upstream.requests.borrow()[0].clone();
        assert!(!first.contains("If-None-Match"), "{first}");
        assert_eq!(upstream.full.get(), 1);
        assert_eq!(
            std::fs::read_to_string(dir.join("loopback.json")).unwrap(),
            LOOPBACK_SET
        );
    });
}

#[test]
fn remote_rule_set_copy_deleted_while_running_is_downloaded_again() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("remote-deleted");
        let upstream = rule_set_server(LOOPBACK_SET, Some("\"v1\"")).await;
        let server = start_with(
            NO_DNS.parse().unwrap(),
            &loopback_route(&dir, upstream.addr, "300ms"),
        );
        assert!(rejected_soon(server.tcp, echo, 10..60).await);
        let copy = dir.join("loopback.json");
        assert!(copy.exists());
        std::fs::remove_file(&copy).unwrap();
        for _ in 0..30 {
            if copy.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(copy.exists(), "revalidated instead of downloading");
        assert_eq!(upstream.full.get(), 2);
    });
}

#[test]
fn remote_rule_set_copy_of_unknown_origin_is_used_until_replaced() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("remote-legacy");
        // Kept from before origins were recorded; its URL does not answer.
        std::fs::write(dir.join("loopback.json"), LOOPBACK_SET).unwrap();
        let dead = "127.0.0.1:1".parse().unwrap();
        let server = start_with(NO_DNS.parse().unwrap(), &loopback_route(&dir, dead, "1h"));
        assert!(rejected_soon(server.tcp, echo, 10..60).await);
    });
}

#[test]
fn reload_keeps_the_dns_cache_unless_dns_changes() {
    run(async || {
        let (dns, queries) = fake_dns().await;
        let server = start_with_dns(dns);
        let echo = tcp_echo().await;
        let connect = async |salt: u8| {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            let wire = request_to(&Address::Domain("echo.test", echo.port()), salt, b"hi", &[]);
            stream.write_all(&wire).await.unwrap();
            assert_eq!(read_response(&mut stream, salt, 2).await, b"hi");
        };
        connect(81).await;
        assert_eq!(queries.get(), 2);
        let reject = format!("{OPEN_ROUTE}[[route.rules]]\nport = 1\naction = \"reject\"\n");
        server
            .reloader
            .reload(config_with(&["127.0.0.1:0"], dns, &reject))
            .await
            .unwrap();
        connect(82).await;
        assert_eq!(queries.get(), 2, "the cache did not survive the reload");

        let (other, other_queries) = fake_dns().await;
        server
            .reloader
            .reload(config_with(&["127.0.0.1:0"], other, OPEN_ROUTE))
            .await
            .unwrap();
        connect(83).await;
        assert_eq!(other_queries.get(), 2);
        assert_eq!(queries.get(), 2);
    });
}

#[test]
fn reload_names_a_closing_listener_it_clashes_with() {
    run(async || {
        let port = free_port();
        let v4 = format!("0.0.0.0:{port}");
        let server = start_config(config_with(&[&v4], NO_DNS.parse().unwrap(), OPEN_ROUTE));
        let narrower = format!("127.0.0.1:{port}");
        let err = server
            .reloader
            .reload(config_with(
                &[&narrower],
                NO_DNS.parse().unwrap(),
                OPEN_ROUTE,
            ))
            .await
            .unwrap_err();
        assert!(err.contains(&format!("clashes with {v4}")), "{err}");
        // Nothing changed: the old address still serves.
        let echo = tcp_echo().await;
        let local = format!("127.0.0.1:{port}").parse().unwrap();
        assert_eq!(
            tcp_outcome(local, &Address::Ip(echo), 90, b"x")
                .await
                .unwrap(),
            b"x"
        );
    });
}

#[test]
fn an_ipv4_wildcard_joins_an_ipv6_one_on_its_port() {
    run(async || {
        let port = free_port();
        let v6 = format!("[::]:{port}");
        let server = start_config(config_with(&[&v6], NO_DNS.parse().unwrap(), OPEN_ROUTE));
        // The IPv6 wildcard serves IPv6 only.
        let local4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        assert!(TcpStream::connect(local4).await.is_err());
        // TCP and UDP both bind the IPv4 wildcard beside it.
        let v4 = format!("0.0.0.0:{port}");
        server
            .reloader
            .reload(config_with(
                &[&v6, &v4],
                NO_DNS.parse().unwrap(),
                OPEN_ROUTE,
            ))
            .await
            .unwrap();
        let echo = tcp_echo().await;
        let local6 = format!("[::1]:{port}").parse().unwrap();
        for (local, salt) in [(local6, 92), (local4, 93)] {
            assert_eq!(
                tcp_outcome(local, &Address::Ip(echo), salt, b"x")
                    .await
                    .unwrap(),
                b"x",
                "{local}"
            );
        }
    });
}

const NO_DNS: &str = "127.0.0.1:9";

#[test]
fn reload_swaps_rules_and_listeners_without_dropping_connections() {
    run(async || {
        let echo = tcp_echo().await;
        let server = start_with(NO_DNS.parse().unwrap(), OPEN_ROUTE);
        let dns = NO_DNS.parse().unwrap();

        // A connection opened before the reload, mid-stream across it.
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let mut wire = Vec::new();
        let mut sealer = RequestSealer::new(&psk(), Salt::new(&[41; 16]))
            .seal_head(&Address::Ip(echo), 0, b"before", now(), &mut wire)
            .unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut head = vec![0u8; response_fixed_len(METHOD)];
        stream.read_exact(&mut head).await.unwrap();
        let mut reader: ChunkReader =
            open_response_head(&psk(), &mut head, &Salt::new(&[41; 16]), now()).unwrap();
        let mut read_payload = async |stream: &mut TcpStream, want: usize| {
            let mut received = Vec::new();
            let mut buf = vec![0u8; 0x1_0000 + TAG_LEN];
            while received.len() < want {
                let chunk = &mut buf[..reader.needed()];
                stream.read_exact(chunk).await.unwrap();
                if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
                    received.extend_from_slice(plain);
                }
            }
            received
        };
        assert_eq!(read_payload(&mut stream, 6).await, b"before");

        // New rules reject the echo port; a second address opens.
        let port = free_port();
        let reject = format!(
            "{OPEN_ROUTE}[[route.rules]]\nport = {}\naction = \"reject\"\n",
            echo.port()
        );
        let second = format!("127.0.0.1:{port}");
        server
            .reloader
            .reload(config_with(&["127.0.0.1:0", &second], dns, &reject))
            .await
            .unwrap();
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 42, b"x").await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        let other = tcp_echo().await;
        let second: SocketAddr = second.parse().unwrap();
        assert_eq!(
            tcp_outcome(second, &Address::Ip(other), 43, b"new")
                .await
                .unwrap(),
            b"new"
        );
        // The old connection keeps relaying under the rules it started with.
        let chunk = b"after";
        let mut more = vec![0u8; ChunkSealer::PREFIX_LEN + chunk.len() + TAG_LEN];
        more[ChunkSealer::PREFIX_LEN..ChunkSealer::PREFIX_LEN + chunk.len()].copy_from_slice(chunk);
        sealer.seal(&mut more).unwrap();
        stream.write_all(&more).await.unwrap();
        assert_eq!(read_payload(&mut stream, 5).await, b"after");

        // Dropping the first address closes its listener, not its connections.
        server
            .reloader
            .reload(config_with(&[&second.to_string()], dns, OPEN_ROUTE))
            .await
            .unwrap();
        assert!(TcpStream::connect(server.tcp).await.is_err());
        assert_eq!(
            tcp_outcome(second, &Address::Ip(echo), 44, b"open")
                .await
                .unwrap(),
            b"open"
        );
        let udp_echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&client_packet(21, 0, udp_echo, b"u"), second)
            .await
            .unwrap();
        let mut buf = vec![0u8; 2048];
        let n = timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let key = HeaderKey::new(&psk());
        let reply = open_server_packet(&key, &psk(), &mut buf[..n], now()).unwrap();
        assert_eq!(reply.payload, b"u");
        drop(stream);
    });
}

#[test]
fn failed_reload_changes_nothing() {
    run(async || {
        let echo = tcp_echo().await;
        let server = start_with(NO_DNS.parse().unwrap(), OPEN_ROUTE);
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = taken.local_addr().map(|a| (taken, a)).unwrap();
        let reject = format!(
            "{OPEN_ROUTE}[[route.rules]]\nport = {}\naction = \"reject\"\n",
            echo.port()
        );
        let busy = taken.1.to_string();
        let err = server
            .reloader
            .reload(config_with(
                &["127.0.0.1:0", &busy],
                NO_DNS.parse().unwrap(),
                &reject,
            ))
            .await
            .unwrap_err();
        assert!(err.contains(&busy), "{err}");
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 51, b"still")
                .await
                .unwrap(),
            b"still"
        );
    });
}

#[test]
fn local_rule_set_files_reload_when_changed() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("local");
        let file = dir.join("ports.json");
        let set = |port: u16| format!("{{\"version\": 3, \"rules\": [{{\"port\": [{port}]}}]}}");
        std::fs::write(&file, set(1)).unwrap();
        let route = format!(
            "{OPEN_ROUTE}[[route.rules]]\nrule_set = \"ports\"\naction = \"reject\"\n\
             [[route.rule_set]]\ntag = \"ports\"\ntype = \"local\"\npath = \"{}\"\n",
            file.display()
        );
        let server = start_with(NO_DNS.parse().unwrap(), &route);
        assert!(
            tcp_outcome(server.tcp, &Address::Ip(echo), 61, b"a")
                .await
                .is_ok()
        );

        // Replaced by rename, as editors and deploy tools do.
        let tmp = dir.join("ports.json.tmp");
        std::fs::write(&tmp, set(echo.port())).unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        let mut salt = 62;
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        loop {
            let outcome = tcp_outcome(server.tcp, &Address::Ip(echo), salt, b"b").await;
            salt += 1;
            if outcome == Err(std::io::ErrorKind::ConnectionReset) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "file change not picked up"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // A broken file keeps the rules in force.
        std::fs::write(&file, "{ not json").unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            tcp_outcome(server.tcp, &Address::Ip(echo), salt, b"c").await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
    });
}

/// One control request, made off the runtime thread.
async fn control<T: serde::de::DeserializeOwned + Send + 'static>(
    socket: &Path,
    request: Request,
) -> Result<T, String> {
    let socket = socket.to_owned();
    tokio::task::spawn_blocking(move || {
        ssp::control::request(&socket, &request).map_err(|e| e.to_string())
    })
    .await
    .unwrap()
}

/// The server's reply to one raw request line.
async fn control_line(socket: &Path, line: String) -> serde_json::Value {
    let socket = socket.to_owned();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream.write_all(line.as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    })
    .await
    .unwrap()
}

/// Requests the server must refuse, and the framing it must accept.
async fn refuses_other_requests(socket: &Path) {
    // A request of another protocol version, or none at all, is refused.
    for line in [
        "status\n",
        "{\"v\":2,\"op\":\"status\"}\n",
        "{\"v\":1,\"op\":\"restart\"}\n",
    ] {
        let reply = control_line(socket, line.to_owned()).await;
        assert_eq!(reply["v"], 1, "{reply}");
        assert!(reply["error"].is_string(), "{line}: {reply}");
    }
    let reply = control_line(socket, "{\"v\":1.0,\"op\":\"status\"}\n".to_owned()).await;
    let error = reply["error"].as_str().unwrap();
    assert!(error.starts_with("control protocol 1.0;"), "{reply}");
    // A repeated ID counts once; what follows the newline is ignored.
    let reply = control_line(
        socket,
        "{\"v\":1,\"op\":\"close\",\"ids\":[7,7]}\nrest".to_owned(),
    )
    .await;
    assert_eq!(reply["ok"]["unknown"], serde_json::json!([7]), "{reply}");
    // A request may end at EOF instead of a newline, and may fill the
    // buffer exactly.
    let status = control_line(socket, "{\"v\":1,\"op\":\"status\"}".to_owned()).await;
    assert!(status["ok"]["tcp"].is_object(), "{status}");
    let padded = |len: usize| {
        let line = "{\"v\":1,\"op\":\"status\",\"x\":\"\"}\n";
        line.replace("\"\"}", &format!("\"{}\"}}", "x".repeat(len - line.len())))
    };
    let full = padded(4096);
    assert_eq!(full.len(), 4096);
    let status = control_line(socket, full).await;
    assert!(status["ok"]["tcp"].is_object(), "{status}");
    let mut at_eof = padded(4097);
    at_eof.pop();
    let status = control_line(socket, at_eof).await;
    assert!(status["ok"]["tcp"].is_object(), "{status}");
    // One byte more is reported as too long, not as another protocol,
    // however many reads the rest takes.
    let reply = control_line(socket, padded(4097)).await;
    assert_eq!(reply["error"], "request longer than 4096 bytes", "{reply}");
    let reply = control_line(socket, padded(40_000)).await;
    assert_eq!(reply["error"], "request longer than 4096 bytes", "{reply}");
    let reply = control_line(socket, "x".repeat(5000)).await;
    assert_eq!(reply["error"], "request longer than 4096 bytes", "{reply}");
    // A client that keeps sending past the limit still hears why, once the
    // read deadline passes.
    let socket = socket.to_owned();
    let reply = tokio::task::spawn_blocking(move || {
        use std::io::{Read as _, Write as _};
        let mut stream = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        stream.write_all(&[b'x'; 5000]).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();
    assert!(reply.contains("request longer than 4096 bytes"), "{reply}");
}

#[test]
fn control_socket_reports_status_and_reloads_from_disk() {
    run(async || {
        let echo = tcp_echo().await;
        let dir = Scratch::new("control");
        let socket = dir.join("control.sock");
        let file = dir.join("config.toml");
        let text = |route: &str| {
            format!(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
                 [dns]\nservers = [\"{NO_DNS}\"]\n[control]\nsocket = \"control.sock\"\n{route}",
                METHOD.name()
            )
        };
        std::fs::write(&file, text(OPEN_ROUTE)).unwrap();
        let config = Config::load(&file).unwrap();
        let listeners = Listeners::bind(&config).unwrap();
        let tcp = listeners.tcp_addrs().unwrap()[0];
        let (stop, stopped) = oneshot::channel::<()>();
        let (_reloader, reloads) = ssp::reloader();
        let served = tokio::task::spawn_local(async move {
            listeners
                .serve(config, reloads, async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let ask = |request| control::<serde_json::Value>(&socket, request);
        assert_eq!(
            tcp_outcome(tcp, &Address::Ip(echo), 71, b"x")
                .await
                .unwrap(),
            b"x"
        );
        // The server ends the relay after the client has its echo.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let status = loop {
            let status = ask(Request::Status).await.unwrap();
            if status["tcp"]["open"] == 0 || tokio::time::Instant::now() > deadline {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(status["tcp"]["open"], 0, "{status}");
        assert_eq!(status["tcp"]["accepted"], 1, "{status}");

        std::fs::write(
            &file,
            text(&format!(
                "{OPEN_ROUTE}[[route.rules]]\nport = {}\naction = \"reject\"\n",
                echo.port()
            )),
        )
        .unwrap();
        ask(Request::Reload).await.unwrap();
        assert_eq!(
            tcp_outcome(tcp, &Address::Ip(echo), 72, b"y").await,
            Err(std::io::ErrorKind::ConnectionReset)
        );
        std::fs::write(&file, "listen = [").unwrap();
        let err = ask(Request::Reload).await.unwrap_err();
        assert!(err.contains("parse"), "{err}");
        refuses_other_requests(&socket).await;

        // The socket moves, then goes.
        let moved = dir.join("control2.sock");
        std::fs::write(
            &file,
            text(OPEN_ROUTE).replace("control.sock", "control2.sock"),
        )
        .unwrap();
        ask(Request::Reload).await.unwrap();
        assert!(!socket.exists());
        control::<Status>(&moved, Request::Status).await.unwrap();
        std::fs::write(
            &file,
            text(OPEN_ROUTE).replace("[control]\nsocket = \"control.sock\"\n", ""),
        )
        .unwrap();
        control::<()>(&moved, Request::Reload).await.unwrap();
        assert!(!moved.exists());

        drop(stop);
        served.await.unwrap();
        assert!(!socket.exists());
    });
}

/// The system's TCP congestion control; loopback has no route `congctl`.
fn default_congestion() -> String {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn conns_lists_and_closes_connections_and_sessions() {
    run(async || {
        let echo = tcp_echo().await;
        let udp_target = udp_echo().await;
        let dir = Scratch::new("conns");
        let socket = dir.join("control.sock");
        let config = Config::parse(
            &format!(
                "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
                 [dns]\nservers = [\"{NO_DNS}\"]\n[control]\nsocket = \"{}\"\n{OPEN_ROUTE}",
                METHOD.name(),
                socket.display()
            ),
            Path::new("."),
        )
        .unwrap();
        let listeners = Listeners::bind(&config).unwrap();
        let tcp = listeners.tcp_addrs().unwrap()[0];
        let udp = listeners.udp_addrs().unwrap()[0];
        let (_stop, stopped) = oneshot::channel::<()>();
        let (_reloader, reloads) = ssp::reloader();
        tokio::task::spawn_local(async move {
            let _ = listeners
                .serve(config, reloads, async {
                    let _ = stopped.await;
                })
                .await;
        });
        let conns = async || {
            control::<Conns>(&socket, Request::Conns)
                .await
                .unwrap()
                .conns
        };
        let close = async |id| {
            control::<Closed>(&socket, Request::Close { ids: vec![id] })
                .await
                .unwrap()
        };

        let mut stream = TcpStream::connect(tcp).await.unwrap();
        stream
            .write_all(&request(echo, 81, b"hold", &[]))
            .await
            .unwrap();
        assert_eq!(read_response(&mut stream, 81, 4).await, b"hold");
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&client_packet(31, 0, udp_target, b"u"), udp)
            .await
            .unwrap();
        let mut buf = vec![0u8; 2048];
        timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();

        let list = conns().await;
        let tcp_conn = list.iter().find(|c| c.transport == Transport::Tcp).unwrap();
        assert_eq!(tcp_conn.target, Some(echo.to_string()), "{list:?}");
        assert_eq!((tcp_conn.up, tcp_conn.down), (4, 4), "{list:?}");
        assert_eq!(tcp_conn.idle_secs, None, "{list:?}");
        let default = default_congestion();
        assert_eq!(tcp_conn.congestion.as_ref(), Some(&default), "{list:?}");
        let udp_conn = list.iter().find(|c| c.transport == Transport::Udp).unwrap();
        assert_eq!(udp_conn.target, Some(udp_target.to_string()), "{list:?}");
        assert_eq!(udp_conn.session.as_deref(), Some("000000000000001f"));
        assert!(udp_conn.idle_secs.is_some(), "{list:?}");
        assert_eq!(udp_conn.congestion, None, "{list:?}");
        let status = control::<Status>(&socket, Request::Status).await.unwrap();
        assert_eq!(status.tcp.congestion, [(default, 1)].into());

        let closed = close(tcp_conn.id).await;
        assert_eq!((closed.closed, closed.unknown), (vec![tcp_conn.id], vec![]));
        let mut rest = Vec::new();
        timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("closed connection still open")
            .unwrap();
        close(udp_conn.id).await;
        let list = conns().await;
        assert!(list.is_empty(), "{list:?}");
        // The closed session's replay window stays: a replay opens nothing,
        // a fresh packet reopens the session.
        client
            .send_to(&client_packet(31, 0, udp_target, b"u"), udp)
            .await
            .unwrap();
        assert!(
            timeout(Duration::from_millis(300), client.recv(&mut buf))
                .await
                .is_err()
        );
        client
            .send_to(&client_packet(31, 1, udp_target, b"v"), udp)
            .await
            .unwrap();
        timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .expect("a new packet ID reopens the session")
            .unwrap();
        let closed = close(999_999).await;
        assert_eq!((closed.closed, closed.unknown), (vec![], vec![999_999]));
    });
}

#[test]
fn route_trace_shows_each_step() {
    use ssp_route::Network::{Tcp, Udp};
    run(async || {
        let (dns, _) = fake_dns().await;
        let route = "[[route.rules]]\naction = \"sniff\"\n\
             [[route.rules]]\nnetwork = \"udp\"\nprotocol = \"quic\"\naction = \"reject\"\n\
             [[route.rules]]\ndomain = \"echo.test\"\naction = \"resolve\"\nstrategy = \"ipv4_only\"\n\
             [[route.rules]]\nip_cidr = \"127.0.0.0/8\"\noutbound = \"block\"\n";
        let config = || config_with(&["127.0.0.1:0"], dns, route);
        let trace = async |args: ssp::trace::TraceArgs| {
            ssp::trace::trace(config(), &args)
                .await
                .unwrap()
                .to_string()
        };
        let args = |network, sniff: Option<&str>, target: &str| ssp::trace::TraceArgs {
            network,
            source: None,
            sniff: sniff.map(Into::into),
            target: target.into(),
        };

        let out = trace(args(Tcp, None, "echo.test:80")).await;
        assert_eq!(
            out,
            "rules[0] sniff\n  sniffed: nothing\nrules[2] resolve ipv4_only\n  resolved: [127.0.0.1]\n\
             rules[3] route block\n=> block\n"
        );
        let out = trace(args(Udp, Some("quic:Any.test"), "192.0.2.1:443")).await;
        assert!(
            out.ends_with("rules[1] reject default\n=> reject (reset)\n"),
            "{out}"
        );
        // QUIC is not sniffed over TCP; the guard refuses private addresses.
        let out = trace(args(Tcp, Some("quic"), "10.0.0.2:443")).await;
        assert!(out.contains("sniffed: nothing\n"), "{out}");
        assert!(
            out.contains("final: direct\n=> direct to 10.0.0.2:443\n"),
            "{out}"
        );
        assert!(out.contains("block_private refuses [10.0.0.2]"), "{out}");
        // The server speaks first on SMTP: nothing to sniff, so no wait.
        let out = trace(args(Tcp, Some("tls:mail.test"), "192.0.2.1:25")).await;
        assert!(
            out.starts_with(
                "rules[0] sniff\n  not sniffed: the server speaks first on this port\n"
            ),
            "{out}"
        );
    });
}

#[test]
fn route_options_apply_as_soon_as_matched() {
    use ssp_route::Network::Tcp;
    run(async || {
        let (dns, _) = fake_dns().await;
        // Later rules see the overridden destination, as in sing-box.
        let route = "[[route.rules]]\ndomain = \"ip.test\"\naction = \"route-options\"\noverride_address = \"192.0.2.9\"\noverride_port = 8443\n\
             [[route.rules]]\nip_cidr = \"192.0.2.9/32\"\nport = 8443\noutbound = \"block\"\n\
             [[route.rules]]\ndomain = \"name.test\"\naction = \"route-options\"\noverride_address = \"Echo.Test\"\n\
             [[route.rules]]\ndomain = \"echo.test\"\naction = \"resolve\"\nstrategy = \"ipv4_only\"\n\
             [[route.rules]]\nip_cidr = \"127.0.0.0/8\"\nport = 80\noutbound = \"block\"\n";
        let trace = async |target: &str| {
            let args = ssp::trace::TraceArgs {
                network: Tcp,
                source: None,
                sniff: None,
                target: target.into(),
            };
            ssp::trace::trace(config_with(&["127.0.0.1:0"], dns, route), &args)
                .await
                .unwrap()
                .to_string()
        };
        let out = trace("ip.test:80").await;
        assert!(out.ends_with("rules[1] route block\n=> block\n"), "{out}");
        // A resolve after the override looks up the new name.
        let out = trace("name.test:80").await;
        assert!(
            out.contains("rules[3] resolve ipv4_only\n  resolved: [127.0.0.1]\n"),
            "{out}"
        );
        assert!(out.ends_with("rules[4] route block\n=> block\n"), "{out}");
        // Untouched destinations go on as before.
        let out = trace("other.test:80").await;
        assert!(
            out.starts_with("final: direct\n=> direct to other.test:80\n"),
            "{out}"
        );
    });
}
