//! The server end to end, in process, driven by the ss2022 client half.

#![expect(clippy::unwrap_used, reason = "a failure here fails the test")]
#![expect(
    clippy::too_many_lines,
    reason = "a test walks one scenario from start to end"
)]

#[path = "../src/captured.rs"]
mod captured;
mod common;

use std::{
    cell::{Cell, RefCell},
    net::{Ipv6Addr, SocketAddr},
    os::fd::AsRawFd as _,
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
    Listeners, Reloader, client,
    config::Config,
    proto::{Closed, Conns, Request, Status, Transport},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::LocalSet,
    time::timeout,
};
use tracing::Level;

use crate::{
    captured::Captured,
    common::{Scratch, free_port, now},
};

const PSK: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const OTHER_PSK: &str = "ZmVkY2JhOTg3NjU0MzIxMA==";
const METHOD: Method = Method::Aes128Gcm;

fn psk() -> Psk {
    Psk::from_base64(METHOD, PSK).unwrap()
}

struct Running {
    tcp: SocketAddr,
    udp: SocketAddr,
    /// Every UDP listen address, `udp` first.
    udps: Vec<SocketAddr>,
    reloader: Reloader,
    /// Holds `config.toml`, which reloads read, and what it names.
    dir: Scratch,
    /// Dropping it starts shutdown.
    stop: oneshot::Sender<()>,
    /// Ends when `serve` returns.
    served: tokio::task::JoinHandle<()>,
}

impl Running {
    /// Rewrites the configuration file and has the server read it.
    async fn reload(&self, config: &str) -> Result<(), String> {
        std::fs::write(self.dir.join("config.toml"), config).unwrap();
        self.reloader.reload().await.map_err(|e| e.to_string())
    }
}

/// Test targets live on loopback, so the private-address guard is off
/// unless a test turns it on.
const OPEN: &str = "[outbound]\nblock_private = false\n";

fn start() -> Running {
    start_with_dns("127.0.0.1:9".parse().unwrap())
}

fn start_with_dns(dns: SocketAddr) -> Running {
    start_with(dns, OPEN)
}

/// Port 9 (discard) as the DNS server: nothing answers, so a test that
/// needs DNS must bring its own.
fn start_with(dns: SocketAddr, extra: &str) -> Running {
    start_config(&config_with(&["127.0.0.1:0"], dns, extra))
}

/// Extra `[tcp]` settings on top of the test defaults.
fn start_tcp(tcp: &str) -> Running {
    start_config(&config_with_tcp(
        &["127.0.0.1:0"],
        "127.0.0.1:9".parse().unwrap(),
        tcp,
        OPEN,
    ))
}

fn start_config(config: &str) -> Running {
    let dir = Scratch::new("server");
    let file = dir.join("config.toml");
    std::fs::write(&file, config).unwrap();
    let config = Config::load(&file).unwrap();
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
        dir,
        stop,
        served,
    }
}

/// `extra` follows the `[dns]` section: keys there go into it.
fn config_with(listen: &[&str], dns: SocketAddr, extra: &str) -> String {
    config_with_tcp(listen, dns, "", extra)
}

fn config_with_tcp(listen: &[&str], dns: SocketAddr, tcp: &str, extra: &str) -> String {
    let listen: Vec<String> = listen.iter().map(|a| format!("\"{a}\"")).collect();
    format!(
        "listen = [{}]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
         [tcp]\nhandshake_timeout = \"1s\"\nreject_hold = \"2s\"\n{tcp}\
         [dns]\nservers = [\"{dns}\"]\ntimeout = \"1s\"\n{extra}",
        listen.join(", "),
        METHOD.name()
    )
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

/// Asserts the server ends `stream` no sooner than `min` and no later than
/// `max`; returns how.
async fn ends_between(stream: &mut TcpStream, min: Duration, max: Duration) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let started = tokio::time::Instant::now();
    let deadline = started + max;
    let end = loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            Ok(end) => break end,
            Err(elapsed) => panic!("still open: {elapsed} ({max:?})"),
        }
    };
    let took = started.elapsed();
    assert!(took >= min, "ended after {took:?}, before {min:?}");
    end.map(drop)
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

async fn read_response(
    stream: &mut (impl AsyncRead + Unpin),
    salt_fill: u8,
    want: usize,
) -> Vec<u8> {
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

/// Reads until the connection ends, for `pause` between reads; all that came,
/// and how it ended.
async fn read_slowly(
    stream: &mut (impl AsyncRead + Unpin),
    pause: Duration,
) -> (Vec<u8>, Result<(), std::io::ErrorKind>) {
    let mut received = Vec::new();
    let mut buf = vec![0u8; 8 * 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return (received, Ok(())),
            Ok(n) => received.extend_from_slice(&buf[..n]),
            Err(e) => return (received, Err(e.kind())),
        }
        if !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
    }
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
        let mut variable = request(echo, 7, b"x", &[]);
        variable[fixed] ^= 1;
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
            ("tampered variable header", &variable[..]),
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

fn start_limited(max_connections: usize) -> Running {
    let limits = format!("{OPEN}[limits]\nmax_connections = {max_connections}\n");
    start_with("127.0.0.1:9".parse().unwrap(), &limits)
}

/// Asserts the server resets `stream` within 500 ms.
async fn is_reset(stream: &mut TcpStream) {
    let mut buf = [0u8; 16];
    let end = timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
    assert_eq!(
        end.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
}

/// Asserts `stream` stays open and silent for 100 ms.
async fn stays_open(stream: &mut TcpStream) {
    let mut buf = [0u8; 16];
    let read = timeout(Duration::from_millis(100), stream.read(&mut buf)).await;
    assert!(read.is_err(), "{read:?}");
}

#[test]
fn held_probes_do_not_lock_out_users() {
    run(async || {
        let server = start_limited(8);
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
        is_reset(&mut probes[0]).await;
        stays_open(&mut probes[1]).await;
    });
}

#[test]
fn held_probes_are_evicted_before_older_handshakes() {
    run(async || {
        let server = start_limited(2);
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
        is_reset(&mut probe).await;
        stays_open(&mut silent).await;
    });
}

#[test]
fn authenticated_connections_are_never_evicted() {
    run(async || {
        let server = start_limited(2);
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
        is_reset(&mut late).await;
        for user in &mut users {
            stays_open(user).await;
        }
    });
}

/// All is written and the target silent, but the client still has most of it to
/// take: what the target sends then must arrive too.
#[test]
fn a_client_that_is_still_receiving_is_not_idle() {
    run(async || {
        let server = start_tcp("idle_timeout = \"1s\"\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = slow_socket().connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(target, 50, b"x", &[]))
            .await
            .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        let sent = async {
            accepted.write_all(&vec![7u8; 400_000]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
            accepted.write_all(&vec![7u8; 50_000]).await.unwrap();
        };
        // Takes about three seconds.
        let received = async {
            let mut taken = 0;
            while taken < 450_000 {
                taken += stream.read(&mut [0u8; 8 * 1024]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::join!(sent, received);
    });
}

/// A chunk that takes longer than the limit to arrive, while both directions
/// are open and once the target has finished its own.
#[test]
fn a_client_that_is_still_sending_a_chunk_is_not_idle() {
    run(async || {
        for (salt, limit, target_finishes) in [
            (51, "idle_timeout = \"1s\"\n", false),
            (52, "half_close_timeout = \"1s\"\n", true),
        ] {
            let server = start_tcp(limit);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = listener.local_addr().unwrap();
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            let wire = request(target, salt, b"x", &[&vec![5; 60_000]]);
            let (start, rest) = wire.split_at(wire.len() - 50_000);
            stream.write_all(start).await.unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            if target_finishes {
                accepted.shutdown().await.unwrap();
            }
            for part in rest.chunks(10_000) {
                tokio::time::sleep(Duration::from_millis(400)).await;
                stream.write_all(part).await.unwrap();
            }
            let mut received = vec![0u8; 1 + 60_000];
            accepted.read_exact(&mut received).await.expect(limit);
        }
    });
}

/// A socket that takes little before its owner reads.
fn slow_socket() -> tokio::net::TcpSocket {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    socket
}

#[test]
fn slow_clients_finish_the_handshake_in_time() {
    run(async || {
        let echo = tcp_echo().await;
        let server = start();
        // The variable header may trail the fixed one within the handshake timeout.
        let wire = request(echo, 31, b"late", &[]);
        let (fixed, rest) = wire.split_at(request_fixed_len(METHOD));
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream.write_all(fixed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        stream.write_all(rest).await.unwrap();
        assert_eq!(read_response(&mut stream, 31, 4).await, b"late");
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
        let end = ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);

        // Idle limits off; once one side has finished, the other gets 1 s.
        let server = start_tcp("half_close_timeout = \"1s\"\n");
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(sink, 35, b"x", &[]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        stream.shutdown().await.unwrap();
        let end = ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);

        // No half-close limit: the idle limit still ends a half-closed connection.
        let server = start_tcp("idle_timeout = \"1s\"\nhalf_close_timeout = \"0s\"\n");
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(sink, 36, b"x", &[]))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let end = ends_between(
            &mut stream,
            Duration::from_millis(700),
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    });
}

/// A target for one connection: what it was sent, and how that ended.
async fn tcp_record() -> (
    SocketAddr,
    tokio::task::JoinHandle<(Vec<u8>, Result<(), std::io::ErrorKind>)>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = tokio::task::spawn_local(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let end = stream.read_to_end(&mut received).await;
        (received, end.map(drop).map_err(|e| e.kind()))
    });
    (addr, received)
}

#[test]
fn a_target_can_tell_a_cut_upload_from_a_finished_one() {
    run(async || {
        let server = start();
        for (salt, (name, missing, tampered)) in (41..).zip([
            ("finished", 0, false),
            ("cut after a length", b"chunk".len() + TAG_LEN, false),
            ("cut inside a payload", 1, false),
            ("tampered", 0, true),
        ]) {
            let (target, received) = tcp_record().await;
            let mut wire = request(target, salt, b"head", &[b"chunk"]);
            wire.truncate(wire.len() - missing);
            if tampered {
                *wire.last_mut().unwrap() ^= 1;
            }
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            stream.write_all(&wire).await.unwrap();
            stream.shutdown().await.unwrap();

            let received = timeout(Duration::from_secs(3), received).await;
            let expected = if missing == 0 && !tampered {
                (b"headchunk".to_vec(), Ok(()))
            } else {
                (b"head".to_vec(), Err(std::io::ErrorKind::ConnectionReset))
            };
            assert_eq!(received.expect(name).unwrap(), expected, "{name}");
        }
    });
}

/// A target that reads slowly gets all that came before the cut.
#[test]
fn a_cut_upload_arrives_before_the_reset() {
    run(async || {
        let server = start();
        let (listener, target) = slow_listener();
        let upload = vec![7u8; 60_000];
        let chunks = [&upload[..]; 9];
        let mut wire = request(target, 46, b"x", &chunks);
        // The last chunk is cut after its length.
        wire.truncate(wire.len() - upload.len() - TAG_LEN);
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut received = Vec::new();
        let end = accepted.read_to_end(&mut received).await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(received.len(), 1 + 8 * upload.len());
    });
}

/// A client that reads slowly gets all that the target sent, then sees
/// whether that was the whole.
#[test]
fn a_client_can_tell_a_cut_download_from_a_finished_one() {
    run(async || {
        let server = start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        for (salt, cut) in [(47, false), (48, true)] {
            let mut stream = slow_socket().connect(server.tcp).await.unwrap();
            stream
                .write_all(&request(target, salt, b"x", &[]))
                .await
                .unwrap();
            // The relay ends with the download, most of it yet to be read.
            stream.shutdown().await.unwrap();
            let (mut accepted, _) = listener.accept().await.unwrap();
            accepted.read_exact(&mut [0u8; 1]).await.unwrap();
            accepted.write_all(&vec![7u8; 400_000]).await.unwrap();
            // The server has read it all: a reset would drop what it has not.
            while ssp_net::unacknowledged(&accepted).unwrap() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            if cut {
                ssp_net::set_linger_zero(&accepted).unwrap();
            }
            drop(accepted);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(
                read_response(&mut stream, salt, 400_000).await.len(),
                400_000
            );
            let end = stream.read_to_end(&mut Vec::new()).await;
            let end = end.map_err(|e| e.kind());
            let expected = if cut {
                Err(std::io::ErrorKind::ConnectionReset)
            } else {
                Ok(0)
            };
            assert_eq!(end, expected);
        }
    });
}

/// The client may stop reading for longer than the limit, and all but the end
/// of the relay is in the kernel by then.
#[test]
fn a_client_gets_all_of_a_download_that_went_idle() {
    run(async || {
        let server = start_tcp("idle_timeout = \"1s\"\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = slow_socket().connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(target, 49, b"x", &[]))
            .await
            .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(&vec![7u8; 400_000]).await.unwrap();
        // The target keeps the connection open.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (received, end) = read_slowly(&mut stream, Duration::from_millis(60)).await;
        read_response(&mut &received[..], 49, 400_000).await;
        assert_eq!(end, Err(std::io::ErrorKind::ConnectionReset));
    });
}

/// The target answers and closes before it has taken the whole upload, which
/// leaves some unread by the server too.
#[test]
fn a_client_still_sending_gets_all_of_an_early_response() {
    run(async || {
        let server = start();
        let (listener, target) = slow_listener();
        let stream = slow_socket().connect(server.tcp).await.unwrap();
        let (mut read, mut write) = stream.into_split();
        let upload = vec![7u8; 60_000];
        // More than fits in the socket buffers on the way.
        let wire = request(target, 51, b"x", &[&upload[..]; 200]);
        let sending = tokio::task::spawn_local(async move {
            let _ = write.write_all(&wire).await;
            write
        });
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(&vec![7u8; 200_000]).await.unwrap();
        // The download has finished when the upload fails.
        accepted.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(accepted);
        let (received, _) = read_slowly(&mut read, Duration::from_millis(20)).await;
        read_response(&mut &received[..], 51, 200_000).await;
        drop(sending.await);
    });
}

/// So does one that reads nothing before it has sent all, however much the
/// target left.
#[test]
fn a_client_that_sends_all_before_it_reads_gets_an_early_response() {
    run(async || {
        let server = start();
        let (listener, target) = slow_listener();
        let mut stream = slow_socket().connect(server.tcp).await.unwrap();
        let upload = vec![7u8; 60_000];
        let wire = request(target, 53, b"x", &[&upload[..]; 200]);
        let answering = tokio::task::spawn_local(async move {
            let (mut accepted, _) = listener.accept().await.unwrap();
            accepted.read_exact(&mut [0u8; 1]).await.unwrap();
            accepted.write_all(&vec![7u8; 200_000]).await.unwrap();
            accepted.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        timeout(Duration::from_secs(10), stream.write_all(&wire))
            .await
            .expect("the upload is stuck")
            .unwrap();
        answering.await.unwrap();
        let (received, _) = read_slowly(&mut stream, Duration::ZERO).await;
        read_response(&mut &received[..], 53, 200_000).await;
    });
}

/// Each side learns of a failure as soon as it has what was sent to it, however
/// long the other takes.
#[test]
fn a_client_whose_target_reads_nothing_sees_a_cut_at_once() {
    run(async || {
        let server = start();
        let (_listener, target) = slow_listener();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let upload = vec![7u8; 60_000];
        let mut wire = request(target, 58, b"x", &[&upload[..]; 9]);
        wire.truncate(wire.len() - 1);
        stream.write_all(&wire).await.unwrap();
        stream.shutdown().await.unwrap();
        let end = timeout(Duration::from_secs(5), stream.read(&mut [0u8; 1]))
            .await
            .expect("still open");
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    });
}

/// A relay that failed says so in its record, even if it is closed before its
/// client has taken what is left.
#[test]
fn a_relay_closed_while_it_delivers_is_recorded_with_what_had_failed() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run(async || {
        let server = start_with(NO_DNS.parse().unwrap(), &format!("{CONTROL}{OPEN}"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = slow_socket().connect(server.tcp).await.unwrap();
        let wire = request(target, 59, b"x", &[]);
        stream.write_all(&wire).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(&vec![7u8; 400_000]).await.unwrap();
        while ssp_net::unacknowledged(&accepted).unwrap() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ssp_net::set_linger_zero(&accepted).unwrap();
        drop(accepted);
        while written.lines("tcp cut short").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(written.lines("tcp closed").len(), 0);
        let socket = server.dir.join("control.sock");
        let list = control::<Conns>(&socket, Request::Conns).await.unwrap();
        let ids = vec![list.conns[0].id];
        control::<Closed>(&socket, Request::Close { ids })
            .await
            .unwrap();
        let (_, end) = read_slowly(&mut stream, Duration::ZERO).await;
        assert_eq!(end, Err(std::io::ErrorKind::ConnectionReset));
        let closed = written.lines("tcp closed");
        assert!(closed[0].contains("end=\"error\""), "{closed:?}");
    });
}

/// The same while the client has yet to get the rest of what the target sent.
#[test]
fn a_relay_closed_after_its_target_broke_off_is_recorded_with_that() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run(async || {
        let server = start_with(NO_DNS.parse().unwrap(), &format!("{CONTROL}{OPEN}"));
        let (listener, target) = slow_listener();
        let stream = slow_socket().connect(server.tcp).await.unwrap();
        let (_read, mut write) = stream.into_split();
        let wire = request(target, 66, b"x", &[&vec![7u8; 60_000][..]; 200]);
        let sending = tokio::task::spawn_local(async move {
            let _ = write.write_all(&wire).await;
            write
        });
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        fill(&mut accepted).await;
        // With an upload yet to be read, this resets the connection.
        drop(accepted);
        while written.lines("tcp peer gone").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let socket = server.dir.join("control.sock");
        let list = control::<Conns>(&socket, Request::Conns).await.unwrap();
        let ids = vec![list.conns[0].id];
        control::<Closed>(&socket, Request::Close { ids })
            .await
            .unwrap();
        while written.lines("tcp closed").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let closed = written.lines("tcp closed");
        assert!(closed[0].contains("end=\"error\""), "{closed:?}");
        assert_eq!(written.lines("tcp cut short").len(), 0);
        drop(sending.await);
    });
}

/// Writes to `stream` until the kernels on the way are full; how much that was.
async fn fill(stream: &mut TcpStream) -> usize {
    let piece = vec![7u8; 60_000];
    let mut written = 0;
    while let Ok(n) = timeout(Duration::from_millis(500), stream.write(&piece)).await {
        written += n.unwrap();
    }
    written
}

/// Reads from `stream` until `done`; what that was.
async fn read_until(stream: &mut (impl AsyncRead + Unpin), done: impl Fn() -> bool) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buf = vec![0u8; 8 * 1024];
    while !done() {
        let some = timeout(Duration::from_millis(10), stream.read(&mut buf)).await;
        received.extend_from_slice(&buf[..some.map_or(0, Result::unwrap)]);
    }
    received
}

/// The ends of a relay, the client's first, whose target has yet to read of more
/// than the server's send buffer grows to hold.
async fn stuck_upload(server: SocketAddr, salt: u8) -> (TcpStream, TcpStream) {
    let (listener, target) = slow_listener();
    let mut stream = TcpStream::connect(server).await.unwrap();
    let wire = request(target, salt, b"x", &[&vec![7u8; 60_000][..]; 200]);
    // The kernels on the way may take all of it.
    let sending = timeout(Duration::from_secs(1), stream.write_all(&wire));
    let (_, accepted) = tokio::join!(sending, listener.accept());
    (stream, accepted.unwrap().0)
}

/// Whether all written to `stream` has reached the server.
fn has_arrived(stream: &TcpStream) -> bool {
    ssp_net::unacknowledged(stream).unwrap() == 0
}

/// The target breaks off the upload while much of its response has yet to pass
/// the server, all of it or not.
#[test]
fn a_client_gets_what_the_target_sent_before_it_broke_off() {
    run(async || {
        let server = start();
        let (listener, target) = slow_listener();
        for (salt, whole) in [(54, false), (55, true)] {
            let stream = slow_socket().connect(server.tcp).await.unwrap();
            let (mut read, mut write) = stream.into_split();
            let wire = request(target, salt, b"x", &[&vec![7u8; 60_000][..]; 200]);
            let sending = tokio::task::spawn_local(async move {
                let _ = write.write_all(&wire).await;
                write
            });
            let (mut accepted, _) = listener.accept().await.unwrap();
            accepted.read_exact(&mut [0u8; 1]).await.unwrap();
            let sent = fill(&mut accepted).await;
            let mut received = read_until(&mut read, || has_arrived(&accepted)).await;
            if whole {
                accepted.shutdown().await.unwrap();
                received.extend(read_until(&mut read, || has_arrived(&accepted)).await);
            }
            // With an upload yet to be read, this resets the connection.
            drop(accepted);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (rest, end) = read_slowly(&mut read, Duration::ZERO).await;
            received.extend(rest);
            read_response(&mut &received[..], salt, sent).await;
            let expected = if whole {
                Ok(())
            } else {
                Err(std::io::ErrorKind::ConnectionReset)
            };
            assert_eq!(end, expected);
            drop(sending.await);
        }
    });
}

/// The client goes away, its response unread, while much of its upload has yet
/// to pass the server, all of it or not.
#[test]
fn a_target_gets_what_the_client_sent_before_it_went() {
    run(async || {
        let server = start();
        let (listener, target) = slow_listener();
        for (salt, whole) in [(56, false), (57, true)] {
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            let upload = vec![7u8; 60_000];
            let wire = request(target, salt, b"x", &[&upload[..]; 200]);
            let sending = tokio::task::spawn_local(async move {
                stream.write_all(&wire).await.unwrap();
                if whole {
                    stream.shutdown().await.unwrap();
                }
                stream
            });
            let (mut accepted, _) = listener.accept().await.unwrap();
            let mut received = read_until(&mut accepted, || sending.is_finished()).await;
            let stream = sending.await.unwrap();
            received.extend(read_until(&mut accepted, || has_arrived(&stream)).await);
            ssp_net::set_linger_zero(&stream).unwrap();
            drop(stream);
            // Two: the first is what the relay finds out by.
            for _ in 0..2 {
                accepted.write_all(b"x").await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let (rest, end) = read_slowly(&mut accepted, Duration::ZERO).await;
            assert_eq!(received.len() + rest.len(), 1 + 200 * upload.len());
            let expected = if whole {
                Ok(())
            } else {
                Err(std::io::ErrorKind::ConnectionReset)
            };
            assert_eq!(end, expected);
        }
    });
}

/// How long a client goes on sending until it is reset, one piece every 100 ms,
/// once the target has answered and closed and `pause` has passed. Where the
/// target leaves some `unread`, it closes with a reset.
async fn reset_after(server: SocketAddr, salt: u8, unread: bool, pause: Duration) -> Duration {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mut stream = TcpStream::connect(server).await.unwrap();
    let wire = request(target, salt, b"x", &[&[7u8; 1000][..]; 40]);
    let mut pieces = wire.chunks(wire.len() / 40);
    stream.write_all(pieces.next().unwrap()).await.unwrap();
    let (mut accepted, _) = listener.accept().await.unwrap();
    accepted.read_exact(&mut [0u8; 1]).await.unwrap();
    if unread {
        stream.write_all(pieces.next().unwrap()).await.unwrap();
        accepted.peek(&mut [0u8; 1]).await.unwrap();
    }
    accepted.write_all(b"no").await.unwrap();
    drop(accepted);
    tokio::time::sleep(pause).await;
    let started = tokio::time::Instant::now();
    for piece in pieces {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if stream.write_all(piece).await.is_err() {
            assert_eq!(read_response(&mut stream, salt, 2).await, b"no");
            return started.elapsed();
        }
    }
    panic!("never reset");
}

/// A client that was sent something has a moment to read it before what it
/// still sends is answered with a reset, however long ago that was: it may have
/// got it only now.
#[test]
fn a_client_is_not_reset_right_after_an_early_response() {
    run(async || {
        let server = start();
        let (none, late) = (Duration::ZERO, Duration::from_millis(2500));
        let after = tokio::join!(
            reset_after(server.tcp, 62, false, none),
            reset_after(server.tcp, 64, true, none),
            reset_after(server.tcp, 67, false, late),
        );
        for after in <[Duration; 3]>::from(after) {
            assert!(after > Duration::from_secs(1), "{after:?}");
        }
    });
}

/// The end of what a client sends is not the end of what it reads.
#[test]
fn a_half_closed_client_is_not_reset_right_after_a_cut_response() {
    run(async || {
        let server = start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(target, 68, b"x", &[]))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        assert_eq!(accepted.read_to_end(&mut Vec::new()).await.unwrap(), 1);
        accepted.write_all(b"no").await.unwrap();
        ssp_net::set_linger_zero(&accepted).unwrap();
        drop(accepted);
        assert_eq!(read_response(&mut stream, 68, 2).await, b"no");
        let started = tokio::time::Instant::now();
        let end = stream.read(&mut [0u8; 1]).await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        let after = started.elapsed();
        assert!(after > Duration::from_secs(1), "{after:?}");
    });
}

/// A target may close once it has answered, and a TLS client says goodbye after
/// that, which meets a reset. Nobody misses it.
#[test]
fn a_relay_did_not_fail_because_its_target_closed_first() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run(async || {
        let server = start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        let first = request(target, 69, b"x", &[]).len();
        let wire = request(target, 69, b"x", &[b"goodbye"]);
        stream.write_all(&wire[..first]).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(b"no").await.unwrap();
        drop(accepted);
        assert_eq!(read_response(&mut stream, 69, 2).await, b"no");
        stream.write_all(&wire[first..]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream.shutdown().await.unwrap();
        while written.lines("tcp closed").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let closed = written.lines("tcp closed");
        assert!(closed[0].contains("end=\"eof\""), "{closed:?}");
    });
}

/// A client that has long had its response may be about to send again: better
/// that it sees the reset before.
#[test]
fn a_client_that_was_silent_sees_a_cut_at_once() {
    run(async || {
        let server = start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(target, 70, b"x", &[]))
            .await
            .unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(b"no").await.unwrap();
        assert_eq!(read_response(&mut stream, 70, 2).await, b"no");
        tokio::time::sleep(Duration::from_millis(2500)).await;
        ssp_net::set_linger_zero(&accepted).unwrap();
        drop(accepted);
        let read = timeout(Duration::from_secs(1), stream.read(&mut [0u8; 1])).await;
        let error = read.expect("still open").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    });
}

/// The target may have to send all it has before it reads the rest of the
/// upload, but a download without end is not received for nobody.
#[test]
fn a_target_does_not_send_on_for_long_to_a_client_that_is_gone() {
    run(async || {
        let server = start();
        let (stream, mut accepted) = stuck_upload(server.tcp, 65).await;
        ssp_net::set_linger_zero(&stream).unwrap();
        drop(stream);
        let piece = vec![7u8; 60_000];
        let mut sent = 0;
        while let Ok(n) = timeout(Duration::from_millis(500), accepted.write(&piece)).await {
            sent += n.unwrap();
            assert!(sent < 64 << 20, "still sending");
        }
        // Not cut either: it can still have the rest of the upload.
        accepted.read_exact(&mut vec![0u8; 100_000]).await.unwrap();
    });
}

/// While the upload waits for a target that reads nothing, nobody reads from
/// the client to see that it is gone.
#[test]
fn a_relay_whose_client_is_gone_ends_though_its_target_reads_nothing() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run(async || {
        let server = start_tcp("half_close_timeout = \"100ms\"\n");
        let (stream, mut accepted) = stuck_upload(server.tcp, 63).await;
        ssp_net::set_linger_zero(&stream).unwrap();
        drop(stream);
        // The first look comes right away or 10 s after the last.
        let gone = async {
            while ssp_net::unacknowledged(&accepted).is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        timeout(Duration::from_secs(20), gone)
            .await
            .expect("still there");
        let (_, end) = read_slowly(&mut accepted, Duration::ZERO).await;
        assert_eq!(end, Err(std::io::ErrorKind::ConnectionReset));
        while written.lines("tcp closed").is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let closed = written.lines("tcp closed");
        assert!(closed[0].contains("end=\"error\""), "{closed:?}");
        assert!(closed[0].contains("reset by peer"), "{closed:?}");
    });
}

fn slow_listener() -> (TcpListener, SocketAddr) {
    let socket = slow_socket();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// All of a finished download must arrive too: closing its socket meanwhile
/// would answer what the client sends next with a reset, which drops the rest.
#[test]
fn a_client_that_sends_again_gets_all_of_a_finished_download() {
    run(async || {
        let server = start_tcp("half_close_timeout = \"1s\"\n");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let mut stream = slow_socket().connect(server.tcp).await.unwrap();
        let wire = request(target, 52, b"x", &[&[7u8; 100]]);
        let (first, later) = wire.split_at(wire.len() - 100);
        stream.write_all(first).await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        accepted.read_exact(&mut [0u8; 1]).await.unwrap();
        accepted.write_all(&vec![7u8; 200_000]).await.unwrap();
        accepted.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        stream.write_all(later).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (received, _) = read_slowly(&mut stream, Duration::ZERO).await;
        read_response(&mut &received[..], 52, 200_000).await;
    });
}

/// The relay ends while the target still has most of a finished upload to
/// read: it must get all of it.
#[test]
fn a_finished_upload_outlives_the_relay() {
    run(async || {
        let server = start_tcp("half_close_timeout = \"200ms\"\n");
        let (listener, target) = slow_listener();
        let upload = vec![7u8; 60_000];
        let chunks = [&upload[..]; 8];

        let mut stream = TcpStream::connect(server.tcp).await.unwrap();
        stream
            .write_all(&request(target, 45, b"x", &chunks))
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let (mut accepted, _) = listener.accept().await.unwrap();
        let end = ends_between(
            &mut stream,
            Duration::from_millis(1500),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        let mut received = Vec::new();
        accepted.read_to_end(&mut received).await.unwrap();
        assert_eq!(received.len(), 1 + chunks.len() * upload.len());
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
        let mut sessions = Vec::new();
        for client_session in [31, 32] {
            let packet = client_packet(client_session, 0, udp_target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
            let (mut reply, _) = receive(&socket).await;
            let reply = open_server_packet(&key, &psk, &mut reply, now()).unwrap();
            sessions.push(reply.separate.session_id);
        }
        assert_ne!(sessions[0], sessions[1]);
    });
}

/// Shutdown closes the listener at once, lets relays carry on for the
/// 5 s grace, then returns with them still open.
#[test]
fn shutdown_gives_open_relays_a_grace_period() {
    let (written, _default) = Captured::start(Level::INFO);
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
        let left = written.lines("stopping with connections still open");
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(left[0].ends_with(" connections=1"), "{}", left[0]);
    });
}

/// Probes held after a failed handshake are dropped at shutdown rather
/// than waited for, and those that fail during it are not held.
#[test]
fn shutdown_does_not_wait_for_held_probes() {
    run_paused(async || {
        let server = start();
        let mut probe = TcpStream::connect(server.tcp).await.unwrap();
        probe.write_all(&[0; 100]).await.unwrap();
        let mut late = TcpStream::connect(server.tcp).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let started = tokio::time::Instant::now();
        drop(server.stop);
        tokio::time::sleep(Duration::from_millis(100)).await;
        late.write_all(&[0; 100]).await.unwrap();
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

/// Opens a reply from the server and returns its source and payload.
fn open_reply(packet: &mut [u8]) -> (Address<'_>, &[u8]) {
    let psk = psk();
    let reply = open_server_packet(&HeaderKey::new(&psk), &psk, packet, now()).unwrap();
    (reply.source, reply.payload)
}

/// The next datagram at `socket` within `wait`, and its sender.
async fn receive_within(socket: &UdpSocket, wait: Duration) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = vec![0u8; 70_000];
    let (n, from) = timeout(wait, socket.recv_from(&mut buf))
        .await
        .ok()?
        .unwrap();
    buf.truncate(n);
    Some((buf, from))
}

/// The next datagram at `socket` and its sender.
async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let received = receive_within(socket, Duration::from_secs(3)).await;
    received.expect("a datagram within 3 s")
}

/// Asserts nothing reaches `socket` for 300 ms.
async fn stays_silent(socket: &UdpSocket) {
    let received = receive_within(socket, Duration::from_millis(300)).await;
    assert!(received.is_none(), "{received:?}");
}

/// Whether `packet` gets a reply from `server` within 500 ms.
async fn answered(socket: &UdpSocket, server: SocketAddr, packet: &[u8]) -> bool {
    socket.send_to(packet, server).await.unwrap();
    let reply = receive_within(socket, Duration::from_millis(500)).await;
    reply.is_some()
}

#[test]
fn udp_relays_and_rejects_replays() {
    run(async || {
        let server = start();
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let psk = psk();
        let key = HeaderKey::new(&psk);
        let mut server_session = None;
        for id in 0..3u64 {
            let payload = format!("packet {id}");
            let packet = client_packet(7, id, echo, payload.as_bytes());
            socket.send_to(&packet, server.udp).await.unwrap();
            let (mut reply, _) = receive(&socket).await;
            let reply = open_server_packet(&key, &psk, &mut reply, now()).unwrap();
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
        stays_silent(&socket).await;
    });
}

/// An empty datagram is a datagram: keepalives and hole punching send them.
#[test]
fn udp_relays_empty_datagrams() {
    run(async || {
        let server = start();
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket
            .send_to(&client_packet(80, 0, echo, b""), server.udp)
            .await
            .unwrap();
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply), (Address::Ip(echo), &b""[..]));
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
        socket
            .send_to(&client_packet(91, 0, echo, b"v6"), server.udp)
            .await
            .unwrap();
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply), (Address::Ip(echo), &b"v6"[..]));
    });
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
        let mut sources = Vec::new();
        for _ in &echoes {
            let (mut reply, _) = receive(&socket).await;
            let (Address::Ip(source), _) = open_reply(&mut reply) else {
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
        // One byte more than a reply can carry: dropped, not cut short.
        let packet = client_packet(52, 0, echo, &vec![1; 65_438]);
        socket.send_to(&packet, server.udp).await.unwrap();
        stays_silent(&socket).await;
        // The longest that fits comes back whole.
        let packet = client_packet(52, 1, echo, &vec![2; 65_437]);
        socket.send_to(&packet, server.udp).await.unwrap();
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply).1, vec![2; 65_437]);
    });
}

/// A DNS server answering every A query with 127.0.0.1, and anything else
/// with NODATA, after `delay`, but nothing for names that start with "dead",
/// nor a second time for one that starts with "once". One that starts with
/// "moved" has 127.0.0.2 at first, one with "gone" an address only then, and
/// neither a second answer to anything but A; one with "none" has no address,
/// one with "late" not at first. Keeps the questions it gets.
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
            let again = questions.borrow().contains(&question);
            questions.borrow_mut().push(question.clone());
            let name = &question[1..];
            let gone = name.starts_with(b"gone");
            let moved = name.starts_with(b"moved");
            let v4 = qtype == 1;
            if name.starts_with(b"dead")
                || (again && (name.starts_with(b"once") || ((moved || gone) && !v4)))
            {
                continue;
            }
            let absent = name.starts_with(b"none")
                || (gone && again)
                || (name.starts_with(b"late") && !again);
            let hit = v4 && !absent;
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(hit), 0, 0, 0, 0]);
            reply.extend_from_slice(&question);
            if hit {
                let host = 1 + u8::from(moved && !again);
                reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0]);
                reply.push(host);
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
        let extra = format!("strategy = \"ipv4_only\"\n[udp]\ntimeout = \"1s\"\n{OPEN}");
        let server = start_with(dns, &extra);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The first sweep runs 5 s after the start; an outbound socket last
        // used at 3.2 s is past its 1 s timeout then.
        tokio::time::sleep_until(started + Duration::from_millis(3200)).await;
        socket
            .send_to(&client_packet(53, 0, echo, b"ip"), server.udp)
            .await
            .unwrap();
        receive(&socket).await;
        // A new destination at 4.5 s: its lookup (0.8 s) spans that sweep.
        tokio::time::sleep_until(started + Duration::from_millis(4500)).await;
        let target = Address::Domain("echo.test", echo.port());
        for id in 1..=2 {
            socket
                .send_to(&client_packet_to(53, id, &target, b"name"), server.udp)
                .await
                .unwrap();
            // The queued packet and the next one both go out.
            let (mut reply, _) = receive(&socket).await;
            assert_eq!(open_reply(&mut reply).1, b"name");
        }
    });
}

#[test]
fn udp_holds_up_to_four_waiting_destinations() {
    holds_up_to_four_waiting_destinations(Duration::ZERO);
}

/// Past its TTL of 60 s the address does as well, there being no place to wait
/// for a newer one. That the name has no IPv6 address was good for 30 s only:
/// not knowing any more does not hold it back.
#[test]
fn udp_sends_to_an_expired_address_while_four_destinations_wait() {
    holds_up_to_four_waiting_destinations(Duration::from_secs(61));
}

/// `age`: how long ago the address known beforehand was looked up.
fn holds_up_to_four_waiting_destinations(age: Duration) {
    run_paused(async || {
        let (dns, asked) = slow_dns(Duration::from_millis(800)).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send_to = async |id: u64, target: &Address<'_>| {
            let packet = client_packet_to(57, id, target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        };
        // Looked up for another session.
        let known = Address::Domain("known.test", echo.port());
        let packet = client_packet_to(58, 0, &known, b"x");
        socket.send_to(&packet, server.udp).await.unwrap();
        receive(&socket).await;
        tokio::time::sleep(age).await;
        let names = ["a.test", "b.test", "c.test", "d.test"];
        for (id, name) in (1..).zip(names) {
            send_to(id, &Address::Domain(name, echo.port())).await;
        }
        // Four wait on their lookups; destinations decided on the spot
        // still go out, at once, and a fifth that would wait is dropped.
        send_to(5, &Address::Ip(echo)).await;
        send_to(6, &known).await;
        send_to(7, &Address::Domain("e.test", echo.port())).await;
        let started = tokio::time::Instant::now();
        for _ in 0..2 {
            let (mut reply, _) = receive(&socket).await;
            assert_eq!(open_reply(&mut reply).0, Address::Ip(echo));
        }
        assert!(started.elapsed() < Duration::from_millis(800));
        let mut answered = 0;
        let wait = Duration::from_secs(3);
        while receive_within(&socket, wait).await.is_some() {
            answered += 1;
        }
        assert_eq!(answered, 4, "a.test to d.test, not e.test");
        // The dropped one was never looked up, so it held no resolver slot.
        let e_test = b"\x01e\x04test";
        assert!(!asked.borrow().iter().any(|q| q.starts_with(e_test)));
    });
}

#[test]
fn udp_routes_a_domain_in_use_once() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("echo.test", echo.port());
        for id in 0..3 {
            let packet = client_packet_to(60, id, &target, b"x");
            assert!(answered(&socket, server.udp, &packet).await);
        }
        assert_eq!(written.lines("udp routed").len(), 1);
    });
}

/// A DNS server that went silent holds up no session whose address is known,
/// be it that the name is not known to lack IPv6 any more, or that the address
/// itself is past its TTL.
#[test]
fn udp_does_not_wait_out_a_silent_dns_server_with_an_address_in_hand() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("once.test", echo.port());
        // No IPv6: known for 30 s. The IPv4 address: for 60 s. A second session
        // does not wait again for the query the first one gave up on.
        for (session, later, limit) in [
            (70, 0, 60),
            (71, 40, 60),
            (72, 1, 10),
            (73, 40, 60),
            (74, 1, 10),
        ] {
            tokio::time::sleep(Duration::from_secs(later)).await;
            let started = tokio::time::Instant::now();
            let packet = client_packet_to(session, 0, &target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
            receive(&socket).await;
            let took = started.elapsed();
            assert!(took < Duration::from_millis(limit), "{session}: {took:?}");
        }
    });
}

/// Nor does it hold up a connection for longer than it takes to give up on it:
/// both families are given up on at once.
#[test]
fn tcp_gives_a_silent_dns_server_one_wait_with_an_address_in_hand() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = tcp_echo().await;
        let target = Address::Domain("once.test", echo.port());
        // The third comes while the second's queries are still out.
        for (salt, later, limit) in [(1, 0, 60), (2, 70, 60), (3, 1, 10)] {
            tokio::time::sleep(Duration::from_secs(later)).await;
            let mut stream = TcpStream::connect(server.tcp).await.unwrap();
            let started = tokio::time::Instant::now();
            let wire = request_to(&target, salt, b"x", &[]);
            stream.write_all(&wire).await.unwrap();
            assert_eq!(read_response(&mut stream, salt, 1).await, b"x");
            let took = started.elapsed();
            assert!(took < Duration::from_millis(limit), "{salt}: {took:?}");
        }
    });
}

/// Names that only wait to see whether their address is still good leave the
/// places to those without one.
#[test]
fn udp_names_being_refreshed_leave_room_for_a_new_one() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(10)).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let names = ["a.test", "b.test", "c.test", "d.test", "e.test"];
        let known = names.map(|name| Address::Domain(name, echo.port()));
        for (id, target) in (0..).zip(&known) {
            let packet = client_packet_to(77, id, target, b"x");
            assert!(answered(&socket, server.udp, &packet).await);
        }
        tokio::time::sleep(Duration::from_secs(70)).await;
        let new = Address::Domain("new.test", echo.port());
        for (id, target) in (0..).zip(known.iter().chain([&new])) {
            let packet = client_packet_to(78, id, target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        for _ in 0..=known.len() {
            receive(&socket).await;
        }
    });
}

/// Once it turns out that the address is gone, they wait like others: the other
/// family may have one, but only so many may wait.
#[test]
fn udp_names_whose_address_is_gone_wait_like_others() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let known = [
            "gone1.test",
            "gone2.test",
            "gone3.test",
            "gone4.test",
            "gone5.test",
        ]
        .map(|name| Address::Domain(name, echo.port()));
        for (id, target) in (0..).zip(&known) {
            let packet = client_packet_to(79, id, target, b"x");
            assert!(answered(&socket, server.udp, &packet).await);
        }
        tokio::time::sleep(Duration::from_secs(70)).await;
        for (id, target) in (0..).zip(&known) {
            let packet = client_packet_to(80, id, target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(written.lines("udp routed").len(), known.len());
        assert_eq!(written.lines("udp destination dropped").len(), 1);
    });
}

/// A session goes by what the cache says of a name without an address, for as
/// long as that holds, and says so once.
#[test]
fn udp_reaches_a_name_once_it_has_an_address() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run_paused(async || {
        let (dns, asked) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("late.test", echo.port());
        let started = tokio::time::Instant::now();
        for id in 0..15 {
            tokio::time::sleep_until(started + Duration::from_secs(2 * id)).await;
            let packet = client_packet_to(83, id, &target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        }
        tokio::time::sleep_until(started + Duration::from_secs(31)).await;
        assert_eq!(asked.borrow().len(), 2);
        assert_eq!(written.lines("udp routed").len(), 1);
        let packet = client_packet_to(83, 15, &target, b"x");
        assert!(answered(&socket, server.udp, &packet).await);
    });
}

/// That a name has no address is known without waiting for a place.
#[test]
fn udp_names_known_to_have_no_address_are_settled_with_every_place_taken() {
    let (written, _default) = Captured::start(Level::DEBUG);
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(800)).await;
        let server = start_with(dns, OPEN);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let send_to = async |session, id, name| {
            let packet = client_packet_to(session, id, &Address::Domain(name, 9), b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        };
        send_to(81, 0, "none.test").await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        for (id, name) in (0..).zip(["a.test", "b.test", "c.test", "d.test", "none.test"]) {
            send_to(82, id, name).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let routed = written.lines("udp routed");
        assert_eq!(routed.len(), 2, "{routed:?}");
        assert!(
            routed.iter().all(|line| line.contains("none.test")),
            "{routed:?}"
        );
    });
}

/// The address in hand is no longer the name's: the refresh says so in time,
/// though whether there is an IPv6 address stays open.
#[test]
fn udp_takes_the_newer_address_when_the_other_family_goes_unanswered() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::ZERO).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("moved.test", echo.port());
        let first = client_packet_to(75, 0, &target, b"x");
        assert!(!answered(&socket, server.udp, &first).await);
        tokio::time::sleep(Duration::from_secs(70)).await;
        let later = client_packet_to(76, 0, &target, b"x");
        assert!(answered(&socket, server.udp, &later).await);
    });
}

/// Names that keep failing are looked up again and again; a new one still
/// finds a place to wait.
#[test]
fn udp_names_that_keep_failing_leave_room_for_a_new_one() {
    run_paused(async || {
        let (dns, asked) = slow_dns(Duration::from_millis(100)).await;
        let server = start_with(dns, OPEN);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut ids = 0..;
        let mut send_to = async |target: &Address<'_>| {
            let packet = client_packet_to(59, ids.next().unwrap(), target, b"x");
            socket.send_to(&packet, server.udp).await.unwrap();
        };
        let name = |name| Address::Domain(name, echo.port());
        // Every address the session can remember is taken: failures have their
        // own places.
        for host in 1..=8 {
            let target = Address::Ip(SocketAddr::from(([127, 0, 0, host], echo.port())));
            send_to(&target).await;
        }
        receive(&socket).await;
        let mut dead = ["dead1.test", "dead2.test", "dead3.test", "dead4.test"].map(name);
        for round in 1..=2 {
            asked.borrow_mut().clear();
            for name in &dead {
                send_to(name).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!asked.borrow().is_empty(), "round {round}");
            if round == 1 {
                // Past the lookups' end and what is remembered of it.
                tokio::time::sleep(Duration::from_secs(30)).await;
                // Any that were forgotten come first.
                dead.reverse();
            }
        }
        send_to(&name("new.test")).await;
        let reply = receive_within(&socket, Duration::from_secs(1)).await;
        assert!(reply.is_some(), "new.test was dropped");
    });
}

/// A server with `max_udp_sessions` across two listen addresses.
fn start_two_listeners(max_udp_sessions: usize, dns: SocketAddr) -> Running {
    let listen = [0; 2].map(|_| format!("127.0.0.1:{}", free_port()));
    start_config(&config_with(
        &[&listen[0], &listen[1]],
        dns,
        &format!("[limits]\nmax_udp_sessions = {max_udp_sessions}\n{OPEN}"),
    ))
}

#[test]
fn udp_queues_for_a_waiting_domain_by_port() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(800)).await;
        let server = start_with(dns, OPEN);
        let remotes = [
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ];
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Two datagrams to one port of the name, one to another, all sent
        // before the lookup answers.
        for (packet_id, remote, payload) in [(0, 0, b"a1"), (1, 1, b"b1"), (2, 0, b"a2")] {
            let port = remotes[remote].local_addr().unwrap().port();
            let target = Address::Domain("x.test", port);
            let packet = client_packet_to(78, packet_id, &target, payload);
            client.send_to(&packet, server.udp).await.unwrap();
        }
        for (remote, payload) in [(0, b"a1"), (0, b"a2"), (1, b"b1")] {
            assert_eq!(receive(&remotes[remote]).await.0, payload);
        }
    });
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
        let config = |listen: &[&str]| config_with(listen, dns, OPEN);
        let (a, b) = (a.to_string(), b.to_string());
        server.reload(&config(&[&a])).await.unwrap();
        tokio::task::yield_now().await;
        server.reload(&config(&[&a, &b])).await.unwrap();
        // Once the lookup answers, the ended session sends nothing.
        let late = receive_within(&sink, Duration::from_secs(2)).await;
        assert!(late.is_none(), "{late:?}");
    });
}

#[test]
fn udp_session_closed_while_a_route_waits_is_gone_at_once() {
    run_paused(async || {
        let (dns, _) = slow_dns(Duration::from_millis(800)).await;
        let dir = Scratch::new("close-waiting");
        let control_socket = dir.join("control.sock");
        let extra = format!(
            "[control]\nsocket = \"{}\"\n{OPEN}",
            control_socket.display()
        );
        let server = start_with(dns, &extra);
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // One destination is being talked to, another waits on its lookup.
        let target = Address::Ip(remote.local_addr().unwrap());
        client
            .send_to(&client_packet_to(76, 0, &target, b"hi"), server.udp)
            .await
            .unwrap();
        let (_, outbound) = receive(&remote).await;
        let waiting = Address::Domain("x.test", 9);
        client
            .send_to(&client_packet_to(76, 1, &waiting, b"hi"), server.udp)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let conns = async || {
            control::<Conns>(&control_socket, Request::Conns)
                .await
                .unwrap()
                .conns
        };
        let close = async |id| {
            control::<Closed>(&control_socket, Request::Close { ids: vec![id] })
                .await
                .unwrap()
        };
        let id = conns().await[0].id;
        assert_eq!(close(id).await.closed, [id]);
        let list = conns().await;
        assert!(list.is_empty(), "{list:?}");
        assert_eq!(close(id).await.unknown, [id]);
        // Nor is its outbound socket there to relay a reply.
        let _ = remote.send_to(b"late", outbound).await;
        stays_silent(&client).await;
    });
}

#[test]
fn udp_asks_again_after_a_lookup_that_failed_for_now() {
    // The failing family is looked up last, then first: the other one's
    // NODATA must not make the failure final.
    for strategy in ["prefer_ipv6", "prefer_ipv4"] {
        run_paused(async || {
            let mode = Rc::new(Cell::new(Dns::FailA));
            let (dns, queries) = fake_dns_server(Rc::clone(&mode)).await;
            let server = start_with(dns, &format!("strategy = \"{strategy}\"\n{OPEN}"));
            let echo = udp_echo().await;
            let target = Address::Domain("echo.test", echo.port());
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let answered = async |id| {
                let packet = client_packet_to(77, id, &target, b"x");
                answered(&client, server.udp, &packet).await
            };
            assert!(!answered(0).await);
            let asked = queries.get();
            assert!(asked > 0);
            mode.set(Dns::Answer);
            // Not at once: a name that keeps failing would be looked up again
            // for every datagram.
            assert!(!answered(1).await);
            assert_eq!(queries.get(), asked);
            tokio::time::sleep(Duration::from_millis(600)).await;
            assert!(answered(2).await, "{strategy}");
        });
    }
}

#[test]
fn udp_passes_over_an_address_without_a_route() {
    run(async || {
        let (dns, _) = fake_dns_server(Rc::new(Cell::new(Dns::NoRoute))).await;
        let server = start_with_dns(dns);
        let echo = udp_echo().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Address::Domain("echo.test", echo.port());
        socket
            .send_to(&client_packet_to(79, 0, &target, b"x"), server.udp)
            .await
            .unwrap();
        // The preferred family's address cannot be sent to; the other's can.
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply), (Address::Ip(echo), &b"x"[..]));
    });
}

/// Anyone can send to an outbound port, as fast as they like.
#[test]
fn udp_replies_in_a_row_let_other_tasks_run() {
    const REPLIES: usize = 150;
    run(async || {
        let server = start();
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = client_packet(76, 0, target.local_addr().unwrap(), b"x");
        client.send_to(&packet, server.udp).await.unwrap();
        let (_, outbound) = receive(&target).await;
        for _ in 0..REPLIES {
            target.try_send_to(b"y", outbound).unwrap();
        }
        let (mut relayed, mut most) = (0, 0);
        while relayed < REPLIES {
            let readable = tokio::time::timeout(Duration::from_secs(5), client.readable());
            readable.await.expect("a reply was lost").unwrap();
            let mut waiting = 0;
            while client.try_recv(&mut [0; 128]).is_ok() {
                waiting += 1;
            }
            relayed += waiting;
            most = most.max(waiting);
        }
        assert!(most < REPLIES / 2, "{most} relayed without a break");
    });
}

#[test]
fn udp_session_limit_evicts_across_listeners() {
    run_paused(async || {
        let echo = udp_echo().await;
        let server = start_two_listeners(1, NO_DNS.parse().unwrap());
        let (a, b) = (server.udps[0], server.udps[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answered = async |listener, session, id| {
            answered(&socket, listener, &client_packet(session, id, echo, b"x")).await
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
        let packet = client_packet(73, 0, echo, b"x");
        socket.send_to(&packet, a).await.unwrap();
        let (_, from) = receive(&socket).await;
        assert_eq!(from, a);
        // The same packet replayed to the other listener meets the same window.
        socket.send_to(&packet, b).await.unwrap();
        stays_silent(&socket).await;
        // A client moving to the other listener gets its replies from there.
        socket
            .send_to(&client_packet(73, 1, echo, b"y"), b)
            .await
            .unwrap();
        let (mut reply, from) = receive(&socket).await;
        assert_eq!((from, open_reply(&mut reply).1), (b, &b"y"[..]));

        // Closing that listener ends the session, releasing the socket so
        // the address can come back, but keeps its window.
        let only_a = config_with(&[&a.to_string()], NO_DNS.parse().unwrap(), OPEN);
        server.reload(&only_a).await.unwrap();
        tokio::task::yield_now().await;
        let both = config_with(
            &[&a.to_string(), &b.to_string()],
            NO_DNS.parse().unwrap(),
            OPEN,
        );
        server.reload(&both).await.unwrap();
        socket
            .send_to(&client_packet(73, 1, echo, b"y"), a)
            .await
            .unwrap();
        stays_silent(&socket).await;
        socket
            .send_to(&client_packet(73, 2, echo, b"z"), a)
            .await
            .unwrap();
        let (mut reply, from) = receive(&socket).await;
        assert_eq!((from, open_reply(&mut reply).1), (a, &b"z"[..]));
    });
}

#[test]
fn udp_outbound_closes_once_idle() {
    run_paused(async || {
        let server = start_with(
            NO_DNS.parse().unwrap(),
            &format!("[udp]\ntimeout = \"1s\"\n{OPEN}"),
        );
        let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let packet = client_packet(54, 0, target.local_addr().unwrap(), b"hi");
        client.send_to(&packet, server.udp).await.unwrap();
        let (_, outbound) = receive(&target).await;
        target.send_to(b"early", outbound).await.unwrap();
        let (mut reply, _) = receive(&client).await;
        assert_eq!(open_reply(&mut reply).1, b"early");
        // Idle past 1 s when the sweep runs at 5 s: the socket is gone.
        tokio::time::sleep(Duration::from_secs(6)).await;
        target.send_to(b"late", outbound).await.unwrap();
        stays_silent(&client).await;
    });
}

#[test]
fn udp_session_limit_evicts_only_silent_clients() {
    run_paused(async || {
        let echo = udp_echo().await;
        let dir = Scratch::new("udp-limit");
        let control = dir.join("control.sock");
        let config = format!(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
             [limits]\nmax_udp_sessions = 1\n\
             [dns]\nservers = [\"{NO_DNS}\"]\n[control]\nsocket = \"{}\"\n{OPEN}",
            METHOD.name(),
            control.display()
        );
        let server = start_config(&config);
        let status = async || {
            let status: Status = self::control(&control, Request::Status).await.unwrap();
            format!(
                "udp sessions={} rejected: {}",
                status.udp.sessions, status.udp.rejected
            )
        };
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answered = async |session, id| {
            answered(&socket, server.udp, &client_packet(session, id, echo, b"x")).await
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
fn a_reload_that_lowers_the_session_limit_evicts_down_to_it() {
    run_paused(async || {
        let echo = udp_echo().await;
        let dir = Scratch::new("udp-lower-limit");
        let control_socket = dir.join("control.sock");
        let listen = format!("127.0.0.1:{}", free_port());
        let config = |limit: usize| {
            let extra = format!(
                "[limits]\nmax_udp_sessions = {limit}\n[control]\nsocket = \"{}\"\n{OPEN}",
                control_socket.display()
            );
            config_with(&[&listen], NO_DNS.parse().unwrap(), &extra)
        };
        let server = start_config(&config(3));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answered = async |session| {
            answered(&socket, server.udp, &client_packet(session, 0, echo, b"x")).await
        };
        for session in [81, 82, 83] {
            assert!(answered(session).await);
        }
        server.reload(&config(1)).await.unwrap();
        assert!(!answered(84).await);
        // Their clients silent, all three give way to one new session.
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(answered(85).await);
        let status: Status = control(&control_socket, Request::Status).await.unwrap();
        assert_eq!(status.udp.sessions, 1);
    });
}

/// How `fake_dns_server` answers.
#[derive(Clone, Copy, PartialEq)]
enum Dns {
    /// A queries for `echo.test` with 127.0.0.1, everything else with NODATA.
    Answer,
    /// Every query as a server that does not recurse does: a referral to the
    /// `test` zone's name server, its glue and an EDNS OPT record.
    Refer,
    /// A queries with SERVFAIL, everything else with NODATA.
    FailA,
    /// Like `Answer`, and AAAA queries for `echo.test` with `NO_ROUTE`.
    NoRoute,
}

/// An address passed over on every host: link-local without its interface.
const NO_ROUTE: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

/// A DNS server in `Dns::Answer` mode; counts the queries it gets.
async fn fake_dns() -> (SocketAddr, Rc<Cell<u32>>) {
    fake_dns_server(Rc::new(Cell::new(Dns::Answer))).await
}

/// `fake_dns` in a mode the test may change.
async fn fake_dns_server(mode: Rc<Cell<Dns>>) -> (SocketAddr, Rc<Cell<u32>>) {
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
            let refer = mode.get() == Dns::Refer;
            let fail = mode.get() == Dns::FailA && qtype == 1;
            let known = &question[..11] == b"\x04echo\x04test\x00";
            let answer: Option<&[u8]> = match (mode.get(), qtype) {
                (Dns::Answer | Dns::NoRoute, 1) if known => Some(&[127, 0, 0, 1]),
                (Dns::NoRoute, 28) if known => Some(&NO_ROUTE.octets()),
                _ => None,
            };
            let mut reply = buf[..2].to_vec();
            reply.extend_from_slice(match (refer, fail) {
                (true, _) => &[0x80, 0x00],
                (_, true) => &[0x81, 0x82],
                _ => &[0x81, 0x80],
            });
            let (ns, ar) = (u8::from(refer), 2 * u8::from(refer));
            reply.extend_from_slice(&[0, 1, 0, u8::from(answer.is_some()), 0, ns, 0, ar]);
            reply.extend_from_slice(question);
            if let Some(addr) = answer {
                let len = u8::try_from(addr.len()).unwrap();
                reply.extend_from_slice(&[0xC0, 12, 0, question[question.len() - 3], 0, 1]);
                reply.extend_from_slice(&[0, 0, 0, 60, 0, len]);
                reply.extend_from_slice(addr);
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
        let (lame, lame_queries) = fake_dns_server(Rc::new(Cell::new(Dns::Refer))).await;
        let (good, good_queries) = fake_dns().await;
        let both = format!("[\"{lame}\", \"{good}\"]");
        let config = config_with(&["127.0.0.1:0"], lame, OPEN);
        let server = start_config(&config.replace(&format!("[\"{lame}\"]"), &both));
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
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply).1, b"ping");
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

#[test]
fn the_preferred_family_is_asked_first() {
    run(async || {
        let (dns, asked) = slow_dns(Duration::ZERO).await;
        for (strategy, first) in [("prefer_ipv6", 28), ("prefer_ipv4", 1)] {
            let server = start_with(dns, &format!("strategy = \"{strategy}\"\n{OPEN}"));
            let echo = tcp_echo().await;
            // Enough names that an order left to chance would show.
            for salt in 0..16 {
                asked.borrow_mut().clear();
                let name = format!("n{salt}.test");
                let mut stream = TcpStream::connect(server.tcp).await.unwrap();
                let target = Address::Domain(&name, echo.port());
                let wire = request_to(&target, salt, b"hi", &[]);
                stream.write_all(&wire).await.unwrap();
                assert_eq!(read_response(&mut stream, salt, 2).await, b"hi");
                let asked = asked.borrow();
                let qtype = &asked[0][asked[0].len() - 4..][..2];
                assert_eq!(qtype, [0, first], "{strategy} {name}");
            }
        }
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
        assert_eq!(outcome, Err(std::io::ErrorKind::ConnectionReset));
    });
}

#[test]
fn unreached_destinations_are_counted_by_reason() {
    run(async || {
        let dir = Scratch::new("unreached");
        let socket = dir.join("control.sock");
        let config = format!(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
             [dns]\nservers = [\"{NO_DNS}\"]\n[control]\nsocket = \"{}\"\n",
            METHOD.name(),
            socket.display()
        );
        let server = start_config(&config);
        let private = Address::Ip("127.0.0.1:1".parse().unwrap());
        let unresolved = Address::Domain("a.test", 1);
        for (salt, target) in [(91, &private), (92, &unresolved), (93, &private)] {
            let outcome = tcp_outcome(server.tcp, target, salt, b"x").await;
            assert_eq!(outcome, Err(std::io::ErrorKind::ConnectionReset));
        }
        // The kernel refuses to send to port 0: nothing leaves the host.
        let unsendable = Address::Ip("1.1.1.1:0".parse().unwrap());
        // The session remembers each destination: its later datagrams are not
        // counted again.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let targets = [&private, &private, &unsendable, &unsendable, &unresolved];
        for (id, target) in targets.into_iter().enumerate() {
            let packet = client_packet_to(94, id as u64, target, b"x");
            client.send_to(&packet, server.udp).await.unwrap();
        }
        let status = status_after_failed_lookup(&socket).await;
        assert_eq!(status.tcp.unreached.to_string(), "dns=1 private=2");
        assert_eq!(status.udp.unreached.to_string(), "dns=1 other=1 private=1");
        assert_eq!(status.tcp.rejected.to_string(), "none");
    });
}

/// Loopback, so that the outcome does not depend on the host's routes.
#[test]
fn a_domain_that_cannot_be_sent_to_is_counted_once() {
    run(async || {
        let dir = Scratch::new("unsendable-name");
        let socket = dir.join("control.sock");
        let extra = format!("[control]\nsocket = \"{}\"\n{OPEN}", socket.display());
        let server = start_with(NO_DNS.parse().unwrap(), &extra);
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let unsendable = Address::Domain("127.0.0.1", 0);
        let unresolved = Address::Domain("a.test", 1);
        for (id, target) in [&unsendable, &unsendable, &unresolved]
            .into_iter()
            .enumerate()
        {
            let packet = client_packet_to(95, id as u64, target, b"x");
            client.send_to(&packet, server.udp).await.unwrap();
        }
        let status = status_after_failed_lookup(&socket).await;
        assert_eq!(status.udp.unreached.to_string(), "dns=1 other=1");
    });
}

/// The status once a UDP destination's lookup has failed, or after 5 s.
async fn status_after_failed_lookup(control_socket: &Path) -> Status {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status: Status = control(control_socket, Request::Status).await.unwrap();
        if status.udp.unreached.get("dns") > 0 || tokio::time::Instant::now() > deadline {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A session closed by hand or by the server stopping is covered with the
/// binary.
#[test]
fn udp_records_say_why_a_session_ended() {
    // Access records are at debug here: only the binary turns them on.
    let (written, _default) = Captured::start(Level::DEBUG);
    run_paused(async || {
        let echo = udp_echo().await;
        let server = start_two_listeners(1, NO_DNS.parse().unwrap());
        let (a, b) = (server.udps[0], server.udps[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let opens = async |listener, session| {
            let packet = client_packet(session, 0, echo, b"x");
            assert!(answered(&socket, listener, &packet).await);
        };
        opens(a, 92).await;
        // Its client silent for 61 s, it gives way to a new session.
        tokio::time::sleep(Duration::from_secs(62)).await;
        opens(a, 93).await;
        // Its outbound socket idle for 5 min too, a sweep removes it.
        tokio::time::sleep(Duration::from_secs(310)).await;
        opens(b, 94).await;
        let only_a = config_with(&[&a.to_string()], NO_DNS.parse().unwrap(), OPEN);
        server.reload(&only_a).await.unwrap();
        tokio::task::yield_now().await;
        opens(a, 95).await;
        // Kept by a reload that leaves the PSK alone, and by one that is refused.
        server.reload(&only_a).await.unwrap();
        let other = only_a.replace(PSK, OTHER_PSK);
        let refused = server.reload(&format!("{other}[none]\n")).await;
        refused.unwrap_err();
        tokio::task::yield_now().await;
        assert_eq!(written.lines("udp closed").len(), 3);
        server.reload(&other).await.unwrap();
        tokio::task::yield_now().await;
        let closed = written.lines("udp closed");
        assert_eq!(closed.len(), 4, "{closed:?}");
        for (line, end) in closed.iter().zip(["evicted", "idle", "listener", "psk"]) {
            assert!(line.contains(&format!("end=\"{end}\"")), "{line}");
        }
    });
}

#[test]
fn stats_lines_tell_which_destinations_were_reached() {
    let (written, _default) = Captured::start(Level::INFO);
    run_paused(async || {
        let server = start_with(NO_DNS.parse().unwrap(), OPEN);
        let echo = Address::Ip(tcp_echo().await);
        for salt in [96, 97] {
            let outcome = tcp_outcome(server.tcp, &echo, salt, b"hi").await;
            assert_eq!(outcome.as_deref(), Ok(&b"hi"[..]));
        }
        // Link-local without its interface: an invalid argument to connect(2).
        let nowhere = Address::Ip("[fe80::1]:9".parse().unwrap());
        let outcome = tcp_outcome(server.tcp, &nowhere, 98, b"hi").await;
        assert_eq!(outcome, Err(std::io::ErrorKind::ConnectionReset));
        // A broadcast address: permission denied to sendto(2).
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let nowhere = "255.255.255.255:9".parse().unwrap();
        let packet = client_packet(99, 0, nowhere, b"x");
        client.send_to(&packet, server.udp).await.unwrap();
        tokio::time::sleep(Duration::from_secs(601)).await;
        let lines = written.lines(" stats ");
        assert_eq!(lines.len(), 1, "{lines:?}");
        // The clock is paused: no time passes while connecting.
        assert!(lines[0].contains("tcp_connect=\"<0.1s=2\""), "{}", lines[0]);
        for field in [
            "tcp_unreached=\"no_route=1\"",
            "udp_unreached=\"no_route=1\"",
        ] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }
    });
}

#[test]
fn stats_lines_report_failures_and_skip_quiet_intervals() {
    let (written, _default) = Captured::start(Level::INFO);
    let stats_lines = || written.lines(" stats ");
    run_paused(async || {
        let server = start_with(NO_DNS.parse().unwrap(), "");
        // Past the line due at the interval's end, not level with it.
        let first = Duration::from_secs(601);
        let interval = Duration::from_secs(600);
        let private = Address::Ip("127.0.0.1:1".parse().unwrap());
        let outcome = tcp_outcome(server.tcp, &private, 95, b"x").await;
        assert_eq!(outcome, Err(std::io::ErrorKind::ConnectionReset));
        tokio::time::sleep(first).await;
        let lines = stats_lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        for field in [
            "tcp_open=0 tcp_new=1 ",
            "tcp_connect=\"none\"",
            "tcp_rejected=\"none\"",
            "tcp_unreached=\"private=1\"",
            "udp_unreached=\"none\"",
        ] {
            assert!(lines[0].contains(field), "{field}: {}", lines[0]);
        }

        // Nothing open, nothing happened: no line.
        tokio::time::sleep(interval).await;
        assert_eq!(stats_lines().len(), 1);

        // A rejection alone is worth one, and the last failure is not
        // reported twice.
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&[0x55; 64], server.udp).await.unwrap();
        tokio::time::sleep(interval).await;
        let lines = stats_lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("udp_rejected=\"auth=1\""), "{}", lines[1]);
        assert!(lines[1].contains("tcp_unreached=\"none\""), "{}", lines[1]);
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
        let longer = format!("[limits]\nmax_connections = 100\n{OPEN}");
        server
            .reload(&config_with(&["127.0.0.1:0"], dns, &longer))
            .await
            .unwrap();
        connect(82).await;
        assert_eq!(queries.get(), 2, "the cache did not survive the reload");

        let (other, other_queries) = fake_dns().await;
        server
            .reload(&config_with(&["127.0.0.1:0"], other, OPEN))
            .await
            .unwrap();
        connect(83).await;
        assert_eq!(other_queries.get(), 2);
        assert_eq!(queries.get(), 2);

        // The same server under other settings starts afresh too.
        let shorter = format!("max_ttl = \"30m\"\n{OPEN}");
        server
            .reload(&config_with(&["127.0.0.1:0"], other, &shorter))
            .await
            .unwrap();
        connect(84).await;
        assert_eq!(other_queries.get(), 4);
    });
}

/// The path is a pipe that nobody writes to: reading it never ends.
#[test]
fn a_reload_that_hangs_gives_way_to_the_next() {
    run_paused(async || {
        let dns = NO_DNS.parse().unwrap();
        let server = start_with(dns, OPEN);
        let file = server.dir.join("config.toml");
        std::fs::remove_file(&file).unwrap();
        let (reader, writer) = std::io::pipe().unwrap();
        let pipe = format!("/proc/self/fd/{}", reader.as_raw_fd());
        std::os::unix::fs::symlink(pipe, &file).unwrap();
        for _ in 0..4 {
            let hanging = tokio::task::spawn_local({
                let reloader = server.reloader.clone();
                async move { reloader.reload().await.map_err(|e| e.to_string()) }
            });
            // The clock does not run by itself while the file is being read.
            for _ in 0..11 {
                tokio::task::yield_now().await;
                tokio::time::advance(Duration::from_secs(1)).await;
            }
            let ended = hanging.await.unwrap().unwrap_err();
            assert!(ended.contains("took longer than 10 s"), "{ended}");
        }
        // Each has a thread of its own, so there is an end to it.
        let refused = server.reloader.reload().await.unwrap_err().to_string();
        assert!(
            refused.contains("4 earlier ones still wait for a disk"),
            "{refused}"
        );

        // Lets the readers go, for which the runtime would wait at the end.
        drop(writer);
        std::fs::remove_file(&file).unwrap();
        let config = config_with(&["127.0.0.1:0"], dns, OPEN);
        while let Err(e) = server.reload(&config).await {
            assert!(e.contains("earlier ones"), "{e}");
            std::thread::sleep(Duration::from_millis(1));
        }
    });
}

#[test]
fn reload_says_when_the_psk_changes() {
    let (written, _default) = Captured::start(Level::INFO);
    run(async || {
        let dns = NO_DNS.parse().unwrap();
        let server = start_with(dns, OPEN);
        let config = config_with(&["127.0.0.1:0"], dns, OPEN);
        server.reload(&config).await.unwrap();
        assert_eq!(written.lines("psk changed"), Vec::<String>::new());
        let other = config.replace(PSK, OTHER_PSK);
        server.reload(&other).await.unwrap();
        assert_eq!(written.lines("psk changed").len(), 1);
    });
}

#[test]
fn reload_names_a_closing_listener_it_clashes_with() {
    run(async || {
        let port = free_port();
        let v4 = format!("0.0.0.0:{port}");
        let server = start_config(&config_with(&[&v4], NO_DNS.parse().unwrap(), OPEN));
        let narrower = format!("127.0.0.1:{port}");
        let err = server
            .reload(&config_with(&[&narrower], NO_DNS.parse().unwrap(), OPEN))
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
        let server = start_config(&config_with(&[&v6], NO_DNS.parse().unwrap(), OPEN));
        // The IPv6 wildcard serves IPv6 only.
        let local4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        assert!(TcpStream::connect(local4).await.is_err());
        // TCP and UDP both bind the IPv4 wildcard beside it.
        let v4 = format!("0.0.0.0:{port}");
        server
            .reload(&config_with(&[&v6, &v4], NO_DNS.parse().unwrap(), OPEN))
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
fn reload_swaps_settings_and_listeners_without_dropping_connections() {
    run(async || {
        let echo = tcp_echo().await;
        let server = start_with(NO_DNS.parse().unwrap(), OPEN);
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

        // The private-address guard comes on; a second address opens under it.
        let port = free_port();
        let second = format!("127.0.0.1:{port}");
        server
            .reload(&config_with(&["127.0.0.1:0", &second], dns, ""))
            .await
            .unwrap();
        let second: SocketAddr = second.parse().unwrap();
        for (listener, salt) in [(server.tcp, 42), (second, 43)] {
            assert_eq!(
                tcp_outcome(listener, &Address::Ip(echo), salt, b"x").await,
                Err(std::io::ErrorKind::ConnectionReset)
            );
        }
        // The old connection keeps relaying under the settings it started with.
        let chunk = b"after";
        let mut more = vec![0u8; ChunkSealer::PREFIX_LEN + chunk.len() + TAG_LEN];
        more[ChunkSealer::PREFIX_LEN..ChunkSealer::PREFIX_LEN + chunk.len()].copy_from_slice(chunk);
        sealer.seal(&mut more).unwrap();
        stream.write_all(&more).await.unwrap();
        assert_eq!(read_payload(&mut stream, 5).await, b"after");

        // Dropping the first address closes its listener, not its connections.
        server
            .reload(&config_with(&[&second.to_string()], dns, OPEN))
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
        let (mut reply, _) = receive(&socket).await;
        assert_eq!(open_reply(&mut reply).1, b"u");
        drop(stream);
    });
}

#[test]
fn reload_turns_udp_off_and_on() {
    run(async || {
        let echo = udp_echo().await;
        // A fixed port: UDP comes back on the same address.
        let listen = format!("127.0.0.1:{}", free_port());
        let config = |udp: bool| {
            let extra = format!("{OPEN}[udp]\nenabled = {udp}\n");
            config_with(&[&listen], NO_DNS.parse().unwrap(), &extra)
        };
        let server = start_config(&config(true));
        let answers = async |session| {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            answered(&socket, server.udp, &client_packet(session, 0, echo, b"u")).await
        };
        assert!(answers(61).await);
        server.reload(&config(false)).await.unwrap();
        assert!(!answers(62).await);
        server.reload(&config(true)).await.unwrap();
        assert!(answers(63).await);
    });
}

#[test]
fn failed_reload_changes_nothing() {
    run(async || {
        let echo = tcp_echo().await;
        let server = start_with(NO_DNS.parse().unwrap(), OPEN);
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = taken.local_addr().map(|a| (taken, a)).unwrap();
        // Had it applied, the guard would refuse the loopback echo.
        let busy = taken.1.to_string();
        let err = server
            .reload(&config_with(
                &["127.0.0.1:0", &busy],
                NO_DNS.parse().unwrap(),
                "",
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

/// A control socket in the server's directory.
const CONTROL: &str = "[control]\nsocket = \"control.sock\"\n";

/// One control request, made off the runtime thread.
async fn control<T: serde::de::DeserializeOwned + Send + 'static>(
    socket: &Path,
    request: Request,
) -> Result<T, String> {
    let socket = socket.to_owned();
    tokio::task::spawn_blocking(move || {
        client::request(&socket, &request).map_err(|e| e.to_string())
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
        "{\"v\":1,\"op\":\"status\"}\n",
        "{\"v\":4,\"op\":\"restart\"}\n",
    ] {
        let reply = control_line(socket, line.to_owned()).await;
        assert_eq!(reply["v"], 4, "{reply}");
        assert!(reply["error"].is_string(), "{line}: {reply}");
    }
    let reply = control_line(socket, "{\"v\":1.0,\"op\":\"status\"}\n".to_owned()).await;
    let error = reply["error"].as_str().unwrap();
    assert!(error.starts_with("control protocol 1.0;"), "{reply}");
    // A repeated ID counts once; what follows the newline is ignored.
    let reply = control_line(
        socket,
        "{\"v\":4,\"op\":\"close\",\"ids\":[7,7]}\nrest".to_owned(),
    )
    .await;
    assert_eq!(reply["ok"]["unknown"], serde_json::json!([7]), "{reply}");
    // A request may end at EOF instead of a newline, and may fill the
    // buffer exactly.
    let status = control_line(socket, "{\"v\":4,\"op\":\"status\"}".to_owned()).await;
    assert!(status["ok"]["tcp"].is_object(), "{status}");
    let padded = |len: usize| {
        let line = "{\"v\":4,\"op\":\"status\",\"x\":\"\"}\n";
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
}

#[test]
fn control_socket_reports_status_and_reloads_from_disk() {
    run(async || {
        let echo = tcp_echo().await;
        let text = |outbound: &str| {
            let extra = format!("{CONTROL}{outbound}");
            config_with(&["127.0.0.1:0"], NO_DNS.parse().unwrap(), &extra)
        };
        let server = start_config(&text(OPEN));
        let tcp = server.tcp;
        let socket = server.dir.join("control.sock");
        let file = server.dir.join("config.toml");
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

        std::fs::write(&file, text("")).unwrap();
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
        let moved = server.dir.join("control2.sock");
        std::fs::write(&file, text(OPEN).replace("control.sock", "control2.sock")).unwrap();
        ask(Request::Reload).await.unwrap();
        assert!(!socket.exists());
        control::<Status>(&moved, Request::Status).await.unwrap();
        std::fs::write(&file, text(OPEN).replace(CONTROL, "")).unwrap();
        control::<()>(&moved, Request::Reload).await.unwrap();
        assert!(!moved.exists());

        // One opened by a reload goes when the server stops.
        std::fs::write(&file, text(OPEN)).unwrap();
        server.reloader.reload().await.unwrap();
        assert!(socket.exists());
        drop(server.stop);
        server.served.await.unwrap();
        assert!(!socket.exists());
    });
}

#[test]
fn a_control_socket_whose_file_is_gone_is_bound_again_by_a_reload() {
    run(async || {
        let text = config_with(&["127.0.0.1:0"], NO_DNS.parse().unwrap(), CONTROL);
        let server = start_config(&text);
        let socket = server.dir.join("control.sock");
        std::fs::remove_file(&socket).unwrap();
        server.reloader.reload().await.unwrap();
        control::<Status>(&socket, Request::Status).await.unwrap();
        // One that another process serves by now is left alone.
        std::fs::remove_file(&socket).unwrap();
        let _other = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let error = server.reloader.reload().await.unwrap_err();
        assert!(error.to_string().contains("another process"), "{error}");
        drop(server.stop);
        server.served.await.unwrap();
        assert!(socket.exists());
    });
}

/// It is this server's own, not another's, and goes by the new path from then
/// on.
#[test]
fn a_reload_keeps_the_control_socket_under_another_path_to_it() {
    run(async || {
        let without = config_with(&["127.0.0.1:0"], NO_DNS.parse().unwrap(), "");
        let text = config_with(&["127.0.0.1:0"], NO_DNS.parse().unwrap(), CONTROL);
        let server = start_config(&without);
        let alias = server.dir.join("alias");
        std::os::unix::fs::symlink(&*server.dir, &alias).unwrap();
        let by_alias = text.replace("control.sock", "alias/control.sock");
        server.reload(&by_alias).await.unwrap();
        server.reload(&text).await.unwrap();
        let socket = server.dir.join("control.sock");
        control::<Status>(&socket, Request::Status).await.unwrap();
        std::fs::remove_file(&alias).unwrap();
        drop(server.stop);
        server.served.await.unwrap();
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
        let server = start_with(NO_DNS.parse().unwrap(), &format!("{CONTROL}{OPEN}"));
        let (tcp, udp) = (server.tcp, server.udp);
        let socket = server.dir.join("control.sock");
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
        receive(&client).await;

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
        let end = timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("closed connection still open");
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        close(udp_conn.id).await;
        let list = conns().await;
        assert!(list.is_empty(), "{list:?}");
        // The closed session's replay window stays: a replay opens nothing,
        // a fresh packet reopens the session.
        client
            .send_to(&client_packet(31, 0, udp_target, b"u"), udp)
            .await
            .unwrap();
        stays_silent(&client).await;
        client
            .send_to(&client_packet(31, 1, udp_target, b"v"), udp)
            .await
            .unwrap();
        receive(&client).await;
        let closed = close(999_999).await;
        assert_eq!((closed.closed, closed.unknown), (vec![], vec![999_999]));
    });
}
