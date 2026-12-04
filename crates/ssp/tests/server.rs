//! The server end to end, in process, driven by the ss2022 client half.

#![allow(clippy::unwrap_used)]

use std::{net::SocketAddr, path::Path, time::Duration};

use ss2022::{
    Address, Method, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head, open_server_packet, seal_client_packet},
    tcp::{Chunk, ChunkReader, ChunkSealer, request_fixed_len, response_fixed_len},
    udp::{HeaderKey, SeparateHeader, SessionKey},
};
use ssp::{Listeners, config::Config};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::LocalSet,
    time::timeout,
};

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
    _stop: oneshot::Sender<()>,
}

fn start() -> Running {
    let config = Config::parse(
        &format!(
            "listen = [\"127.0.0.1:0\"]\nmethod = \"{}\"\npsk = \"{PSK}\"\n\
             [tcp]\nhandshake_timeout = \"1s\"\nreject_hold = \"2s\"\n",
            METHOD.name()
        ),
        Path::new("."),
    )
    .unwrap();
    let listeners = Listeners::bind(&config).unwrap();
    let tcp = listeners.tcp_addrs().unwrap()[0];
    let udp = listeners.udp_addrs().unwrap()[0];
    let (stop, stopped) = oneshot::channel();
    tokio::task::spawn_local(async move {
        listeners
            .serve(config, async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Running {
        tcp,
        udp,
        _stop: stop,
    }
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

async fn udp_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::task::spawn_local(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

fn request(target: SocketAddr, salt_fill: u8, payload: &[u8], extra: &[&[u8]]) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut sealer = RequestSealer::new(&psk(), Salt::new(&[salt_fill; 16]))
        .seal_head(&Address::Ip(target), 0, payload, now(), &mut wire)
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
        let random: Vec<u8> = (0..fixed + 100).map(|i| (i * 7) as u8).collect();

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

fn client_packet(session: u64, packet_id: u64, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let psk = psk();
    seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, session),
        SeparateHeader {
            session_id: session,
            packet_id,
        },
        &Address::Ip(target),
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
