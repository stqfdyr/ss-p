//! Interoperability against shadowsocks-rust.
//!
//! Runs this crate's client half against `ssserver` and a minimal blocking
//! server built on this crate against `sslocal` (tunnel mode), over TCP and
//! UDP, for both methods. Exits non-zero on the first mismatch.
//!
//! With `--ssp <binary>` it also runs `sslocal` against that server binary.
//!
//! Usage: `cargo run --release --example interop -- <dir holding ssserver and sslocal> [--ssp <binary>]`

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line tool"
)]

use std::{
    collections::{HashMap, hash_map::Entry},
    error::Error,
    io::{Read, Write},
    net::{Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use ss2022::{
    Address, Method, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head, open_server_packet, seal_client_packet},
    replay::{PacketWindow, SaltPool},
    tcp::{
        Chunk, ChunkReader, ChunkSealer, RequestHead, ResponseSealer, request_fixed_len,
        response_fixed_len,
    },
    udp::{
        HeaderKey, SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet,
        open_separate_header, seal_server_packet, server_prefix_len,
    },
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Bulk transfer size: spans many maximum-size chunks.
const BULK_LEN: usize = 300_000;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = args
        .next()
        .map(PathBuf::from)
        .ok_or("usage: interop <ss-rust dir> [--ssp <binary>]")?;
    let ssp = match (args.next().as_deref(), args.next()) {
        (Some("--ssp"), Some(path)) => Some(PathBuf::from(path)),
        (None, None) => None,
        _ => return Err("usage: interop <ss-rust dir> [--ssp <binary>]".into()),
    };
    let rng = SystemRandom::new();
    let tcp_echo = spawn_tcp_echo()?;
    let udp_echo = spawn_udp_echo()?;
    for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
        let mut key = vec![0u8; method.key_len()];
        rng.fill(&mut key).map_err(|_| "rng")?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&key);
        let psk = Arc::new(Psk::from_base64(method, &encoded)?);

        let port = free_port()?;
        let _server = Guard(
            Command::new(dir.join("ssserver"))
                .args([
                    "-s",
                    &format!("127.0.0.1:{port}"),
                    "-m",
                    method.name(),
                    "-k",
                    &encoded,
                    "-U",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let server: SocketAddr = format!("127.0.0.1:{port}").parse()?;
        wait_listening(server)?;
        client_tcp(&psk, &rng, server, tcp_echo)?;
        println!("ok  {method}  client tcp -> ssserver");
        client_udp(&psk, &rng, server, udp_echo)?;
        println!("ok  {method}  client udp -> ssserver");

        let ours = spawn_our_server(&psk)?;
        let local_port = free_port()?;
        let local: SocketAddr = format!("127.0.0.1:{local_port}").parse()?;
        let tcp_local = spawn_sslocal(&dir, local, tcp_echo, ours, method, &encoded)?;
        wait_listening(local)?;
        via_sslocal_tcp(local)?;
        println!("ok  {method}  sslocal tcp -> server");
        drop(tcp_local);
        let udp_port = free_port()?;
        let udp_local: SocketAddr = format!("127.0.0.1:{udp_port}").parse()?;
        let _udp_local = spawn_sslocal(&dir, udp_local, udp_echo, ours, method, &encoded)?;
        wait_listening(udp_local)?;
        via_sslocal_udp(udp_local)?;
        println!("ok  {method}  sslocal udp -> server");

        if let Some(ssp) = &ssp {
            let port = free_port()?;
            let config =
                std::env::temp_dir().join(format!("ssp-interop-{}.toml", std::process::id()));
            std::fs::write(
                &config,
                format!(
                    "listen = [\"127.0.0.1:{port}\"]\nmethod = \"{method}\"\npsk = \"{encoded}\"\n\n\
                     # The echo servers are on loopback.\n[outbound]\nblock_private = false\n"
                ),
            )?;
            let _ssp = Guard(
                Command::new(ssp)
                    .args(["run", "-c"])
                    .arg(&config)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            );
            let ssp_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
            wait_listening(ssp_addr)?;
            std::fs::remove_file(&config)?;
            let local: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;
            let tcp_local = spawn_sslocal(&dir, local, tcp_echo, ssp_addr, method, &encoded)?;
            wait_listening(local)?;
            via_sslocal_tcp(local)?;
            println!("ok  {method}  sslocal tcp -> ssp binary");
            drop(tcp_local);
            let udp_local: SocketAddr = format!("127.0.0.1:{}", free_port()?).parse()?;
            let _udp_local = spawn_sslocal(&dir, udp_local, udp_echo, ssp_addr, method, &encoded)?;
            wait_listening(udp_local)?;
            via_sslocal_udp(udp_local)?;
            println!("ok  {method}  sslocal udp -> ssp binary");
        }
    }
    Ok(())
}

struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_sslocal(
    dir: &Path,
    local: SocketAddr,
    forward: SocketAddr,
    server: SocketAddr,
    method: Method,
    psk: &str,
) -> Result<Guard> {
    let child = Command::new(dir.join("sslocal"))
        .args([
            "-b",
            &local.to_string(),
            "--protocol",
            "tunnel",
            "-f",
            &forward.to_string(),
        ])
        .args([
            "-s",
            &server.to_string(),
            "-m",
            method.name(),
            "-k",
            psk,
            "-U",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(Guard(child))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn free_port() -> Result<u16> {
    // TCP and UDP of the same number must both be free.
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let port = tcp.local_addr()?.port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return Ok(port);
        }
    }
}

fn wait_listening(addr: SocketAddr) -> Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Err(format!("{addr} never listened").into())
}

fn random_salt(rng: &SystemRandom, method: Method) -> Result<Salt> {
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes[..method.salt_len()])
        .map_err(|_| "rng")?;
    Ok(Salt::new(&bytes[..method.salt_len()]))
}

fn random_u64(rng: &SystemRandom) -> Result<u64> {
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes).map_err(|_| "rng")?;
    Ok(u64::from_ne_bytes(bytes))
}

fn bulk() -> Vec<u8> {
    (0..BULK_LEN)
        .map(|i| u8::try_from(i * 31 % 251).expect("below 251"))
        .collect()
}

fn spawn_tcp_echo() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut reader = stream;
                let Ok(mut writer) = reader.try_clone() else {
                    return;
                };
                let _ = std::io::copy(&mut reader, &mut writer);
                let _ = writer.shutdown(Shutdown::Write);
            });
        }
    });
    Ok(addr)
}

fn spawn_udp_echo() -> Result<SocketAddr> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let addr = socket.local_addr()?;
    thread::spawn(move || {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], from);
        }
    });
    Ok(addr)
}

/// Our client through `ssserver` to the TCP echo: initial payload, then bulk.
fn client_tcp(psk: &Psk, rng: &SystemRandom, server: SocketAddr, echo: SocketAddr) -> Result<()> {
    let method = psk.method();
    let mut stream = TcpStream::connect(server)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    let salt = random_salt(rng, method)?;
    let mut wire = Vec::new();
    let mut sealer = RequestSealer::new(psk, salt).seal_head(
        &Address::Ip(echo),
        0,
        b"hello",
        now(),
        &mut wire,
    )?;
    let data = bulk();
    for piece in data.chunks(0xFFFF) {
        let start = wire.len();
        wire.resize(
            start + ChunkSealer::PREFIX_LEN + piece.len() + ChunkSealer::SUFFIX_LEN,
            0,
        );
        wire[start + ChunkSealer::PREFIX_LEN..start + ChunkSealer::PREFIX_LEN + piece.len()]
            .copy_from_slice(piece);
        sealer.seal(&mut wire[start..])?;
    }
    stream.write_all(&wire)?;

    let mut head = vec![0u8; response_fixed_len(method)];
    stream.read_exact(&mut head)?;
    let mut reader = open_response_head(psk, &mut head, &salt, now())?;
    let mut expected = b"hello".to_vec();
    expected.extend_from_slice(&data);
    let received = read_chunks(&mut stream, &mut reader, expected.len())?;
    if received != expected {
        return Err(format!(
            "tcp echo mismatch: {} of {} bytes",
            received.len(),
            expected.len()
        )
        .into());
    }
    Ok(())
}

fn read_chunks(stream: &mut TcpStream, reader: &mut ChunkReader, want: usize) -> Result<Vec<u8>> {
    let mut received = Vec::with_capacity(want);
    let mut buf = vec![0u8; 0xFFFF + TAG_LEN];
    while received.len() < want {
        let chunk = &mut buf[..reader.needed()];
        stream.read_exact(chunk)?;
        if let Chunk::Payload(plain) = reader.open(chunk)? {
            received.extend_from_slice(plain);
        }
    }
    Ok(received)
}

/// Our client through `ssserver` to the UDP echo, several packets on one session.
fn client_udp(psk: &Psk, rng: &SystemRandom, server: SocketAddr, echo: SocketAddr) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    let key = HeaderKey::new(psk);
    let session_id = random_u64(rng)?;
    let session = SessionKey::new(psk, session_id);
    let mut server_session = None;
    for packet_id in 0..5u64 {
        let payload = format!("datagram {packet_id}").into_bytes();
        let packet = seal_client_packet(
            &key,
            &session,
            SeparateHeader {
                session_id,
                packet_id,
            },
            &Address::Ip(echo),
            0,
            &payload,
            now(),
        );
        socket.send_to(&packet, server)?;
        let mut buf = [0u8; 2048];
        let (n, _) = socket.recv_from(&mut buf)?;
        let reply = open_server_packet(&key, psk, &mut buf[..n], now())?;
        if reply.client_session_id != session_id
            || reply.payload != payload.as_slice()
            || reply.source != Address::Ip(echo)
        {
            return Err(format!("udp reply mismatch: {reply:?}").into());
        }
        if *server_session.get_or_insert(reply.separate.session_id) != reply.separate.session_id {
            return Err("server session id changed".into());
        }
    }
    Ok(())
}

fn via_sslocal_tcp(local: SocketAddr) -> Result<()> {
    let mut stream = TcpStream::connect(local)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    let data = bulk();
    let mut writer = stream.try_clone()?;
    let sent = data.clone();
    let sender = thread::spawn(move || writer.write_all(&sent));
    let mut received = vec![0u8; data.len()];
    stream.read_exact(&mut received)?;
    sender.join().map_err(|_| "writer panicked")??;
    if received != data {
        return Err("tcp via sslocal mismatch".into());
    }
    Ok(())
}

fn via_sslocal_udp(local: SocketAddr) -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    for i in 0..5 {
        let payload = format!("tunnel datagram {i}");
        socket.send_to(payload.as_bytes(), local)?;
        let mut buf = [0u8; 2048];
        let (n, _) = socket.recv_from(&mut buf)?;
        if &buf[..n] != payload.as_bytes() {
            return Err("udp via sslocal mismatch".into());
        }
    }
    Ok(())
}

/// A minimal blocking server on this crate, TCP and UDP on one port.
fn spawn_our_server(psk: &Arc<Psk>) -> Result<SocketAddr> {
    let port = free_port()?;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let udp = UdpSocket::bind(("127.0.0.1", port))?;
    let pool = Arc::new(Mutex::new(SaltPool::new(1 << 16, now())));
    let tcp_psk = Arc::clone(psk);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let psk = Arc::clone(&tcp_psk);
            let pool = Arc::clone(&pool);
            thread::spawn(move || {
                if let Err(e) = serve_tcp(&psk, &pool, stream) {
                    eprintln!("server tcp: {e}");
                }
            });
        }
    });
    let udp_psk = Arc::clone(psk);
    thread::spawn(move || {
        if let Err(e) = serve_udp(&udp_psk, &udp) {
            eprintln!("server udp: {e}");
        }
    });
    Ok(format!("127.0.0.1:{port}").parse()?)
}

fn resolve(target: &Address<'_>) -> Result<SocketAddr> {
    match *target {
        Address::Ip(addr) => Ok(addr),
        Address::Domain(host, port) => (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| "no address".into()),
    }
}

fn serve_tcp(psk: &Psk, pool: &Mutex<SaltPool>, mut client: TcpStream) -> Result<()> {
    let method = psk.method();
    client.set_read_timeout(Some(IO_TIMEOUT))?;
    // SIP022 3.1.5: salt and fixed header come from exactly one read.
    let mut fixed = vec![0u8; request_fixed_len(method)];
    let n = client.read(&mut fixed)?;
    if n == 0 {
        // Readiness probes connect and close without sending.
        return Ok(());
    }
    let head = RequestHead::open(psk, &mut fixed[..n], now())?;
    pool.lock()
        .map_err(|_| "pool poisoned")?
        .check_and_insert(head.salt(), now())?;
    let request_salt = *head.salt();
    let mut variable = vec![0u8; head.variable_chunk_len()];
    client.read_exact(&mut variable)?;
    let (request, mut reader) = head.open_variable(&mut variable)?;
    let mut target = TcpStream::connect(resolve(&request.target)?)?;
    target.write_all(request.initial_payload)?;

    let mut upstream_client = client.try_clone()?;
    let mut upstream_target = target.try_clone()?;
    let upstream = thread::spawn(move || -> Result<()> {
        let mut buf = vec![0u8; 0xFFFF + TAG_LEN];
        loop {
            let chunk = &mut buf[..reader.needed()];
            match upstream_client.read_exact(chunk) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            if let Chunk::Payload(plain) = reader.open(chunk)? {
                upstream_target.write_all(plain)?;
            }
        }
        upstream_target.shutdown(Shutdown::Write)?;
        Ok(())
    });

    let rng = SystemRandom::new();
    let mut sealer = ResponseSealer::new(psk, random_salt(&rng, method)?, request_salt);
    let mut buf = vec![0u8; response_fixed_len(method) + 0xFFFF + TAG_LEN];
    loop {
        let prefix = sealer.prefix_len();
        let n = target.read(&mut buf[prefix..prefix + 0xFFFF])?;
        if n == 0 {
            break;
        }
        let frame = &mut buf[..prefix + n + TAG_LEN];
        sealer.seal(frame, now())?;
        client.write_all(frame)?;
    }
    client.shutdown(Shutdown::Write)?;
    upstream.join().map_err(|_| "upstream panicked")?
}

struct UdpSession {
    key: SessionKey,
    window: PacketWindow,
    server_session_id: u64,
    server_key: SessionKey,
    next_packet_id: u64,
}

fn serve_udp(psk: &Psk, socket: &UdpSocket) -> Result<()> {
    let header_key = HeaderKey::new(psk);
    let rng = SystemRandom::new();
    let outbound = UdpSocket::bind("127.0.0.1:0")?;
    outbound.set_read_timeout(Some(IO_TIMEOUT))?;
    let mut sessions: HashMap<u64, UdpSession> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, client) = socket.recv_from(&mut buf)?;
        let packet = &mut buf[..n];
        let Ok(separate) = open_separate_header(&header_key, packet) else {
            continue;
        };
        if let Entry::Vacant(slot) = sessions.entry(separate.session_id) {
            let server_session_id = random_u64(&rng)?;
            slot.insert(UdpSession {
                key: SessionKey::new(psk, separate.session_id),
                window: PacketWindow::new(),
                server_session_id,
                server_key: SessionKey::new(psk, server_session_id),
                next_packet_id: 0,
            });
        }
        let Some(session) = sessions.get_mut(&separate.session_id) else {
            continue;
        };
        if !session.window.check(separate.packet_id) {
            continue;
        }
        let Ok(request) = open_client_packet(&session.key, packet, now()) else {
            continue;
        };
        if !session.window.commit(separate.packet_id) {
            continue;
        }
        let target = resolve(&request.target)?;
        outbound.send_to(request.payload, target)?;

        // Room for the longest (IPv6) source: the reply's source is known only after receiving.
        let mut reply = vec![0u8; 65536];
        let room = server_prefix_len(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), 0);
        let (m, from) = outbound.recv_from(&mut reply[room..65536 - TAG_LEN])?;
        let start = room - server_prefix_len(from, 0);
        let header = ServerPacketHeader {
            separate: SeparateHeader {
                session_id: session.server_session_id,
                packet_id: session.next_packet_id,
            },
            client_session_id: separate.session_id,
            source: from,
            padding_len: 0,
        };
        session.next_packet_id += 1;
        let frame = &mut reply[start..room + m + TAG_LEN];
        seal_server_packet(&header_key, &session.server_key, &header, now(), frame);
        socket.send_to(frame, client)?;
    }
}
