//! Helpers the integration tests share.

use std::{collections::HashSet, fs, io, sync::Mutex};

#[path = "../../src/scratch.rs"]
mod scratch;

pub(crate) use scratch::Scratch;

/// A port that nothing on this host has for TCP or UDP right now, and not handed
/// to another test in this process, whose server may not have bound it yet.
/// Looked up rather than tried out: a child that another test starts would hold
/// on to the socket, and so to the port, until it execs.
pub(crate) fn free_port() -> u16 {
    static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    // Before the lock: a panic in there would fail every later test too.
    let taken = ports_in_use();
    let mut given = GIVEN.lock().unwrap();
    for _ in 0..100 {
        // Below those Linux gives outgoing sockets, of which other tests open
        // thousands: one could take the port before the server binds it.
        let mut random = [0; 2];
        ssp::random::fill(&mut random).unwrap();
        let port = 10_000 + u16::from_ne_bytes(random) % 22_768;
        if !given.contains(&port) && !taken.contains(&port) {
            given.push(port);
            return port;
        }
    }
    panic!("no port free for both TCP and UDP");
}

/// The local port of every TCP and UDP socket, whatever its address, but for a
/// TCP socket that is bound and neither listens nor connects: Linux lists none.
fn ports_in_use() -> HashSet<u16> {
    let mut ports = HashSet::new();
    for table in ["tcp", "udp", "tcp6", "udp6"] {
        let sockets = match fs::read_to_string(format!("/proc/net/{table}")) {
            Ok(sockets) => sockets,
            // The kernel has no IPv6.
            Err(e) if e.kind() == io::ErrorKind::NotFound && table.ends_with('6') => continue,
            Err(e) => panic!("/proc/net/{table}: {e}"),
        };
        // A header, then a socket a line: "0: 0100007F:0035 00000000:0000 0A".
        ports.extend(sockets.lines().skip(1).map(|socket| {
            let local = socket.split_whitespace().nth(1).unwrap();
            let (_, port) = local.rsplit_once(':').unwrap();
            u16::from_str_radix(port, 16).unwrap()
        }));
    }
    ports
}

/// The wall clock in Unix seconds, as message timestamps count.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
