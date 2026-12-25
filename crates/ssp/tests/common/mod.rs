//! Helpers the integration tests share.

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::Mutex,
};

#[path = "../../src/scratch.rs"]
mod scratch;

pub(crate) use scratch::Scratch;

/// A port free for both TCP and UDP right now (the server binds both, and
/// some tests bind `0.0.0.0` or `[::]`), and not handed to another test in
/// this process, whose server may not have bound it yet.
pub(crate) fn free_port() -> u16 {
    static GIVEN: Mutex<Vec<u16>> = Mutex::new(Vec::new());
    for _ in 0..100 {
        // Below those Linux gives outgoing sockets, of which other tests open
        // thousands: one could take the port before the server binds it.
        let mut random = [0; 2];
        ssp::random::fill(&mut random).unwrap();
        let port = 10_000 + u16::from_ne_bytes(random) % 22_768;
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port)
            && let Ok(_tcp) = TcpListener::bind(("0.0.0.0", port))
            && let Ok(_udp) = UdpSocket::bind(("0.0.0.0", port))
            && v6_free(port)
        {
            given.push(port);
            return port;
        }
    }
    panic!("no port free for both TCP and UDP");
}

fn v6_free(port: u16) -> bool {
    fn free<T>(r: io::Result<T>) -> bool {
        !matches!(r, Err(e) if e.kind() == io::ErrorKind::AddrInUse)
    }
    let addr = SocketAddr::from(([0u16; 8], port));
    free(ssp_net::tcp_listener(addr, 0)) && free(ssp_net::udp_listener(addr))
}

/// The wall clock in Unix seconds, as message timestamps count.
pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
