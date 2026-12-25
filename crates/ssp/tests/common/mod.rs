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
        let tcp = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = tcp.local_addr().unwrap().port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port)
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
