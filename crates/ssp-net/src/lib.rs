//! Linux socket layer.
//!
//! The only crate allowed to contain `unsafe`; every block states why it is sound.
//! Functions return std sockets in non-blocking mode, ready for any async runtime.
#![allow(unsafe_code)]

use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    os::fd::{AsFd, AsRawFd},
    time::Duration,
};

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

/// Listen backlog; the kernel caps it at `net.core.somaxconn`.
const BACKLOG: i32 = 1024;

/// Options for accepted and outbound TCP connections.
#[derive(Debug, Clone, Copy)]
pub struct TcpOptions {
    /// Idle time before the first keepalive probe; `None` disables keepalive.
    pub keepalive: Option<Duration>,
    pub keepalive_interval: Duration,
    pub keepalive_retries: u32,
}

/// Binds a TCP listener. An unspecified IPv6 address also accepts IPv4.
///
/// `fast_open` is the TCP Fast Open queue length; 0 leaves TFO off. The
/// kernel also needs `net.ipv4.tcp_fastopen` bit 2 for server-side TFO.
///
/// # Errors
/// Socket creation, bind or listen failed.
pub fn tcp_listener(addr: SocketAddr, fast_open: u32) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    if fast_open > 0 {
        set_fast_open(&socket, fast_open)?;
    }
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Sets the TCP Fast Open queue of a listener; Linux accepts this before
/// `listen` and on a listening socket alike. 0 turns TFO off for new SYNs.
///
/// # Errors
/// The setsockopt call failed.
pub fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
    let value = libc::c_int::try_from(queue).unwrap_or(libc::c_int::MAX);
    // SAFETY: the fd is borrowed open for the duration of the call; the option
    // value is a c_int on the stack and the length passed matches its size.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Binds a UDP socket. An unspecified IPv6 address also receives IPv4.
///
/// # Errors
/// Socket creation or bind failed.
pub fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

/// Applies `TCP_NODELAY` and keepalive to a connected socket.
///
/// # Errors
/// A setsockopt call failed.
pub fn configure_tcp(stream: &impl AsFd, options: &TcpOptions) -> io::Result<()> {
    let socket = SockRef::from(stream);
    socket.set_tcp_nodelay(true)?;
    if let Some(idle) = options.keepalive {
        let keepalive = TcpKeepalive::new()
            .with_time(idle)
            .with_interval(options.keepalive_interval)
            .with_retries(options.keepalive_retries);
        socket.set_tcp_keepalive(&keepalive)?;
    }
    Ok(())
}

/// Sends one datagram with a plain non-blocking `sendto`, bypassing the async
/// runtime's readiness cache: a freshly registered socket is not yet marked
/// writable, which would drop the first datagram of every session.
///
/// # Errors
/// The send failed, including `WouldBlock` when the send buffer is full.
pub fn send_to_now(socket: &impl AsFd, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
    SockRef::from(socket).send_to(buf, &addr.into())
}

/// `CLOCK_MONOTONIC` in microseconds, the clock of systemd's `MONOTONIC_USEC=`.
#[must_use]
pub fn monotonic_usec() -> u64 {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: `ts` points to writable memory for one timespec, which
    // clock_gettime fills completely on success; it is read only then.
    let ts = unsafe {
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) != 0 {
            return 0;
        }
        ts.assume_init()
    };
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs * 1_000_000 + nanos / 1000
}

/// Makes the next close send RST instead of FIN, whatever is left unread
/// (SIP022 3.1.4, strategy 1).
///
/// # Errors
/// The setsockopt call failed.
pub fn set_linger_zero(stream: &impl AsFd) -> io::Result<()> {
    SockRef::from(stream).set_linger(Some(Duration::ZERO))
}

/// Undoes [`set_linger_zero`]: the next close sends FIN again.
///
/// # Errors
/// The setsockopt call failed.
pub fn clear_linger(stream: &impl AsFd) -> io::Result<()> {
    SockRef::from(stream).set_linger(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_listener_accepts_ipv4() {
        let Ok(listener) = tcp_listener("[::]:0".parse().unwrap(), 16) else {
            return; // No IPv6 on this host.
        };
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(false).unwrap();
        let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        configure_tcp(
            &accepted,
            &TcpOptions {
                keepalive: Some(Duration::from_secs(30)),
                keepalive_interval: Duration::from_secs(10),
                keepalive_retries: 3,
            },
        )
        .unwrap();
        set_linger_zero(&accepted).unwrap();
        drop(client);
    }

    #[test]
    fn udp_binds() {
        let socket = udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_ne!(socket.local_addr().unwrap().port(), 0);
    }
}
