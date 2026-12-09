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
/// The size of a `c_int` option value, as `setsockopt` and `getsockopt` take it.
#[expect(clippy::cast_possible_truncation, reason = "a c_int is 4 bytes")]
const C_INT_LEN: libc::socklen_t = size_of::<libc::c_int>() as libc::socklen_t;
/// The longest congestion control name, NUL padding included (`TCP_CA_NAME_MAX`).
const CA_NAME_MAX: usize = 16;

/// Options for accepted and outbound TCP connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOptions {
    /// Idle time before the first keepalive probe; `None` disables keepalive.
    pub keepalive: Option<Duration>,
    /// Time between keepalive probes; unused when `keepalive` is `None`.
    pub keepalive_interval: Duration,
    /// Unanswered probes after which the kernel drops the connection;
    /// unused when `keepalive` is `None`.
    pub keepalive_retries: u32,
}

/// Binds a TCP listener. An IPv6 address accepts IPv6 only; IPv4 needs a
/// listener of its own.
///
/// `fast_open` is the TCP Fast Open queue length; 0 leaves TFO off. The
/// kernel also needs `net.ipv4.tcp_fastopen` bit 2 for server-side TFO.
/// `options` are set on the listener before `listen` so Linux clones
/// `TCP_NODELAY` and keepalive into every accepted connection.
///
/// # Errors
/// Socket creation, socket option configuration, bind or listen failed.
pub fn tcp_listener(
    addr: SocketAddr,
    fast_open: u32,
    options: &TcpOptions,
) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    if fast_open > 0 {
        set_fast_open(&socket, fast_open)?;
    }
    configure_tcp_listener(&socket, options)?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Applies `TCP_NODELAY` and keepalive to a listening socket so newly accepted
/// connections inherit them (including turning keepalive off on reload).
///
/// # Errors
/// A setsockopt call failed.
pub fn configure_tcp_listener(listener: &impl AsFd, options: &TcpOptions) -> io::Result<()> {
    let socket = SockRef::from(listener);
    socket.set_tcp_nodelay(true)?;
    if let Some(idle) = options.keepalive {
        let keepalive = TcpKeepalive::new()
            .with_time(idle)
            .with_interval(options.keepalive_interval)
            .with_retries(options.keepalive_retries);
        socket.set_tcp_keepalive(&keepalive)?;
    } else {
        socket.set_keepalive(false)?;
    }
    Ok(())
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
            C_INT_LEN,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Binds a UDP listener. An IPv6 address receives IPv6 only, as
/// [`tcp_listener`].
///
/// # Errors
/// Socket creation or bind failed.
pub fn udp_listener(addr: SocketAddr) -> io::Result<UdpSocket> {
    udp_bind(addr, true)
}

/// Binds an outbound UDP socket. An IPv6 address is dual-stack, so it
/// also sends to IPv4 in IPv4-mapped form.
///
/// # Errors
/// Socket creation or bind failed.
pub fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    udp_bind(addr, false)
}

fn udp_bind(addr: SocketAddr, only_v6: bool) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(only_v6)?;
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

/// A TCP congestion control algorithm by name, as `TCP_CONGESTION` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Congestion {
    /// The name, then zeros.
    name: [u8; CA_NAME_MAX],
    len: u8,
}

impl Congestion {
    /// The name, such as `bbr` or `cubic`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Checked to be UTF-8 when read.
        std::str::from_utf8(&self.name[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl std::fmt::Display for Congestion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The congestion control algorithm of a TCP socket. The kernel picks it as
/// the connection is set up: the route's `congctl` when locked, else the
/// listener's or the system default. Afterwards only a setsockopt or a BPF
/// `sock_ops` program changes it, so a value read once goes stale only on
/// hosts that do either.
///
/// # Errors
/// The getsockopt call failed, or the kernel returned a name not in UTF-8.
pub fn tcp_congestion(stream: &impl AsFd) -> io::Result<Congestion> {
    let mut name = [0u8; CA_NAME_MAX];
    #[expect(clippy::cast_possible_truncation, reason = "CA_NAME_MAX is 16")]
    let mut len = CA_NAME_MAX as libc::socklen_t;
    // SAFETY: `stream` borrows an open fd for the call; `name` is a writable
    // stack buffer whose length matches `len`, which the kernel bounds its
    // write to and updates with the byte count written.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            name.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // The kernel pads the name with NULs up to the length asked for.
    let read = usize::try_from(len).unwrap_or(0).min(CA_NAME_MAX);
    let end = name[..read].iter().position(|&b| b == 0).unwrap_or(read);
    name[end..].fill(0);
    if std::str::from_utf8(&name[..end]).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "congestion control name not in UTF-8",
        ));
    }
    Ok(Congestion {
        name,
        len: u8::try_from(end).unwrap_or(0),
    })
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
    use std::time::Instant;

    use super::*;

    /// `TCP_FASTOPEN` as the kernel reports it: the queue length, 0 when off.
    fn fast_open_queue(socket: &impl AsFd) -> libc::c_int {
        let mut value: libc::c_int = -1;
        let mut len = C_INT_LEN;
        // SAFETY: the fd is borrowed open for the call; value and len point to
        // a c_int and its size on the stack, which the kernel writes at most.
        let rc = unsafe {
            libc::getsockopt(
                socket.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
        value
    }

    /// Binds `bind` on `[::]` and then on `0.0.0.0` at the same port; None
    /// when the first IPv6 bind fails (no IPv6 on this host). An IPv6-only
    /// bind may draw a port some IPv4 socket holds, so a taken port is
    /// retried a bounded number of times.
    fn v6_then_v4<T: AsFd>(bind: impl Fn(SocketAddr) -> io::Result<T>) -> Option<(T, T)> {
        let any6 = "[::]:0".parse().unwrap();
        let mut v6 = bind(any6).ok()?;
        for _ in 0..16 {
            let port = SockRef::from(&v6)
                .local_addr()
                .unwrap()
                .as_socket()
                .unwrap()
                .port();
            match bind(SocketAddr::from(([0, 0, 0, 0], port))) {
                Ok(v4) => return Some((v6, v4)),
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
                Err(e) => panic!("0.0.0.0:{port}: {e}"),
            }
            v6 = bind(any6).unwrap();
        }
        panic!("0.0.0.0 never bound beside [::] on the same port");
    }

    const NO_KEEPALIVE: TcpOptions = TcpOptions {
        keepalive: None,
        keepalive_interval: Duration::from_secs(10),
        keepalive_retries: 3,
    };

    #[test]
    fn ipv6_listeners_leave_ipv4_to_their_own() {
        let Some((tcp, _tcp4)) = v6_then_v4(|a| tcp_listener(a, 0, &NO_KEEPALIVE)) else {
            return; // No IPv6 on this host.
        };
        assert!(SockRef::from(&tcp).only_v6().unwrap());
        let (udp, _udp4) = v6_then_v4(udp_listener).unwrap();
        assert!(SockRef::from(&udp).only_v6().unwrap());
        // Outbound sockets stay dual-stack.
        let out = udp_socket("[::]:0".parse().unwrap()).unwrap();
        assert!(!SockRef::from(&out).only_v6().unwrap());
    }

    #[test]
    fn fast_open_is_set_only_when_asked() {
        let on = tcp_listener("127.0.0.1:0".parse().unwrap(), 16, &NO_KEEPALIVE).unwrap();
        assert_eq!(fast_open_queue(&on), 16);
        let off = tcp_listener("127.0.0.1:0".parse().unwrap(), 0, &NO_KEEPALIVE).unwrap();
        // Hosts whose sysctl enables server TFO without the option give
        // every listener a queue.
        let without_option = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen")
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .is_some_and(|flags| flags & 0x402 == 0x402);
        if !without_option {
            assert_eq!(fast_open_queue(&off), 0);
        }
        set_fast_open(&off, 8).unwrap();
        assert_eq!(fast_open_queue(&off), 8);
    }

    fn connected_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        (client, accepted)
    }

    #[test]
    fn tcp_options_reach_the_socket() {
        let (_client, stream) = connected_pair();
        configure_tcp(
            &stream,
            &TcpOptions {
                keepalive: Some(Duration::from_secs(30)),
                keepalive_interval: Duration::from_secs(10),
                keepalive_retries: 3,
            },
        )
        .unwrap();
        let socket = SockRef::from(&stream);
        assert!(socket.tcp_nodelay().unwrap());
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(10)
        );
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);

        let (_client, plain) = connected_pair();
        configure_tcp(
            &plain,
            &TcpOptions {
                keepalive: None,
                keepalive_interval: Duration::from_secs(10),
                keepalive_retries: 3,
            },
        )
        .unwrap();
        assert!(SockRef::from(&plain).tcp_nodelay().unwrap());
        assert!(!SockRef::from(&plain).keepalive().unwrap());
    }

    #[test]
    fn listener_tcp_options_propagate_to_accepted_connections() {
        let with_ka = TcpOptions {
            keepalive: Some(Duration::from_secs(45)),
            keepalive_interval: Duration::from_secs(12),
            keepalive_retries: 4,
        };
        let listener = tcp_listener("127.0.0.1:0".parse().unwrap(), 0, &with_ka).unwrap();
        listener.set_nonblocking(false).unwrap();
        let addr = listener.local_addr().unwrap();

        let _client1 = std::net::TcpStream::connect(addr).unwrap();
        let (accepted1, _) = listener.accept().unwrap();
        let s1 = SockRef::from(&accepted1);
        assert!(s1.tcp_nodelay().unwrap());
        assert!(s1.keepalive().unwrap());
        assert_eq!(s1.tcp_keepalive_time().unwrap(), Duration::from_secs(45));
        assert_eq!(
            s1.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(12)
        );
        assert_eq!(s1.tcp_keepalive_retries().unwrap(), 4);

        // Reloading keepalive to None disables inheritance for new connections.
        configure_tcp_listener(&listener, &NO_KEEPALIVE).unwrap();
        let _client2 = std::net::TcpStream::connect(addr).unwrap();
        let (accepted2, _) = listener.accept().unwrap();
        let s2 = SockRef::from(&accepted2);
        assert!(s2.tcp_nodelay().unwrap());
        assert!(!s2.keepalive().unwrap());
    }

    #[test]
    fn linger_zero_is_set_and_cleared() {
        let (_client, stream) = connected_pair();
        set_linger_zero(&stream).unwrap();
        assert_eq!(
            SockRef::from(&stream).linger().unwrap(),
            Some(Duration::ZERO)
        );
        clear_linger(&stream).unwrap();
        assert_eq!(SockRef::from(&stream).linger().unwrap(), None);
    }

    #[test]
    fn congestion_reads_the_default_and_an_algorithm_set_on_the_socket() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let default = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control").unwrap();
        assert_eq!(tcp_congestion(&accepted).unwrap().as_str(), default.trim());
        // Reno is built in and in the default tcp_allowed_congestion_control.
        SockRef::from(&client).set_tcp_congestion(b"reno").unwrap();
        let reno = tcp_congestion(&client).unwrap();
        assert_eq!(reno.as_str(), "reno");
        assert_eq!(reno.to_string(), "reno");
        assert_eq!(reno.len, 4);
        assert!(reno.name[4..].iter().all(|&b| b == 0));
        let udp = udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(tcp_congestion(&udp).is_err());
    }

    #[test]
    fn udp_sends_now_and_dual_stack_receives_ipv4() {
        let sender = udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let receiver = match udp_socket("[::]:0".parse().unwrap()) {
            Ok(socket) => socket,
            Err(_) => udp_socket("127.0.0.1:0".parse().unwrap()).unwrap(), // No IPv6 on this host.
        };
        assert_ne!(receiver.local_addr().unwrap().port(), 0);
        let to = SocketAddr::from(([127, 0, 0, 1], receiver.local_addr().unwrap().port()));
        assert_eq!(send_to_now(&sender, b"datagram", to).unwrap(), 8);
        receiver.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"datagram");
    }

    #[test]
    fn monotonic_usec_keeps_pace_with_instant() {
        // Over a second, so a broken seconds term shows as well as the
        // nanoseconds. `Instant` reads the same clock: bracketing each read
        // between two of its own leaves no room for scheduling delays, only
        // for truncation to whole microseconds.
        let early = Instant::now();
        let before = monotonic_usec();
        let late = Instant::now();
        std::thread::sleep(Duration::from_millis(1100));
        let shortest = late.elapsed();
        let after = monotonic_usec();
        let longest = early.elapsed();
        let measured = Duration::from_micros(after - before);
        let tick = Duration::from_micros(1);
        assert!(
            shortest <= measured + tick && measured <= longest + tick,
            "{measured:?} outside {shortest:?}..={longest:?}"
        );
        assert!(before > 0);
    }
}
