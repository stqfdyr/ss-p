//! Linux socket layer.
//!
//! The only crate allowed to contain `unsafe`; every block states why it is sound.
//! Functions return std sockets in non-blocking mode, ready for any async runtime.
#![expect(
    unsafe_code,
    reason = "raw socket options; every block says why it is sound"
)]

use std::{
    ffi::{CStr, CString},
    fs::{File, Permissions},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket},
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{fs::PermissionsExt as _, net::UnixListener},
    },
    path::Path,
    time::Duration,
};

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, TcpKeepalive, Type};

/// Listen backlog; the kernel caps it at `net.core.somaxconn`.
const BACKLOG: i32 = 1024;
/// The size of a `c_int` option value, as `setsockopt` and `getsockopt` take it.
#[expect(clippy::cast_possible_truncation, reason = "a c_int is 4 bytes")]
const C_INT_LEN: libc::socklen_t = size_of::<libc::c_int>() as libc::socklen_t;
/// The longest congestion control name, NUL padding included (`TCP_CA_NAME_MAX`).
const CA_NAME_MAX: usize = 16;

/// Options for accepted and outbound TCP connections.
#[derive(Debug, Clone, Copy)]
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
/// `fast_open` is the TCP Fast Open queue length; 0 turns TFO off, also where
/// `net.ipv4.tcp_fastopen` has it on for every listener. To turn it on the
/// kernel also needs `net.ipv4.tcp_fastopen` bit 2 for server-side TFO.
///
/// # Errors
/// Socket creation, bind or listen failed.
pub fn tcp_listener(addr: SocketAddr, fast_open: u32) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    // After `listen`, which gives a socket without a queue one if the sysctl
    // says so.
    set_fast_open(&socket, fast_open)?;
    Ok(socket.into())
}

/// Changes the TCP Fast Open queue of open listeners from `old` to `new`: of
/// all of them, or on an error of none. 0 turns TFO off for new SYNs.
///
/// # Errors
/// Which listener refused it, and why.
pub fn change_fast_open(
    listeners: &[impl AsFd],
    old: u32,
    new: u32,
) -> Result<(), (usize, io::Error)> {
    for (at, listener) in listeners.iter().enumerate() {
        if let Err(e) = set_fast_open(listener, new) {
            for changed in &listeners[..at] {
                let _ = set_fast_open(changed, old);
            }
            return Err((at, e));
        }
    }
    Ok(())
}

/// Linux accepts this before `listen` and on a listening socket alike.
fn set_fast_open(socket: &impl AsFd, queue: u32) -> io::Result<()> {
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

/// Receive buffer asked for on UDP sockets; the kernel grants no more than
/// `net.core.rmem_max`, and doubles it for its own overhead. The default holds
/// some 90 full datagrams, those of 2 ms at 600 Mbit/s: whenever the one
/// thread is busy for longer, the rest are lost. The send buffer stays as it
/// is: what a larger one queues takes its share of the link from TCP.
const UDP_RECV_BUFFER: usize = 1 << 20;

/// Binds a UDP listener. An IPv6 address receives IPv6 only, as
/// [`tcp_listener`].
///
/// # Errors
/// Socket creation, an option or bind failed.
pub fn udp_listener(addr: SocketAddr) -> io::Result<UdpSocket> {
    udp_bind_buffered(addr, true, UDP_RECV_BUFFER)
}

/// Binds an outbound UDP socket. An IPv6 address is dual-stack, so it
/// also sends to IPv4 in IPv4-mapped form.
///
/// # Errors
/// Socket creation, an option or bind failed.
pub fn udp_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    udp_bind_buffered(addr, false, UDP_RECV_BUFFER)
}

/// As [`udp_bind`], with a receive buffer of `size` asked for, unless the
/// socket gets a larger one unasked, `net.core.rmem_default` being raised.
fn udp_bind_buffered(addr: SocketAddr, only_v6: bool, size: usize) -> io::Result<UdpSocket> {
    let socket = udp_bind(addr, only_v6)?;
    let unasked = SockRef::from(&socket).recv_buffer_size()?;
    SockRef::from(&socket).set_recv_buffer_size(size)?;
    if SockRef::from(&socket).recv_buffer_size()? >= unasked {
        return Ok(socket);
    }
    // `net.core.rmem_max` keeps this one from asking for it back; a new socket
    // has it.
    drop(socket);
    udp_bind(addr, only_v6)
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

/// Whether the host has a route to `addr`: connecting a UDP socket looks it
/// up and sends nothing. True when it cannot tell, no socket or no local port
/// being left: a socket opened earlier may still send. False for a family that
/// the kernel does not have, and for a link-local address without its
/// interface, which TCP cannot connect to either; an unconnected socket would
/// send to it through whichever the kernel picks.
#[must_use]
pub fn has_route(addr: SocketAddr) -> bool {
    let any: IpAddr = match addr {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // Bound first: connecting an unbound socket fails for want of a port too.
    match udp_bind(SocketAddr::new(any, 0), false) {
        Ok(socket) => socket.connect(addr).is_ok(),
        Err(e) => e.raw_os_error() != Some(libc::EAFNOSUPPORT),
    }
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

/// The soft limit on open files, the one in force.
///
/// # Errors
/// Reading the limit failed.
pub fn open_files_limit() -> io::Result<u64> {
    Ok(open_files_limits()?.rlim_cur)
}

/// Raises the soft limit on open files to the hard one.
///
/// # Errors
/// Reading the limit failed, or raising it is not allowed.
pub fn raise_open_files_limit() -> io::Result<()> {
    let mut limit = open_files_limits()?;
    if limit.rlim_cur == limit.rlim_max {
        return Ok(());
    }
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: `limit` is a valid rlimit, which the kernel only reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether `e` says that there was no descriptor left, to the process or the
/// system, or no memory for a socket: closing others helps.
#[must_use]
pub fn out_of_sockets(e: &io::Error) -> bool {
    let code = e.raw_os_error();
    matches!(
        code,
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

fn open_files_limits() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid rlimit, which the kernel overwrites.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit)
}

/// The extended attribute that holds a file's access control list.
const ACL: &CStr = c"system.posix_acl_access";
/// The most an extended attribute holds (`XATTR_SIZE_MAX`).
const XATTR_SIZE_MAX: usize = 65536;

/// A file's access control list, as the kernel gives it; `None` when the mode
/// says it all.
///
/// # Errors
/// Reading it failed.
pub fn acl(file: &impl AsFd) -> io::Result<Option<Vec<u8>>> {
    attribute(file, ACL)
}

/// Gives a file the access control list [`acl`] returned, and with it the
/// permission bits of its mode; `None` takes away the one it has.
///
/// # Errors
/// The filesystem has none, or the file is another user's.
pub fn set_acl(file: &impl AsFd, acl: Option<&[u8]>) -> io::Result<()> {
    if let Some(acl) = acl {
        return set_attribute(file, ACL, acl);
    }
    // SAFETY: `ACL` ends in NUL.
    if unsafe { libc::fremovexattr(file.as_fd().as_raw_fd(), ACL.as_ptr()) } == 0 {
        return Ok(());
    }
    none_there(io::Error::last_os_error())
}

/// The names of a file's `user.*` extended attributes, which are its users'
/// to give a meaning.
///
/// # Errors
/// Listing them failed.
pub fn user_attributes(file: &impl AsFd) -> io::Result<Vec<CString>> {
    let mut names = vec![0u8; XATTR_SIZE_MAX];
    // SAFETY: the kernel writes at most `names.len()` bytes to `names`.
    let len = unsafe {
        libc::flistxattr(
            file.as_fd().as_raw_fd(),
            names.as_mut_ptr().cast(),
            names.len(),
        )
    };
    let Ok(len) = usize::try_from(len) else {
        return none_there(io::Error::last_os_error()).map(|()| Vec::new());
    };
    // Each ends in NUL.
    Ok(names[..len]
        .split_inclusive(|byte| *byte == 0)
        .filter(|name| name.starts_with(b"user."))
        .filter_map(|name| CStr::from_bytes_with_nul(name).ok())
        .map(CStr::to_owned)
        .collect())
}

/// The value of a file's extended attribute `name`; `None` if it has none.
///
/// # Errors
/// Reading it failed.
pub fn attribute(file: &impl AsFd, name: &CStr) -> io::Result<Option<Vec<u8>>> {
    let mut value = vec![0u8; XATTR_SIZE_MAX];
    // SAFETY: `name` ends in NUL, and the kernel writes at most `value.len()`
    // bytes to `value`.
    let len = unsafe {
        libc::fgetxattr(
            file.as_fd().as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    let Ok(len) = usize::try_from(len) else {
        return none_there(io::Error::last_os_error()).map(|()| None);
    };
    value.truncate(len);
    Ok(Some(value))
}

/// Sets a file's extended attribute `name`.
///
/// # Errors
/// The filesystem has none, lacks the space, or the file is another user's.
pub fn set_attribute(file: &impl AsFd, name: &CStr, value: &[u8]) -> io::Result<()> {
    // SAFETY: `name` ends in NUL, and the kernel only reads `value.len()`
    // bytes of `value`.
    let done = unsafe {
        libc::fsetxattr(
            file.as_fd().as_raw_fd(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    if done == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Whether `e`, from reading or removing an extended attribute, says only
/// that there is none, or that the filesystem has none.
fn none_there(e: io::Error) -> io::Result<()> {
    match e.raw_os_error() {
        Some(libc::ENODATA | libc::EOPNOTSUPP) => Ok(()),
        _ => Err(e),
    }
}

/// `CLOCK_MONOTONIC` in microseconds, the clock of systemd's `MONOTONIC_USEC=`.
#[must_use]
pub fn monotonic_usec() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec, which the kernel overwrites. It does
    // not fail for this clock.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs * 1_000_000 + nanos / 1000
}

/// The kernel's ceiling on its estimate of the clock's maximum error, in
/// microseconds (`NTP_PHASE_LIMIT`): the estimate grows every second and
/// stays at this once no NTP daemon has brought it down for long enough.
const MAX_ERROR_LIMIT_US: libc::c_long = 16_000_000;

/// Whether the system clock is synchronized, judged as `timedatectl` does
/// (systemd's `ntp_synced`): the kernel's maximum-error estimate, which NTP
/// daemons keep low, is under its ceiling. `STA_UNSYNC` and the `TIME_ERROR`
/// state are not consulted: chrony leaves them set unless `rtcsync` is on.
///
/// # Errors
/// `adjtimex` failed, as under a seccomp filter that leaves out `@clock`.
pub fn clock_synchronized() -> io::Result<bool> {
    // SAFETY: `timex` is plain integers, so all zeros is a valid value;
    // with `modes` 0, adjtimex only reads the clock state into it.
    let (state, timex) = unsafe {
        let mut timex: libc::timex = std::mem::zeroed();
        (libc::adjtimex(&raw mut timex), timex)
    };
    if state == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(synchronized(timex.maxerror))
}

fn synchronized(max_error_us: libc::c_long) -> bool {
    max_error_us < MAX_ERROR_LIMIT_US
}

/// A TCP congestion control algorithm by name, as `TCP_CONGESTION` reports it:
/// the name, then zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Congestion([u8; CA_NAME_MAX]);

impl Congestion {
    /// The name, such as `bbr` or `cubic`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Checked to be UTF-8 when read.
        std::str::from_utf8(&self.0)
            .unwrap_or_default()
            .trim_end_matches('\0')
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
    let read = SockRef::from(stream).tcp_congestion()?;
    // The kernel pads the name with NULs up to the length asked for.
    let mut name = [0u8; CA_NAME_MAX];
    for (to, &byte) in name.iter_mut().zip(read.iter().take_while(|&&b| b != 0)) {
        *to = byte;
    }
    if std::str::from_utf8(&name).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "congestion control name not in UTF-8",
        ));
    }
    Ok(Congestion(name))
}

/// Binds a Unix listener at `path`, whose file only its owner can open from
/// the moment it is there: the kernel makes it with the socket's own mode,
/// which the umask can only narrow.
///
/// # Errors
/// The path is taken or too long, or its directory cannot be written.
pub fn unix_listener(path: &Path) -> io::Result<UnixListener> {
    let addr = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM.nonblocking(), None)?;
    File::from(OwnedFd::from(socket.try_clone()?))
        .set_permissions(Permissions::from_mode(0o600))?;
    socket.bind(&addr)?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// Whether a process serves the Unix stream socket at `path`, also one too
/// far behind to accept: it is not waited for.
///
/// # Errors
/// Something else is at `path`, or nothing, or this user may not connect.
pub fn unix_served(path: &Path) -> io::Result<bool> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM.nonblocking(), None)?;
    match socket.connect(&SockAddr::unix(path)?) {
        Ok(()) => Ok(true),
        // Its backlog is full.
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
        // Only this says that nobody does: connecting to a live datagram
        // socket, or without permission, fails otherwise.
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(false),
        Err(e) => Err(e),
    }
}

/// States of a TCP socket as `TCP_INFO` gives them, which libc lacks
/// (`include/net/tcp_states.h`).
const TCP_SYN_RECV: u8 = 3;
const TCP_CLOSE: u8 = 7;
const TCP_CLOSE_WAIT: u8 = 8;

/// How many bytes written to a TCP socket its peer has yet to acknowledge. The
/// kernel tells no count until a handshake that carried data (TCP Fast Open) is
/// over: one until then, written or not.
///
/// # Errors
/// The connection is gone: the kernel would go on giving the last count.
pub fn unacknowledged(stream: &impl AsFd) -> io::Result<usize> {
    match tcp_state(stream)? {
        TCP_SYN_RECV => Ok(1),
        TCP_CLOSE => Err(io::ErrorKind::NotConnected.into()),
        _ => queued(stream),
    }
}

/// How many bytes written to a TCP socket were never acknowledged. Once the
/// connection is gone, the last count stays.
fn queued(stream: &impl AsFd) -> io::Result<usize> {
    let mut queued: libc::c_int = 0;
    // SAFETY: the fd is open for the borrow, and TIOCOUTQ writes one c_int
    // through the pointer, which outlives the call.
    let rc = unsafe { libc::ioctl(stream.as_fd().as_raw_fd(), libc::TIOCOUTQ, &raw mut queued) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    usize::try_from(queued).map_err(io::Error::other)
}

/// Ends what is sent on a TCP socket.
///
/// # Errors
/// The connection broke before the peer had acknowledged all that was written,
/// which tokio's own `shutdown` passes over: with what broke it, unless another
/// call was told before.
pub fn finish_sending(stream: &impl AsFd) -> io::Result<()> {
    let socket = SockRef::from(stream);
    match socket.shutdown(std::net::Shutdown::Write) {
        Err(e) if queued(stream)? > 0 => Err(socket.take_error()?.unwrap_or(e)),
        _ => Ok(()),
    }
}

/// Whether the peer of a TCP socket that has yet to end its own side has ended
/// what it sends, read or not. Nothing tells once the connection is gone.
///
/// # Errors
/// The kernel does not tell the state.
pub fn peer_has_ended(stream: &impl AsFd) -> io::Result<bool> {
    Ok(tcp_state(stream)? == TCP_CLOSE_WAIT)
}

fn tcp_state(stream: &impl AsFd) -> io::Result<u8> {
    // The first field of `tcp_info`; the kernel gives as much as is asked for.
    let mut state = 0u8;
    let mut len: libc::socklen_t = 1;
    // SAFETY: the fd is open for the borrow, and TCP_INFO writes at most `len`
    // bytes, one, through the pointer; both outlive the call.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_fd().as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut state).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(state)
}

/// Ties `socket` to the interface called `name`, so that it can reach a
/// link-local address without the index of its interface.
///
/// # Errors
/// There is no such interface, or, before Linux 5.7, no `CAP_NET_RAW`.
pub fn bind_to_interface(socket: &impl AsFd, name: &str) -> io::Result<()> {
    // The kernel would untie the socket for an empty name, and cut one short
    // that is too long or has a NUL: the rest may name another interface.
    if name.is_empty() || name.len() >= libc::IF_NAMESIZE || name.contains('\0') {
        return Err(io::Error::from_raw_os_error(libc::ENODEV));
    }
    SockRef::from(socket).bind_device(Some(name.as_bytes()))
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
    use std::io::{Read as _, Write as _};
    use std::time::Instant;

    use super::*;

    #[test]
    fn a_unix_listener_is_its_owners_alone() {
        let path = std::env::temp_dir().join(format!("ssp-net-unix-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = unix_listener(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        let taken = unix_listener(&path).unwrap_err();
        let connected = std::os::unix::net::UnixStream::connect(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(taken.kind(), io::ErrorKind::AddrInUse);
        assert!(connected.is_ok() && listener.accept().is_ok());
    }

    #[test]
    fn a_unix_socket_is_served_until_its_listener_goes() {
        let path = std::env::temp_dir().join(format!("ssp-net-served-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let missing = unix_served(&path);
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        // A backlog of 0 still holds one, so the second finds it full.
        listener.listen(0).unwrap();
        let served = [unix_served(&path), unix_served(&path)];
        drop(listener);
        let left_behind = unix_served(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);
        assert_eq!(served.map(Result::unwrap), [true, true]);
        assert!(!left_behind.unwrap());
    }

    #[test]
    fn what_the_peer_has_not_acknowledged_is_counted() {
        use std::io::{Read as _, Write as _};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        assert_eq!(unacknowledged(&stream).unwrap(), 0);
        // Until both kernels' buffers are full.
        stream.set_nonblocking(true).unwrap();
        let mut block = vec![0; 65_536];
        while stream.write(&block).is_ok() {}
        assert!(unacknowledged(&stream).unwrap() > 0);
        peer.set_nonblocking(true).unwrap();
        assert!(eventually(|| {
            let _ = peer.read(&mut block);
            unacknowledged(&stream).unwrap() == 0
        }));
        // With some left when the connection goes.
        while stream.write(&block).is_ok() {}
        set_linger_zero(&peer).unwrap();
        drop(peer);
        assert!(eventually(|| unacknowledged(&stream).is_err()));
    }

    #[test]
    fn the_end_of_a_peer_shows_before_it_is_read() {
        use std::io::Write as _;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"unread").unwrap();
        assert!(!peer_has_ended(&stream).unwrap());
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(eventually(|| peer_has_ended(&stream).unwrap()));
        set_linger_zero(&peer).unwrap();
        drop(peer);
        assert!(eventually(|| !peer_has_ended(&stream).unwrap()));
    }

    /// A peer may reset the connection once it has all.
    #[test]
    fn only_a_connection_that_broke_with_data_on_the_way_does_not_end_well() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        for lost in [false, true] {
            let mut stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            stream.write_all(b"x").unwrap();
            peer.read_exact(&mut [0u8; 1]).unwrap();
            if lost {
                drop(peer);
                assert!(eventually(|| peer_has_ended(&stream).unwrap()));
                stream.write_all(b"y").unwrap();
            } else {
                set_linger_zero(&peer).unwrap();
                drop(peer);
            }
            assert!(eventually(|| unacknowledged(&stream).is_err()));
            let ended = finish_sending(&stream).map_err(|e| e.kind());
            let again = finish_sending(&stream).map_err(|e| e.kind());
            if lost {
                assert_eq!(ended, Err(io::ErrorKind::BrokenPipe));
                assert_eq!(again, Err(io::ErrorKind::NotConnected));
            } else {
                assert_eq!((ended, again), (Ok(()), Ok(())));
            }
        }
    }

    /// Whether `done` holds within some seconds.
    fn eventually(mut done: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        true
    }

    #[test]
    fn a_socket_is_tied_to_an_interface_by_its_whole_name() {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        for name in ["", "no-such", "lo\0x", "0123456789abcdef", "2", "0"] {
            let e = bind_to_interface(&socket, name).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENODEV), "{name:?}");
        }
        bind_to_interface(&socket, "lo").unwrap();
        assert_eq!(
            SockRef::from(&socket).device().unwrap().as_deref(),
            Some(&b"lo"[..])
        );
    }

    #[test]
    fn an_access_control_list_is_set_and_taken_away() {
        let path = std::env::temp_dir().join(format!("ssp-net-acl.{}", std::process::id()));
        let file = std::fs::File::create_new(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(acl(&file).unwrap(), None);
        set_acl(&file, None).unwrap();
        // Version 2, then tag, permissions and ID of the owner, user 1000,
        // the group, the mask and others.
        let mut list = vec![2, 0, 0, 0];
        for (tag, permissions, id) in [
            (0x01, 6, u32::MAX),
            (0x02, 4, 1000),
            (0x04, 0, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            list.extend([tag, 0, permissions, 0]);
            list.extend(id.to_le_bytes());
        }
        set_acl(&file, Some(&list)).unwrap();
        assert_eq!(acl(&file).unwrap(), Some(list.clone()));
        set_acl(&file, None).unwrap();
        assert_eq!(acl(&file).unwrap(), None);
        assert!(set_acl(&file, Some(&[0; 4])).is_err());

        // Only the users' own are listed, not the access control list.
        set_acl(&file, Some(&list)).unwrap();
        assert_eq!(user_attributes(&file).unwrap(), Vec::<CString>::new());
        for (name, value) in [(c"user.a", &b"one"[..]), (c"user.b", b"")] {
            assert_eq!(attribute(&file, name).unwrap(), None);
            set_attribute(&file, name, value).unwrap();
            assert_eq!(attribute(&file, name).unwrap(), Some(value.to_vec()));
        }
        let mut names = user_attributes(&file).unwrap();
        names.sort();
        assert_eq!(names, [c"user.a".to_owned(), c"user.b".to_owned()]);
        assert!(set_attribute(&file, c"nowhere.a", b"").is_err());
    }

    /// Has a socket drop packets with fewer than `hops` left (RFC 5082): with 255,
    /// all of a peer that sends them with the usual 64.
    fn set_least_hops(socket: &impl AsFd, hops: libc::c_int) {
        // SAFETY: the fd is borrowed open for the call; the value points to a
        // c_int on the stack, of the size given, which the kernel only reads.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_fd().as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MINTTL,
                (&raw const hops).cast(),
                C_INT_LEN,
            )
        };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    }

    /// Where the system allows Fast Open on both ends, as CI does.
    #[test]
    fn data_sent_before_the_handshake_is_over_counts_as_unacknowledged() {
        let allowed = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen").unwrap();
        if allowed.trim().parse::<u32>().unwrap() & 3 != 3 {
            assert!(std::env::var_os("CI").is_none(), "net.ipv4.tcp_fastopen");
            eprintln!("skipped: net.ipv4.tcp_fastopen lacks 3");
            return;
        }
        let listener = tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        listener.set_nonblocking(false).unwrap();
        let addr = listener.local_addr().unwrap().into();
        let connect = |deaf: bool| {
            let client = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            if deaf {
                set_least_hops(&client, 255);
                // Else it would wait for the end of the handshake.
                client.set_nonblocking(true).unwrap();
            }
            client
                .send_to_with_flags(b"x", &addr, libc::MSG_FASTOPEN)
                .unwrap();
            (client, listener.accept().unwrap().0)
        };
        // The first brings the cookie with which the next carries data at once.
        // Deaf to the answer, that one does not finish its handshake.
        drop(connect(false));
        let (client, stream) = connect(true);
        assert_eq!(tcp_state(&stream).unwrap(), TCP_SYN_RECV);
        assert_eq!(unacknowledged(&stream).unwrap(), 1);
        set_least_hops(&client, 0);
        assert!(eventually(|| unacknowledged(&stream).unwrap() == 0));
        assert_ne!(tcp_state(&stream).unwrap(), TCP_SYN_RECV);
    }

    #[test]
    fn the_clock_state_is_the_kernels() {
        // SAFETY: as in `clock_synchronized`.
        let timex = unsafe {
            let mut timex: libc::timex = std::mem::zeroed();
            assert_ne!(libc::adjtimex(&raw mut timex), -1);
            timex
        };
        assert_eq!(clock_synchronized().unwrap(), synchronized(timex.maxerror));
    }

    #[test]
    fn the_clock_is_synchronized_while_its_error_is_under_the_ceiling() {
        assert!(synchronized(0));
        assert!(synchronized(MAX_ERROR_LIMIT_US - 1));
        assert!(!synchronized(MAX_ERROR_LIMIT_US));
    }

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

    #[test]
    fn ipv6_listeners_leave_ipv4_to_their_own() {
        let Some((tcp, _tcp4)) = v6_then_v4(|a| tcp_listener(a, 0)) else {
            return; // No IPv6 on this host.
        };
        assert!(SockRef::from(&tcp).only_v6().unwrap());
        let (udp, _udp4) = v6_then_v4(udp_listener).unwrap();
        assert!(SockRef::from(&udp).only_v6().unwrap());
        // Outbound sockets stay dual-stack.
        let out = udp_socket("[::]:0".parse().unwrap()).unwrap();
        assert!(!SockRef::from(&out).only_v6().unwrap());
    }

    /// The last one, a Unix socket, refuses the option.
    #[test]
    fn a_refused_fast_open_is_set_back_on_the_others() {
        let tcp = || OwnedFd::from(tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap());
        let unix = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        let mut listeners = vec![tcp(), tcp(), unix.into()];
        let (at, _) = change_fast_open(&listeners, 16, 8).unwrap_err();
        assert_eq!(at, 2);
        listeners.pop();
        let queues = |of: &[OwnedFd]| of.iter().map(fast_open_queue).collect::<Vec<_>>();
        assert_eq!(queues(&listeners), [16, 16]);
        change_fast_open(&listeners, 16, 8).unwrap();
        assert_eq!(queues(&listeners), [8, 8]);
    }

    #[test]
    fn udp_sockets_get_the_receive_buffer_the_system_allows() {
        let any = "127.0.0.1:0".parse().unwrap();
        let size = |socket: &UdpSocket| SockRef::from(socket).recv_buffer_size().unwrap();
        let plain = udp_bind(any, false).unwrap();
        let default = size(&plain);
        SockRef::from(&plain)
            .set_recv_buffer_size(UDP_RECV_BUFFER)
            .unwrap();
        let granted = size(&plain).max(default);
        for socket in [udp_listener(any).unwrap(), udp_socket(any).unwrap()] {
            assert_eq!(size(&socket), granted);
        }
    }

    #[test]
    fn a_larger_receive_buffer_the_system_gives_is_kept() {
        let size = |socket: &UdpSocket| SockRef::from(socket).recv_buffer_size().unwrap();
        // On a fixed port, as a listener. Another test may take it in between.
        let (socket, default) = (0..10)
            .find_map(|_| {
                let plain = udp_bind("127.0.0.1:0".parse().unwrap(), false).unwrap();
                let (addr, default) = (plain.local_addr().unwrap(), size(&plain));
                drop(plain);
                let socket = udp_bind_buffered(addr, false, default / 4).ok()?;
                Some((socket, default))
            })
            .unwrap();
        assert_eq!(size(&socket), default);
    }

    /// With `net.ipv4.tcp_fastopen` at 1027, as CI sets it, `listen` gives a
    /// listener a queue unasked.
    #[test]
    fn a_listener_has_the_fast_open_queue_asked_for_and_no_other() {
        let on = tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        assert_eq!(fast_open_queue(&on), 16);
        let off = tcp_listener("127.0.0.1:0".parse().unwrap(), 0).unwrap();
        assert_eq!(fast_open_queue(&off), 0);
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
        assert_eq!(reno.0, *b"reno\0\0\0\0\0\0\0\0\0\0\0\0");
        let udp = udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(tcp_congestion(&udp).is_err());
    }

    #[test]
    fn a_route_is_known_without_sending() {
        let target = udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(has_route(target.local_addr().unwrap()));
        let nothing = target.recv(&mut [0; 1]).unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);
        if let Err(e) = udp_socket("[::]:0".parse().unwrap()) {
            // No IPv6 on this host.
            assert_eq!(e.raw_os_error(), Some(libc::EAFNOSUPPORT));
            assert!(!has_route("[::1]:53".parse().unwrap()));
            return;
        }
        assert!(has_route("[::ffff:127.0.0.1]:53".parse().unwrap()));
        // Link-local without its interface: refused on every host.
        assert!(!has_route("[fe80::1]:53".parse().unwrap()));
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
    fn the_open_files_limit_rises_to_the_hard_one() {
        let limits = || {
            let limits = std::fs::read_to_string("/proc/self/limits").unwrap();
            let line = limits.lines().find(|l| l.starts_with("Max open files"));
            let mut values = line.unwrap().split_whitespace().skip(3);
            let mut value = || values.next().unwrap().parse::<u64>().unwrap();
            (value(), value())
        };
        let (soft, hard) = limits();
        assert_eq!(open_files_limit().unwrap(), soft);
        raise_open_files_limit().unwrap();
        assert_eq!(limits(), (hard, hard));
        assert_eq!(open_files_limit().unwrap(), hard);
    }

    #[test]
    fn errors_that_closing_others_helps_are_told_from_the_rest() {
        let of = |code| out_of_sockets(&io::Error::from_raw_os_error(code));
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(of(code), "{code}");
        }
        assert!(!of(libc::ECONNABORTED));
        assert!(!out_of_sockets(&io::ErrorKind::TimedOut.into()));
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
