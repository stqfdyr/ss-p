//! systemd service notifications (`sd_notify`), sent only when systemd
//! passed `NOTIFY_SOCKET`.

use std::{
    ffi::OsStr,
    io,
    os::{
        linux::net::SocketAddrExt as _,
        unix::net::{SocketAddr, UnixDatagram},
    },
};

use tracing::debug;

fn send(state: &str) {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    if let Err(e) = send_to(&socket, state) {
        debug!(error = %e, "sd_notify");
    }
}

/// `socket` is a path, or an abstract name after `@`.
fn send_to(socket: &OsStr, state: &str) -> io::Result<usize> {
    let sender = UnixDatagram::unbound()?;
    match socket.as_encoded_bytes().strip_prefix(b"@") {
        Some(name) => sender.send_to_addr(state.as_bytes(), &SocketAddr::from_abstract_name(name)?),
        None => sender.send_to(state.as_bytes(), socket),
    }
}

/// Serving, or done reloading.
pub(crate) fn ready() {
    send("READY=1");
}

/// A reload has started; `Type=notify-reload` needs the timestamp.
pub(crate) fn reloading() {
    send(&format!(
        "RELOADING=1\nMONOTONIC_USEC={}",
        ssp_net::monotonic_usec()
    ));
}

pub(crate) fn stopping() {
    send("STOPPING=1");
}
