//! systemd service notifications (`sd_notify`), sent only when systemd
//! passed `NOTIFY_SOCKET`.

use std::{
    io,
    os::{linux::net::SocketAddrExt as _, unix::net::UnixDatagram},
};

use tracing::debug;

fn send(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = (|| -> io::Result<usize> {
        let socket = UnixDatagram::unbound()?;
        match path.as_encoded_bytes().strip_prefix(b"@") {
            Some(name) => {
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
                socket.send_to_addr(state.as_bytes(), &addr)
            }
            None => socket.send_to(state.as_bytes(), &path),
        }
    })();
    if let Err(e) = sent {
        debug!(error = %e, "sd_notify");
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
