//! Local control socket: one text command per connection (`status`,
//! `reload`, `conns`, `close <id>`); the reply starts with `ok` or `error: `. Access is limited
//! by the socket's mode (0600) and its directory.

use std::{
    fmt::Write as _,
    io::{self, Read as _, Write as _},
    os::unix::fs::{FileTypeExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{UnixListener, UnixStream},
    time::{sleep, timeout},
};
use tracing::warn;

use crate::server::{AbortOnDrop, Reloader, Server};

/// Longest command line accepted.
const MAX_REQUEST: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Client side: a reload reads every rule-set and may take a while.
const REPLY_TIMEOUT: Duration = Duration::from_secs(120);

/// Binds the control socket, replacing the file a previous run left behind.
///
/// # Errors
/// The path is taken by something else, or bind failed.
pub(crate) fn bind(path: &Path) -> io::Result<std::os::unix::net::UnixListener> {
    let context =
        |e: io::Error| io::Error::new(e.kind(), format!("control {}: {e}", path.display()));
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(context(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exists and is not a socket",
            )));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(context(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another process serves it",
            )));
        }
        std::fs::remove_file(path).map_err(context)?;
    }
    let listener = std::os::unix::net::UnixListener::bind(path).map_err(context)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(context)?;
    listener.set_nonblocking(true).map_err(context)?;
    Ok(listener)
}

/// A serving control socket; its file is removed when this is dropped.
pub(crate) struct Control {
    pub(crate) path: PathBuf,
    _accept: AbortOnDrop,
}

impl Control {
    pub(crate) fn start(
        server: &Rc<Server>,
        path: PathBuf,
        listener: UnixListener,
        reloader: Reloader,
    ) -> Self {
        let accept = tokio::task::spawn_local(accept_loop(Rc::clone(server), listener, reloader));
        Self {
            path,
            _accept: AbortOnDrop(accept),
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn accept_loop(server: Rc<Server>, listener: UnixListener, reloader: Reloader) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::task::spawn_local(handle(Rc::clone(&server), stream, reloader.clone()));
            }
            Err(e) => {
                warn!(error = %e, "control accept failed");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn handle(server: Rc<Server>, mut stream: UnixStream, reloader: Reloader) {
    let mut buf = [0u8; MAX_REQUEST];
    let mut len = 0;
    let read = timeout(REQUEST_TIMEOUT, async {
        while len < buf.len() && !buf[..len].contains(&b'\n') {
            let n = stream.read(&mut buf[len..]).await?;
            if n == 0 {
                break;
            }
            len += n;
        }
        io::Result::Ok(())
    })
    .await;
    if !matches!(read, Ok(Ok(()))) {
        return;
    }
    let command = std::str::from_utf8(&buf[..len]).unwrap_or_default().trim();
    let (verb, arg) = command.split_once(' ').unwrap_or((command, ""));
    let reply = match (verb, arg.trim()) {
        ("status", "") => format!("ok\n{}", status(&server)),
        ("conns", "") => format!("ok\n{}", server.conns.list()),
        ("close", id) => match id.parse() {
            Ok(id) if server.conns.close(id) => "ok\n".to_owned(),
            _ => format!("error: no connection {id:?}\n"),
        },
        ("reload", "") => match reloader.reload_from_disk().await {
            Ok(()) => "ok\n".to_owned(),
            Err(e) => format!("error: {e}\n"),
        },
        _ => {
            format!("error: unknown command {command:?}; use status, reload, conns or close <id>\n")
        }
    };
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Counters since start and the configuration in force, one item per line.
fn status(server: &Server) -> String {
    let live = server.live();
    let stats = &server.stats;
    let mut out = String::new();
    let _ = writeln!(out, "version {}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "uptime {}s", server.started.elapsed().as_secs());
    let listen: Vec<String> = live.config.listen.iter().map(ToString::to_string).collect();
    let _ = writeln!(out, "listen {}", listen.join(" "));
    let _ = writeln!(
        out,
        "tcp open={} accepted={} rejected: {}",
        stats.tcp_open.get(),
        stats.tcp_accepted.get(),
        stats.tcp_rejected.totals()
    );
    let _ = writeln!(
        out,
        "udp sessions={} rejected: {}",
        stats.udp_sessions.get(),
        stats.udp_rejected.totals()
    );
    let _ = writeln!(
        out,
        "bytes up={} down={}",
        stats.bytes_up.get(),
        stats.bytes_down.get()
    );
    let _ = writeln!(out, "salts {}", server.salts.borrow().len());
    let dns: Vec<String> = live
        .resolver
        .servers()
        .iter()
        .map(ToString::to_string)
        .collect();
    let _ = writeln!(out, "dns {}", dns.join(" "));
    let router = live.router();
    for (tag, set) in live.config.route.tags.iter().zip(router.rule_sets()) {
        let _ = writeln!(out, "rule-set {tag} rules={}", set.len());
    }
    out
}

/// Sends one command to a running server; returns the reply after `ok`.
///
/// # Errors
/// The server cannot be reached, or it answered with an error.
pub fn request(socket: &Path, command: &str) -> Result<String, String> {
    let failed = |e: io::Error| format!("{}: {e}", socket.display());
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(failed)?;
    stream
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .map_err(failed)?;
    stream
        .set_write_timeout(Some(REQUEST_TIMEOUT))
        .map_err(failed)?;
    stream
        .write_all(format!("{command}\n").as_bytes())
        .map_err(failed)?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).map_err(failed)?;
    match reply.strip_prefix("ok\n") {
        Some(body) => Ok(body.to_owned()),
        None if reply.is_empty() => Err("no reply from the server".to_owned()),
        None => Err(reply
            .strip_prefix("error: ")
            .unwrap_or(&reply)
            .trim_end()
            .to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ssp-test-control-unit-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn bind_refuses_a_path_that_is_not_a_socket() {
        let dir = scratch("file");
        let path = dir.join("control.sock");
        std::fs::write(&path, "keep").unwrap();
        let err = bind(&path).unwrap_err();
        assert!(err.to_string().contains("not a socket"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bind_replaces_a_socket_nobody_serves_and_refuses_a_served_one() {
        let dir = scratch("stale");
        let path = dir.join("control.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let err = bind(&path).unwrap_err();
        assert!(err.to_string().contains("another process"), "{err}");
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_closed_connection_without_reply_is_an_error() {
        let dir = scratch("silent");
        let path = dir.join("control.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // Reads the command, then closes without answering.
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            std::io::BufRead::read_line(&mut std::io::BufReader::new(stream), &mut line).unwrap();
        });
        assert_eq!(
            request(&path, "status"),
            Err("no reply from the server".to_owned())
        );
        server.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
