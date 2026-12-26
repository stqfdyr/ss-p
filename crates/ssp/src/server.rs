//! The top-level task: binding and serving the listeners, reloading, and
//! shutting down.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::pin,
    rc::{Rc, Weak},
    sync::Arc,
    time::Duration,
};

use ssp_dns::Nameserver;
use tokio::{
    net::{TcpListener, UdpSocket, UnixListener},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};
use tracing::{error, info, warn};

use crate::{
    config::{self, Config},
    control::{self, Control, Socket, SocketFile},
    dns::{self, Resolver},
    logging, notify,
    reload::{MAX_HANGING, RELOAD_TIMEOUT, ReloadError, Reloads},
    state::{Live, State},
    task::AbortOnDrop,
    tcp, udp,
};

/// How long shutdown waits for open TCP connections to finish.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Makes room for as many descriptors as the system allows, and returns the
/// limit.
fn raise_open_files_limit() -> usize {
    if let Err(e) = ssp_net::raise_open_files_limit() {
        warn!(error = %e, "raising the limit on open files");
    }
    let limit = ssp_net::open_files_limit().ok();
    limit
        .and_then(|limit| usize::try_from(limit).ok())
        .unwrap_or(usize::MAX)
}

/// How many descriptors `config` takes at its `[limits]`: two per TCP connection,
/// its client's and its destination's, one per UDP session, the listeners', and
/// the rest.
fn files_needed(config: &Config) -> usize {
    let limits = &config.limits;
    let (sockets, sessions) = if config.udp.enabled {
        (2, limits.max_udp_sessions)
    } else {
        (1, 0)
    };
    let listeners = sockets * config.listen.len() + usize::from(config.control.is_some());
    limits
        .max_connections
        .saturating_mul(2)
        .saturating_add(sessions)
        .saturating_add(listeners + tcp::UNCOUNTED_FILES)
}

/// Descriptors open now, by the server itself if none came in yet.
fn own_files() -> usize {
    // Less the one that lists them.
    std::fs::read_dir("/proc/self/fd").map_or(0, |files| files.count().saturating_sub(1))
}

/// Sockets bound for every configured address, before serving starts.
#[derive(Debug)]
pub struct Listeners {
    bound: Vec<Bound>,
    control: Option<(SocketFile, std::os::unix::net::UnixListener)>,
    /// The limit on open files.
    limit: usize,
}

#[derive(Debug)]
struct Bound {
    /// As configured, which reloads compare against.
    addr: SocketAddr,
    tcp: std::net::TcpListener,
    udp: Option<std::net::UdpSocket>,
}

fn bind_tcp(addr: SocketAddr, fast_open: u32) -> io::Result<std::net::TcpListener> {
    ssp_net::tcp_listener(addr, fast_open)
        .map_err(|e| io::Error::new(e.kind(), format!("tcp {addr}: {e}")))
}

fn bind_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    ssp_net::udp_listener(addr).map_err(|e| io::Error::new(e.kind(), format!("udp {addr}: {e}")))
}

impl Listeners {
    /// Binds TCP, and UDP when enabled, on every listen address, after raising
    /// the limit on open files: there may be more of them than it allows.
    ///
    /// # Errors
    /// Any bind failed.
    pub fn bind(config: &Config) -> io::Result<Self> {
        let limit = raise_open_files_limit();
        let bound = config
            .listen
            .iter()
            .map(|&addr| {
                Ok(Bound {
                    addr,
                    tcp: bind_tcp(addr, config.tcp.fast_open)?,
                    udp: config.udp.enabled.then(|| bind_udp(addr)).transpose()?,
                })
            })
            .collect::<io::Result<_>>()?;
        let control = config.control.as_deref().map(control::bind).transpose()?;
        Ok(Self {
            bound,
            control,
            limit,
        })
    }

    /// Bound TCP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn tcp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.bound.iter().map(|b| b.tcp.local_addr()).collect()
    }

    /// Bound UDP addresses, with ports resolved.
    ///
    /// # Errors
    /// getsockname failed.
    pub fn udp_addrs(&self) -> io::Result<Vec<SocketAddr>> {
        self.bound
            .iter()
            .filter_map(|b| b.udp.as_ref().map(std::net::UdpSocket::local_addr))
            .collect()
    }

    /// Serves until `shutdown` resolves, applying configurations that arrive
    /// on `reloads`, then waits briefly for open connections. `config` must
    /// be the one these listeners were bound for. Must run inside a
    /// `tokio::task::LocalSet`.
    ///
    /// # Errors
    /// No DNS server is known, or registering a socket with the runtime failed.
    pub async fn serve(
        self,
        config: Config,
        reloads: Reloads,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let own_files = own_files();
        let servers = dns::servers(&config.dns)?;
        let tcp = relay_for(config, servers);
        let state = Rc::clone(&tcp.state);
        let live = state.live();
        let control = Control::new(Rc::clone(&state), Rc::clone(&tcp), reloads.reloader());
        let mut running = Running {
            tcp: Rc::clone(&tcp),
            udp: Rc::new(udp::Relay::new(Rc::clone(&state), tcp)),
            control: Rc::new(control),
            state: Rc::clone(&state),
            slots: Vec::new(),
            socket: None,
            limit: self.limit,
            checked: None,
            hanging: Arc::default(),
            own_files: 0,
        };
        for bound in self.bound {
            let tcp = Rc::new(TcpListener::from_std(bound.tcp)?);
            let udp = bound.udp.map(UdpSocket::from_std).transpose()?;
            running.open(bound.addr, tcp);
            if let Some(udp) = udp {
                running.open_udp(bound.addr, Rc::new(udp));
            }
        }
        if let Some((file, listener)) = self.control {
            running.open_socket(file, UnixListener::from_std(listener)?);
        }
        running.own_files = own_files.saturating_sub(running.listeners());
        running.share_out_files();
        running.check_open_files_limit();
        let _stats = AbortOnDrop(tokio::task::spawn_local(async move {
            state.stats.log_lines().await;
        }));
        let _sweeper = AbortOnDrop(tokio::task::spawn_local(udp::sweep(Rc::clone(
            &running.udp,
        ))));
        info!(
            listen = ?live.config.listen,
            method = %live.config.psk.method(),
            udp = live.config.udp.enabled,
            dns = ?live.resolver.servers(),
            "serving"
        );
        drop(live);
        notify::ready();

        running.apply_reloads(reloads, shutdown).await;
        notify::stopping();
        running.stop().await;
        Ok(())
    }
}

/// One listen address with its serving tasks.
struct Slot {
    addr: SocketAddr,
    tcp: Rc<TcpListener>,
    _accept: AbortOnDrop,
    udp: Option<AbortOnDrop>,
}

/// A serving server: what its listeners share, and the listeners.
struct Running {
    state: Rc<State>,
    tcp: Rc<tcp::Relay>,
    udp: Rc<udp::Relay>,
    control: Rc<Control>,
    slots: Vec<Slot>,
    socket: Option<Socket>,
    /// The limit on open files, as last read.
    limit: usize,
    /// The limit, and what the configuration took, when last compared.
    checked: Option<(usize, usize)>,
    /// Held by each thread that reads or binds a file for a reload, one given
    /// up on included.
    hanging: Arc<()>,
    /// Descriptors the server holds besides its listeners.
    own_files: usize,
}

impl Running {
    /// How many sockets are listening, the control socket included.
    fn listeners(&self) -> usize {
        let of_slots = self.slots.iter().map(|s| 1 + usize::from(s.udp.is_some()));
        of_slots.sum::<usize>() + usize::from(self.socket.is_some())
    }

    fn open(&mut self, addr: SocketAddr, tcp: Rc<TcpListener>) {
        let accept =
            tokio::task::spawn_local(tcp::accept_loop(Rc::clone(&self.tcp), Rc::clone(&tcp)));
        self.slots.push(Slot {
            addr,
            tcp,
            _accept: AbortOnDrop(accept),
            udp: None,
        });
    }

    fn open_udp(&mut self, addr: SocketAddr, socket: Rc<UdpSocket>) {
        let task = tokio::task::spawn_local(udp::serve(Rc::clone(&self.udp), socket));
        if let Some(slot) = self.slots.iter_mut().find(|s| s.addr == addr) {
            slot.udp = Some(AbortOnDrop(task));
        }
    }

    fn open_socket(&mut self, file: SocketFile, listener: UnixListener) {
        self.socket = Some(Socket::serve(&self.control, file, listener));
    }

    /// Reloads whenever asked to, until `shutdown` resolves.
    async fn apply_reloads(&mut self, mut reloads: Reloads, shutdown: impl Future<Output = ()>) {
        let mut shutdown = pin!(shutdown);
        loop {
            let reply = tokio::select! {
                () = &mut shutdown => return,
                Some(reply) = reloads.recv() => reply,
            };
            notify::reloading();
            // Reading the file can hang, on a dead network mount for one.
            let result = tokio::select! {
                () = &mut shutdown => return,
                result = self.reload() => result,
            };
            if let Err(e) = &result {
                error!(error = %e, "reload failed, keeping the running configuration");
            }
            self.check_open_files_limit();
            self.control.reloaded(&result);
            notify::ready();
            let _ = reply.send(result);
        }
    }

    /// Warns where the limit on open files is less than the configuration takes,
    /// once until either changes.
    fn check_open_files_limit(&mut self) {
        let (limit, needed) = (self.limit, files_needed(&self.state.live().config));
        let known = self.checked.replace((limit, needed)) == Some((limit, needed));
        if limit < needed && !known {
            warn!(
                limit,
                needed, "the limit on open files is too low for the configured [limits]"
            );
        }
    }

    /// Reads the limit on open files again, which someone may have changed.
    /// Whatever becomes of the reload, connections make way for a lower one:
    /// without a descriptor the file cannot even be read.
    async fn update_open_files_limit(&mut self) {
        let limit = raise_open_files_limit();
        if limit == self.limit {
            return;
        }
        self.limit = limit;
        self.share_out_files();
        // A turn runs many tasks, so this many are enough for those evicted here;
        // waiting for all that others evict meanwhile might never end.
        let stats = &self.state.stats;
        for _ in 0..stats.tcp_open.get() + stats.udp_sessions.get() {
            if self.tcp.leaving() == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    }

    /// Leaves connections and UDP sessions the descriptors that the server does
    /// not hold itself.
    fn share_out_files(&self) {
        let own = self.own_files + self.listeners();
        self.tcp.open_files.set(self.limit.saturating_sub(own));
        self.tcp.spare_files(0);
    }

    /// Loads the file the running configuration came from, off the runtime
    /// thread, and applies it. Everything that can fail or hang happens before
    /// anything changes: the file, DNS servers, binding new addresses and the control
    /// socket, and last `fast_open` on the open listeners, set back when one
    /// refuses it. Closing a listen address leaves its accepted TCP connections
    /// open; its UDP sessions end.
    async fn reload(&mut self) -> Result<(), ReloadError> {
        let path = self
            .state
            .live()
            .config
            .source
            .clone()
            .ok_or(ReloadError::NoFile)?;
        self.update_open_files_limit().await;
        if Arc::strong_count(&self.hanging) > MAX_HANGING {
            return Err(ReloadError::Hanging);
        }
        let prepared = timeout(RELOAD_TIMEOUT, async {
            let config = self.off_thread(move || Config::load(&path)).await??;
            Ok::<_, ReloadError>(self.prepare(config).await?)
        });
        let ready = prepared.await.map_err(|_| ReloadError::TimedOut)??;
        self.commit(ready);
        Ok(())
    }

    /// Runs `f`, which may hang, off the runtime thread.
    fn off_thread<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> JoinHandle<T> {
        let hanging = Arc::clone(&self.hanging);
        tokio::task::spawn_blocking(move || {
            let result = f();
            drop(hanging);
            result
        })
    }

    async fn prepare(&self, config: Config) -> io::Result<Prepared> {
        let servers = dns::servers(&config.dns)?;
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for &addr in &config.listen {
            let slot = self.slots.iter().find(|s| s.addr == addr);
            if slot.is_none() {
                self.refuse_clash(addr, &config.listen)?;
                let listener = bind_tcp(addr, config.tcp.fast_open)?;
                tcp.push((addr, Rc::new(TcpListener::from_std(listener)?)));
            }
            if config.udp.enabled && slot.is_none_or(|s| s.udp.is_none()) {
                udp.push((addr, Rc::new(UdpSocket::from_std(bind_udp(addr)?)?)));
            }
        }
        let control = match &config.control {
            None => ControlChange::Close,
            Some(path) if self.socket.as_ref().is_some_and(|s| s.file.is_at(path)) => {
                ControlChange::Keep(path.clone())
            }
            Some(path) => {
                let path = path.clone();
                // Off the runtime thread too: it may wait for a lock.
                let (file, listener) = self.off_thread(move || control::bind(&path)).await??;
                ControlChange::Open(file, UnixListener::from_std(listener)?)
            }
        };
        // Last: it changes what is in use, and nothing after it can fail.
        self.set_fast_open(&config)?;
        Ok(Prepared {
            config,
            servers,
            tcp,
            udp,
            control,
        })
    }

    /// Sets the Fast Open queue of the open listeners that stay open: of all of
    /// them, or on an error of none.
    fn set_fast_open(&self, config: &Config) -> io::Result<()> {
        let (old, new) = (self.state.live().config.tcp.fast_open, config.tcp.fast_open);
        if new == old {
            return Ok(());
        }
        let staying = self
            .slots
            .iter()
            .filter(|s| config.listen.contains(&s.addr));
        let (addrs, listeners): (Vec<_>, Vec<_>) = staying.map(|s| (s.addr, &*s.tcp)).unzip();
        ssp_net::change_fast_open(&listeners, old, new)
            .map_err(|(at, e)| io::Error::new(e.kind(), format!("fast_open on {}: {e}", addrs[at])))
    }

    /// Refuses a new address that clashes with one this reload closes, which
    /// is still open while the new one binds.
    fn refuse_clash(&self, addr: SocketAddr, listen: &[SocketAddr]) -> io::Result<()> {
        let mut closing = self
            .slots
            .iter()
            .map(|s| s.addr)
            .filter(|old| !listen.contains(old));
        let Some(old) = closing.find(|&old| config::clash(old, addr).is_some()) else {
            return Ok(());
        };
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!(
                "listen {addr} clashes with {old}, which stays open until the reload succeeds: \
                 remove {old} in one reload and add {addr} in the next, or restart"
            ),
        ))
    }

    fn commit(&mut self, ready: Prepared) {
        let Prepared {
            config,
            servers,
            tcp,
            udp,
            control,
        } = ready;
        // First, so the lines below come out as the new settings say. Also
        // undoes a level set through the control socket.
        self.control.set_log_level(config.log.level);
        logging::apply(&config.log);

        let old = self.state.live();
        let resolver = if old.config.dns == config.dns && *old.resolver.servers() == *servers {
            Rc::clone(&old.resolver)
        } else {
            let tcp = Rc::downgrade(&self.tcp);
            Rc::new(Resolver::new(&config.dns, servers, tcp))
        };
        if old.config.psk.as_bytes() != config.psk.as_bytes() {
            info!("psk changed: clients still on the old key are refused");
        }
        drop(old);
        let live = Rc::new(Live::new(config, resolver));
        self.state.replace(Rc::clone(&live));

        let listen = &live.config.listen;
        self.slots.retain(|s| listen.contains(&s.addr));
        if !live.config.udp.enabled {
            for slot in &mut self.slots {
                slot.udp = None;
            }
        }
        for (addr, listener) in tcp {
            self.open(addr, listener);
        }
        for (addr, socket) in udp {
            self.open_udp(addr, socket);
        }
        match control {
            ControlChange::Open(file, listener) => self.open_socket(file, listener),
            ControlChange::Close => self.socket = None,
            ControlChange::Keep(path) => {
                if let Some(socket) = &mut self.socket {
                    socket.file.respell(path);
                }
            }
        }
        self.share_out_files();
        info!(
            listen = ?live.config.listen,
            udp = live.config.udp.enabled,
            dns = ?live.resolver.servers(),
            "configuration reloaded"
        );
    }

    /// Closes the listeners and the control socket, then waits up to
    /// `SHUTDOWN_GRACE` for open connections.
    async fn stop(self) {
        // Before the listeners close, so the sessions' records say why.
        self.udp.stop();
        drop((self.slots, self.socket));
        self.tcp.stop();
        let open = &self.state.stats.tcp_open;
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while open.get() > 0 && Instant::now() < deadline {
            sleep(Duration::from_millis(50)).await;
        }
        if open.get() > 0 {
            warn!(
                connections = open.get(),
                "stopping with connections still open"
            );
        }
        // What the next `stats` line would have said.
        self.state.stats.log_line();
    }
}

/// The TCP side of a server that runs `config`, with the state all sides share.
/// Its resolver, which may need a connection to make way, refers back to it.
fn relay_for(config: Config, servers: Vec<Nameserver>) -> Rc<tcp::Relay> {
    Rc::new_cyclic(|relay| {
        let resolver = Rc::new(Resolver::new(&config.dns, servers, Weak::clone(relay)));
        let live = Rc::new(Live::new(config, resolver));
        tcp::Relay::new(Rc::new(State::new(live)))
    })
}

/// What a reload needs, gathered before anything changes.
struct Prepared {
    config: Config,
    servers: Vec<Nameserver>,
    /// Listeners for new addresses.
    tcp: Vec<(SocketAddr, Rc<TcpListener>)>,
    udp: Vec<(SocketAddr, Rc<UdpSocket>)>,
    control: ControlChange,
}

enum ControlChange {
    Keep(PathBuf),
    Close,
    Open(SocketFile, UnixListener),
}

#[cfg(test)]
mod tests {
    use std::{os::fd::OwnedFd, path::Path};

    use super::*;
    use crate::{reload, scratch::Scratch};

    /// Writes a configuration with this `fast_open` to `file`.
    fn configure(file: &Path, fast_open: u32) {
        let text = format!(
            "listen = [\"127.0.0.1:8388\"]\nmethod = \"2022-blake3-aes-128-gcm\"\n\
             psk = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n[dns]\nservers = [\"127.0.0.1:9\"]\n\
             [udp]\nenabled = false\n[tcp]\nfast_open = {fast_open}\n"
        );
        std::fs::write(file, text).unwrap();
    }

    #[test]
    fn descriptors_are_needed_for_listeners_connections_and_sessions() {
        let needed = |udp: bool| {
            let text = format!(
                "listen = [\"127.0.0.1:1\", \"127.0.0.1:2\", \"127.0.0.1:3\"]\n\
                 method = \"2022-blake3-aes-128-gcm\"\npsk = \"MDEyMzQ1Njc4OWFiY2RlZg==\"\n\
                 [control]\nsocket = \"/run/ssp.sock\"\n[udp]\nenabled = {udp}\n\
                 [limits]\nmax_connections = 10\nmax_udp_sessions = 100\n"
            );
            files_needed(&Config::parse(&text, Path::new("/")).unwrap()) - tcp::UNCOUNTED_FILES
        };
        assert_eq!(needed(false), 20 + 3 + 1);
        assert_eq!(needed(true), 20 + 100 + 6 + 1);
    }

    /// The second listener is a Unix socket, which refuses the option.
    #[test]
    fn a_reload_that_cannot_set_fast_open_changes_nothing() {
        let dir = Scratch::new("fast-open");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let file = dir.join("config.toml");
            configure(&file, 16);
            let config = Config::load(&file).unwrap();
            let addr = config.listen[0];
            let servers = dns::servers(&config.dns).unwrap();
            let tcp = relay_for(config, servers);
            let state = Rc::clone(&tcp.state);
            let (reloader, _reloads) = reload::reloader();
            let unix = std::os::unix::net::UnixListener::bind(dir.join("listener")).unwrap();
            unix.set_nonblocking(true).unwrap();
            let slot = |listener| Slot {
                addr,
                tcp: Rc::new(TcpListener::from_std(listener).unwrap()),
                _accept: AbortOnDrop(tokio::task::spawn_local(async {})),
                udp: None,
            };
            let slots = vec![
                slot(bind_tcp("127.0.0.1:0".parse().unwrap(), 16).unwrap()),
                slot(std::net::TcpListener::from(OwnedFd::from(unix))),
            ];
            let control = Control::new(Rc::clone(&state), Rc::clone(&tcp), reloader);
            let mut running = Running {
                tcp: Rc::clone(&tcp),
                udp: Rc::new(udp::Relay::new(Rc::clone(&state), tcp)),
                control: Rc::new(control),
                state,
                slots,
                socket: None,
                limit: usize::MAX,
                checked: None,
                hanging: Arc::default(),
                own_files: 0,
            };
            // The same as before: nothing to set.
            running.reload().await.unwrap();
            configure(&file, 8);
            // Nor is the new control socket left behind.
            let control = "[control]\nsocket = \"control.sock\"\n";
            let text = std::fs::read_to_string(&file).unwrap() + control;
            std::fs::write(&file, text).unwrap();
            let e = running.reload().await.unwrap_err();
            assert!(e.to_string().contains("fast_open on 127.0.0.1:8388"), "{e}");
            assert_eq!(running.state.live().config.tcp.fast_open, 16);
            assert!(!dir.join("control.sock").exists());
        });
    }
}
