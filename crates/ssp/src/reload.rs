//! Handing new configurations to a running server.

use tokio::sync::{mpsc, oneshot};

use crate::config::Config;

type Reply = oneshot::Sender<Result<(), String>>;

#[derive(Debug)]
pub(crate) enum Request {
    /// Apply this configuration.
    Apply(Box<Config>, Reply),
    /// Load the file the running configuration came from, and apply it.
    Load(Reply),
}

/// Hands new configurations to a running server.
#[derive(Debug, Clone)]
pub struct Reloader(mpsc::UnboundedSender<Request>);

/// The serving end of a [`Reloader`].
#[derive(Debug)]
pub struct Reloads {
    rx: mpsc::UnboundedReceiver<Request>,
    /// For the control socket's own [`Reloader`].
    tx: mpsc::UnboundedSender<Request>,
}

/// A connected [`Reloader`] and [`Reloads`].
#[must_use]
pub fn reloader() -> (Reloader, Reloads) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Reloader(tx.clone()), Reloads { rx, tx })
}

impl Reloads {
    /// Another [`Reloader`] for this end.
    pub(crate) fn reloader(&self) -> Reloader {
        Reloader(self.tx.clone())
    }

    /// The next request; never `None`, since `self` can send too.
    pub(crate) async fn recv(&mut self) -> Option<Request> {
        self.rx.recv().await
    }
}

impl Reloader {
    /// Switches the running server to `config`: all of it, or on error none
    /// of it. Open connections and UDP sessions carry on.
    ///
    /// # Errors
    /// A new listen address could not be bound, no DNS server is known, or
    /// the server is not running.
    pub async fn reload(&self, config: Config) -> Result<(), String> {
        self.send(|reply| Request::Apply(Box::new(config), reply))
            .await
    }

    /// Reads the configuration file again and applies it, as SIGHUP does.
    ///
    /// # Errors
    /// The file is invalid, or as for [`Reloader::reload`].
    pub async fn reload_from_disk(&self) -> Result<(), String> {
        self.send(Request::Load).await
    }

    async fn send(&self, request: impl FnOnce(Reply) -> Request) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let stopped = || "server is not running".to_owned();
        self.0.send(request(tx)).map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }
}
