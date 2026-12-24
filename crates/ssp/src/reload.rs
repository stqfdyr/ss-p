//! Asking a running server to read its configuration file again.

use tokio::sync::{mpsc, oneshot};

/// Where the outcome of a reload goes.
pub(crate) type Reply = oneshot::Sender<Result<(), String>>;

/// Asks a running server to reload.
#[derive(Debug, Clone)]
pub struct Reloader(mpsc::UnboundedSender<Reply>);

/// The serving end of a [`Reloader`].
#[derive(Debug)]
pub struct Reloads {
    rx: mpsc::UnboundedReceiver<Reply>,
    /// For the control socket's own [`Reloader`].
    tx: mpsc::UnboundedSender<Reply>,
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
    pub(crate) async fn recv(&mut self) -> Option<Reply> {
        self.rx.recv().await
    }
}

impl Reloader {
    /// Has the server read the file its configuration came from and switch
    /// to it: all of it, or on error none of it. Open connections and UDP
    /// sessions carry on.
    ///
    /// # Errors
    /// The file is invalid, a new listen address could not be bound, no DNS
    /// server is known, or the server is not running.
    pub async fn reload(&self) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let stopped = || "server is not running".to_owned();
        self.0.send(tx).map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())?
    }
}
