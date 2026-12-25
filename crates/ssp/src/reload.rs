//! Asking a running server to read its configuration file again.

use std::{io, time::Duration};

use tokio::{
    sync::{mpsc, oneshot},
    task::JoinError,
};

use crate::config::ConfigError;

/// How long a reload may take before anything changes. Reading the file can hang
/// for good, and would keep every later reload waiting.
pub(crate) const RELOAD_TIMEOUT: Duration = Duration::from_secs(10);

/// How many reloads may hang with a thread each, before others are refused.
pub(crate) const MAX_HANGING: usize = 4;

/// Why a reload changed nothing.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error("the running configuration was not loaded from a file")]
    NoFile,
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The task reading the file ended early.
    #[error(transparent)]
    Read(#[from] JoinError),
    /// No DNS server is known, an address or the control socket could not be
    /// bound, or an open listener refused the new `fast_open`.
    #[error(transparent)]
    Prepare(#[from] io::Error),
    #[error("took longer than {} s: is the configuration file on a disk that does not answer?", RELOAD_TIMEOUT.as_secs())]
    TimedOut,
    #[error("{MAX_HANGING} earlier ones still wait for a disk to answer: restart if it never will")]
    Hanging,
    #[error("server is not running")]
    Stopped,
}

/// Where the outcome of a reload goes.
pub(crate) type Reply = oneshot::Sender<Result<(), ReloadError>>;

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
    /// The file is invalid, the server could not switch to it
    /// ([`ReloadError::Prepare`]), or the server is not running.
    pub async fn reload(&self) -> Result<(), ReloadError> {
        let (tx, rx) = oneshot::channel();
        self.0.send(tx).map_err(|_| ReloadError::Stopped)?;
        rx.await.map_err(|_| ReloadError::Stopped)?
    }
}
