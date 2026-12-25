//! What a test logs.

use std::{
    io,
    sync::{Arc, LazyLock, Mutex},
};

use tracing::{
    Dispatch, Level,
    level_filters::LevelFilter,
    subscriber::{DefaultGuard, set_default},
};
use tracing_subscriber::fmt::MakeWriter;

/// The log of one test, without times.
#[derive(Clone, Default)]
pub(crate) struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// Logs this thread's events up to `level` into what it returns, until
    /// the guard goes.
    pub(crate) fn start(level: Level) -> (Self, DefaultGuard) {
        // tracing caches for the whole process whether an event is wanted.
        // While one subscriber is all there is, it asks the thread that gets
        // to the event first, maybe another test's, which wants none; with a
        // second one it asks every subscriber. This one keeps the level at off,
        // so that no event gets as far as asking while it is the only one.
        static SECOND: LazyLock<Dispatch> = LazyLock::new(|| {
            let off = tracing_subscriber::fmt().with_max_level(LevelFilter::OFF);
            Dispatch::new(off.finish())
        });
        LazyLock::force(&SECOND);
        let captured = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .without_time()
            .with_writer(captured.clone())
            .finish();
        (captured, set_default(subscriber))
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The lines that contain `part`.
    pub(crate) fn lines(&self, part: &str) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(part))
            .map(str::to_owned)
            .collect()
    }
}

impl io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Captured {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}
