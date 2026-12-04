//! Logging to stderr, with a level that reloads can change.

use std::sync::OnceLock;

use tracing::level_filters::LevelFilter;
use tracing_subscriber::{
    Registry, layer::SubscriberExt as _, reload, util::SubscriberInitExt as _,
};

use crate::config::LogLevel;

static LEVEL: OnceLock<reload::Handle<LevelFilter, Registry>> = OnceLock::new();

fn filter(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Error => LevelFilter::ERROR,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Trace => LevelFilter::TRACE,
    }
}

/// Installs the global subscriber. Under journald lines carry no timestamp
/// (journald adds its own) and no colour.
pub fn init(level: LogLevel) {
    let (layer, handle) = reload::Layer::new(filter(level));
    let format = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_writer(std::io::stderr);
    let registry = tracing_subscriber::registry().with(layer);
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        registry.with(format.without_time().with_ansi(false)).init();
    } else {
        registry.with(format).init();
    }
    let _ = LEVEL.set(handle);
}

/// Changes the level; does nothing when [`init`] was not called.
pub(crate) fn set_level(level: LogLevel) {
    if let Some(handle) = LEVEL.get() {
        let _ = handle.reload(filter(level));
    }
}
