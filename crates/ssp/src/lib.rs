//! Shadowsocks 2022 server: the runtime around the `ss2022` protocol core.
#![forbid(unsafe_code)]

#[cfg(test)]
mod captured;
pub mod client;
pub mod config;
mod conns;
mod control;
mod dial;
mod dns;
mod in_order;
pub mod keys;
pub mod logging;
pub mod mask;
mod notify;
mod outbound;
pub mod proto;
pub mod random;
mod reload;
#[cfg(test)]
mod scratch;
mod server;
mod state;
mod stats;
mod target;
mod task;
mod tcp;
pub mod time;
mod udp;

pub use dns::check_nameservers;
pub use outbound::is_forbidden;
pub use reload::{ReloadError, Reloader, Reloads, reloader};
pub use server::Listeners;
pub use stats::STATS_INTERVAL;
