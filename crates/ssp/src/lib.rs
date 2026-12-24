//! Shadowsocks 2022 server: the runtime around the `ss2022` protocol core.
#![forbid(unsafe_code)]

pub mod client;
pub mod config;
mod conns;
mod control;
mod dial;
mod dns;
pub mod keys;
pub mod logging;
mod notify;
mod outbound;
pub mod proto;
mod reload;
#[cfg(test)]
mod scratch;
mod server;
mod state;
mod stats;
mod target;
mod tcp;
mod udp;

pub use outbound::is_forbidden;
pub use reload::{Reloader, Reloads, reloader};
pub use server::Listeners;
