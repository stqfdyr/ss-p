//! Shadowsocks 2022 server: the runtime around the `ss2022` protocol core.
#![forbid(unsafe_code)]

pub mod config;
mod conns;
pub mod control;
mod dial;
mod dns;
pub mod format;
pub mod keys;
pub mod logging;
pub mod notify;
pub mod outbound;
#[cfg(test)]
mod scratch;
mod server;
mod stats;
mod target;
mod tcp;
mod udp;

pub use outbound::is_forbidden;
pub use server::{Listeners, Reloader, Reloads, reloader};
