//! Shadowsocks 2022 server: the runtime around the `ss2022` protocol core.
#![forbid(unsafe_code)]

pub mod config;
mod dial;
mod dns;
pub mod fetch;
mod route;
mod server;
mod stats;
mod target;
mod tcp;
mod udp;

pub use server::Listeners;
