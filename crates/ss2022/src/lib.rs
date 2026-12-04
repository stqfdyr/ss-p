//! Shadowsocks 2022 (SIP022) protocol core.
//!
//! Sans-IO: this crate never touches sockets or clocks. Callers feed bytes and
//! the current time in, and get decoded frames and bytes to send out.
#![forbid(unsafe_code)]
