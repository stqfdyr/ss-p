//! Shadowsocks 2022 (SIP022) protocol core.
//!
//! Sans-IO: this crate never touches sockets, clocks or the system RNG. Callers
//! pass the current Unix time and any random bytes (salts, session IDs) in, and
//! all encryption and decryption happens in place in caller-owned buffers.
//!
//! Only the required methods `2022-blake3-aes-128-gcm` and
//! `2022-blake3-aes-256-gcm` are implemented.
#![forbid(unsafe_code)]

pub mod addr;
pub mod client;
mod crypto;
mod error;
mod key;
pub mod replay;
pub mod tcp;
pub mod udp;

pub use addr::Address;
pub use crypto::leaving_no_copies;
pub use error::ProtocolError;
pub use key::{Method, Psk, PskError, Salt};

/// AEAD authentication tag length, identical for both methods.
pub const TAG_LEN: usize = 16;

/// Maximum accepted difference between a message timestamp and local time
/// (SIP022 3.1.3, 3.2.3).
pub const MAX_TIME_DIFF: u64 = 30;

/// Maximum padding length in a TCP request header (SIP022 3.1.3).
pub const MAX_PADDING_LEN: u16 = 900;

pub(crate) const HEADER_TYPE_CLIENT: u8 = 0;
pub(crate) const HEADER_TYPE_SERVER: u8 = 1;

/// Rejects timestamps more than [`MAX_TIME_DIFF`] seconds away from `now`.
pub(crate) fn check_timestamp(timestamp: u64, now: u64) -> Result<(), ProtocolError> {
    if timestamp.abs_diff(now) > MAX_TIME_DIFF {
        // Saturating: the difference only feeds diagnostics.
        let diff = i64::try_from(i128::from(timestamp) - i128::from(now)).unwrap_or(i64::MAX);
        return Err(ProtocolError::Timestamp(diff));
    }
    Ok(())
}

/// Reads a big-endian u64 from the first eight bytes; callers have checked
/// that there are eight.
pub(crate) fn read_u64(bytes: &[u8]) -> u64 {
    let mut be = [0u8; 8];
    be.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(be)
}
