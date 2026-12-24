//! Random numbers from the system.

use std::io;

use ring::rand::{SecureRandom as _, SystemRandom};
use ss2022::{Method, Salt};

/// Fills `buf`.
///
/// # Errors
/// The system has none to give.
pub fn fill(buf: &mut [u8]) -> io::Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| io::Error::other("system random number generator failed"))
}

/// A salt of the length `method` takes.
///
/// # Errors
/// As for [`fill`].
pub fn salt(method: Method) -> io::Result<Salt> {
    let mut bytes = [0u8; 32];
    let bytes = &mut bytes[..method.salt_len()];
    fill(bytes)?;
    Ok(Salt::new(bytes))
}

/// A number, as for a session ID.
///
/// # Errors
/// As for [`fill`].
pub fn number() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    fill(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}
