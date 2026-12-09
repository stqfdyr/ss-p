use std::{
    fmt,
    hash::{Hash, Hasher},
};

use base64::Engine as _;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// A SIP022 method. Key length equals salt length for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Aes128Gcm,
    Aes256Gcm,
}

impl Method {
    /// Every method, in the order names are listed to users.
    pub const ALL: [Self; 2] = [Self::Aes128Gcm, Self::Aes256Gcm];

    /// Name as used in configuration and by clients.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Aes256Gcm => "2022-blake3-aes-256-gcm",
        }
    }

    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PskError {
    #[error("PSK is not valid base64")]
    Base64,
    #[error("{method} needs a {expected}-byte PSK, got {actual} bytes")]
    Length {
        method: Method,
        expected: usize,
        actual: usize,
    },
}

/// Pre-shared key (SIP022 2.1). Wiped on drop; `Debug` never shows it.
#[derive(Clone)]
pub struct Psk {
    method: Method,
    bytes: Zeroizing<[u8; 32]>,
}

impl ZeroizeOnDrop for Psk {}

impl Psk {
    /// # Errors
    /// The key length does not match the method.
    pub fn new(method: Method, key: &[u8]) -> Result<Self, PskError> {
        if key.len() != method.key_len() {
            return Err(PskError::Length {
                method,
                expected: method.key_len(),
                actual: key.len(),
            });
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes[..key.len()].copy_from_slice(key);
        Ok(Self { method, bytes })
    }

    /// # Errors
    /// Not standard base64 with padding, or the wrong length for the method.
    pub fn from_base64(method: Method, encoded: &str) -> Result<Self, PskError> {
        // Decode into a buffer that is already wrapped: `decode` would drop its
        // partly written output unwiped when the input is malformed.
        let mut decoded = Zeroizing::new(Vec::new());
        base64::engine::general_purpose::STANDARD
            .decode_vec(encoded.trim(), &mut decoded)
            .map_err(|_| PskError::Base64)?;
        Self::new(method, &decoded)
    }

    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.method.key_len()]
    }
}

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Psk")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// A stream salt: 16 or 32 random bytes, matching the method's key length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Salt {
    bytes: [u8; 32],
    len: u8,
}

impl Hash for Salt {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Hash only the active salt bytes rather than trailing zero padding.
        state.write(self.as_bytes());
    }
}

impl Salt {
    /// # Panics
    /// `bytes` is not 16 or 32 bytes long; callers size it from [`Method::salt_len`].
    #[must_use]
    pub fn new(bytes: &[u8]) -> Self {
        let len = match bytes.len() {
            16 => 16,
            32 => 32,
            _ => panic!("salt must be 16 or 32 bytes"),
        };
        let mut salt = Self {
            bytes: [0u8; 32],
            len,
        };
        salt.bytes[..bytes.len()].copy_from_slice(bytes);
        salt
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl fmt::Debug for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Salt(")?;
        for byte in self.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_round_trip() {
        for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
            assert_eq!(Method::from_name(method.name()), Some(method));
        }
        assert_eq!(Method::from_name("2022-blake3-chacha20-poly1305"), None);
        assert_eq!(Method::from_name("aes-128-gcm"), None);
        assert_eq!(Method::Aes256Gcm.to_string(), "2022-blake3-aes-256-gcm");
    }

    #[test]
    fn salts_keep_their_length() {
        let s16 = Salt::new(&[7; 16]);
        let s32 = Salt::new(&[7; 32]);
        assert_eq!(s16.as_bytes(), &[7; 16]);
        assert_eq!(s32.as_bytes(), &[7; 32]);

        let hash_of = |s: Salt| {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            s.hash(&mut h);
            h.finish()
        };
        assert_eq!(hash_of(s16), hash_of(Salt::new(&[7; 16])));
        assert_eq!(hash_of(s32), hash_of(Salt::new(&[7; 32])));
        assert_ne!(hash_of(s16), hash_of(Salt::new(&[8; 16])));
    }

    #[test]
    #[should_panic(expected = "salt must be 16 or 32 bytes")]
    fn salts_of_other_lengths_are_refused() {
        let _ = Salt::new(&[7; 24]);
    }

    #[test]
    fn psk_length_is_enforced() {
        assert!(Psk::new(Method::Aes128Gcm, &[0; 16]).is_ok());
        assert!(Psk::new(Method::Aes256Gcm, &[0; 32]).is_ok());
        assert_eq!(
            Psk::new(Method::Aes128Gcm, &[0; 32]).unwrap_err(),
            PskError::Length {
                method: Method::Aes128Gcm,
                expected: 16,
                actual: 32
            }
        );
        assert!(Psk::new(Method::Aes256Gcm, &[0; 16]).is_err());
    }

    #[test]
    fn psk_from_base64() {
        let psk = Psk::from_base64(Method::Aes128Gcm, "AAECAwQFBgcICQoLDA0ODw==").unwrap();
        assert_eq!(psk.as_bytes(), (0u8..16).collect::<Vec<_>>());
        assert_eq!(
            Psk::from_base64(Method::Aes128Gcm, "not base64!").unwrap_err(),
            PskError::Base64
        );
    }

    #[test]
    fn psk_bytes_are_wiped_on_drop() {
        // Compile-time guard: fails to build if `bytes` loses its wiping wrapper.
        fn wiped_on_drop<T: ZeroizeOnDrop>(_: &T) {}
        let psk = Psk::new(Method::Aes128Gcm, &[7; 16]).unwrap();
        wiped_on_drop(&psk.bytes);
    }

    #[test]
    fn psk_debug_hides_key() {
        let psk = Psk::new(Method::Aes128Gcm, &[0xab; 16]).unwrap();
        assert_eq!(format!("{psk:?}"), "Psk { method: Aes128Gcm, .. }");
    }

    #[test]
    fn salt_debug_is_hex() {
        let salt = Salt::new(&[0xab; 16]);
        assert_eq!(format!("{salt:?}"), format!("Salt({})", "ab".repeat(16)));
    }
}
