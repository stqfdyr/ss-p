//! Thin wrappers over ring's AES-GCM and the `aes` block cipher.

use std::sync::LazyLock;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::Zeroizing;

use crate::{Method, ProtocolError, Psk, TAG_LEN};

const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

/// Ready for the key material: taking in the context costs as much as that.
static SUBKEY_HASHER: LazyLock<blake3::Hasher> =
    LazyLock::new(|| blake3::Hasher::new_derive_key(SESSION_SUBKEY_CONTEXT));

/// `blake3::derive_key(context, psk || salt)`, truncated to the key length
/// (SIP022 2.2). For UDP the salt is the 8-byte session ID.
fn derive_subkey(psk: &Psk, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = SUBKEY_HASHER.clone();
    hasher.update(psk.as_bytes()).update(salt);
    Zeroizing::new(hasher.finalize().into())
}

/// Runs `f`, then overwrites the stack it used: BLAKE3, SHA-256 and the AES key
/// schedules do not wipe their copies of a key there.
pub fn leaving_no_copies<T>(f: impl FnOnce() -> T) -> T {
    // `f` takes up to 7 KiB, and over 16 where it is not optimized. No more
    // than needed: every UDP packet pays for it, forged ones too.
    const LEN: usize = if cfg!(debug_assertions) { 32 } else { 12 } * 1024;
    then_overwriting::<LEN, _>(f)
}

/// Runs `f`, then overwrites `LEN` bytes of the stack from where it began.
fn then_overwriting<const LEN: usize, T>(f: impl FnOnce() -> T) -> T {
    // Not inlined, both have their frames in the same place.
    #[inline(never)]
    fn apart<T>(f: impl FnOnce() -> T) -> T {
        f()
    }
    #[inline(never)]
    fn overwrite<const LEN: usize>() {
        std::hint::black_box(&mut [0u8; LEN]);
    }
    let result = apart(f);
    overwrite::<LEN>();
    result
}

fn aead_key(method: Method, key: &[u8]) -> LessSafeKey {
    let algorithm = match method {
        Method::Aes128Gcm => &AES_128_GCM,
        Method::Aes256Gcm => &AES_256_GCM,
    };
    // The key length always matches the algorithm: both come from `method`.
    LessSafeKey::new(UnboundKey::new(algorithm, key).expect("key length matches the method"))
}

/// A session's own key. Boxed, as in [`Psk`], and overwritten on drop, which
/// ring does not do.
struct Subkey(Box<LessSafeKey>);

impl Subkey {
    fn derive(psk: &Psk, salt: &[u8]) -> Self {
        leaving_no_copies(|| {
            let method = psk.method();
            let derived = derive_subkey(psk, salt);
            Self(Box::new(aead_key(method, &derived[..method.key_len()])))
        })
    }

    fn wipe(&mut self) {
        static ZEROS: LazyLock<LessSafeKey> =
            LazyLock::new(|| aead_key(Method::Aes256Gcm, &[0; 32]));
        (*self.0).clone_from(&ZEROS);
        // Or the write is dropped, as nothing reads it.
        std::hint::black_box(&mut *self.0);
    }
}

impl Drop for Subkey {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Splits `buf` into body and tag space and seals the body in place.
fn seal_with(key: &LessSafeKey, nonce: [u8; 12], buf: &mut [u8]) {
    let (body, tag_space) = buf.split_at_mut(buf.len() - TAG_LEN);
    // Sealing only fails for inputs longer than 2^36 bytes; chunks are at most 64 KiB.
    let tag = key
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), body)
        .expect("AES-GCM input within limits");
    tag_space.copy_from_slice(tag.as_ref());
}

fn open_with(key: &LessSafeKey, nonce: [u8; 12], buf: &mut [u8]) -> Result<usize, ProtocolError> {
    key.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::empty(), buf)
        .map(|plain| plain.len())
        .map_err(|_| ProtocolError::Auth)
}

/// One direction of a TCP stream: session subkey plus the u96 little-endian
/// nonce counter, incremented after every chunk (SIP022 3.1.1).
pub(crate) struct StreamCipher {
    key: Subkey,
    counter: u64,
}

impl StreamCipher {
    pub(crate) fn new(psk: &Psk, salt: &[u8]) -> Self {
        Self {
            key: Subkey::derive(psk, salt),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12], ProtocolError> {
        // A u64 counter covers any real stream; the top 32 bits of the u96 stay zero.
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or(ProtocolError::NonceExhausted)?;
        Ok(nonce)
    }

    /// Seals `buf[..len - TAG_LEN]` and writes the tag into the last `TAG_LEN` bytes.
    pub(crate) fn seal(&mut self, buf: &mut [u8]) -> Result<(), ProtocolError> {
        let nonce = self.next_nonce()?;
        seal_with(&self.key.0, nonce, buf);
        Ok(())
    }

    /// Opens `buf` (ciphertext followed by tag) in place; returns the plaintext length.
    pub(crate) fn open(&mut self, buf: &mut [u8]) -> Result<usize, ProtocolError> {
        let nonce = self.next_nonce()?;
        open_with(&self.key.0, nonce, buf)
    }
}

impl std::fmt::Debug for StreamCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamCipher")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

/// AES block cipher keyed with the PSK, for the 16-byte UDP separate header
/// (SIP022 3.2.1). Key schedule is computed once. Boxed, as in [`Psk`]: the
/// first round key is the PSK.
pub(crate) enum HeaderCipher {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl HeaderCipher {
    pub(crate) fn new(psk: &Psk) -> Self {
        let key = psk.as_bytes();
        // Psk guarantees the key length of its method.
        leaving_no_copies(|| match psk.method() {
            Method::Aes128Gcm => {
                let cipher = aes::Aes128::new_from_slice(key).expect("16-byte key");
                Self::Aes128(Box::new(cipher))
            }
            Method::Aes256Gcm => {
                let cipher = aes::Aes256::new_from_slice(key).expect("32-byte key");
                Self::Aes256(Box::new(cipher))
            }
        })
    }

    /// The stack that one block may take, where the compiler may put round keys,
    /// the first of which are the PSK.
    const STACK: usize = if cfg!(debug_assertions) { 32 } else { 2 } * 1024;

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        then_overwriting::<{ Self::STACK }, _>(|| match self {
            Self::Aes128(c) => c.encrypt_block(block.into()),
            Self::Aes256(c) => c.encrypt_block(block.into()),
        });
    }

    pub(crate) fn decrypt(&self, block: &mut [u8; 16]) {
        then_overwriting::<{ Self::STACK }, _>(|| match self {
            Self::Aes128(c) => c.decrypt_block(block.into()),
            Self::Aes256(c) => c.decrypt_block(block.into()),
        });
    }
}

/// Per-session AEAD for UDP bodies; the nonce is bytes 4..16 of the plaintext
/// separate header (SIP022 3.2.1).
pub(crate) struct PacketCipher {
    key: Subkey,
}

impl PacketCipher {
    pub(crate) fn new(psk: &Psk, session_id: u64) -> Self {
        Self {
            key: Subkey::derive(psk, &session_id.to_be_bytes()),
        }
    }

    pub(crate) fn seal(&self, separate_header: &[u8; 16], buf: &mut [u8]) {
        seal_with(&self.key.0, nonce_of(separate_header), buf);
    }

    pub(crate) fn open(
        &self,
        separate_header: &[u8; 16],
        buf: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        open_with(&self.key.0, nonce_of(separate_header), buf)
    }
}

fn nonce_of(separate_header: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&separate_header[4..16]);
    nonce
}

#[cfg(test)]
mod tests {
    use super::*;

    fn psk(method: Method) -> Psk {
        Psk::new(method, &vec![0x42; method.key_len()]).unwrap()
    }

    #[test]
    fn subkey_is_a_prefix_of_the_derived_key() {
        // derive_key output is an XOF prefix, so AES-128 uses its first 16 bytes.
        let psk = psk(Method::Aes128Gcm);
        let salt = [7u8; 16];
        let mut material = vec![0x42; 16];
        material.extend_from_slice(&salt);
        let expected = blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material);
        assert_eq!(*derive_subkey(&psk, &salt), expected);
    }

    #[test]
    fn a_wiped_subkey_is_gone() {
        for method in Method::ALL {
            let mut key = Subkey::derive(&psk(method), &[7; 16]);
            let sealed = |key: &LessSafeKey| {
                let mut buf = [0u8; 16 + TAG_LEN];
                seal_with(key, [0; 12], &mut buf);
                buf
            };
            let zeros = sealed(&aead_key(Method::Aes256Gcm, &[0; 32]));
            assert_ne!(sealed(&key.0), zeros);
            key.wipe();
            assert_eq!(sealed(&key.0), zeros);
        }
    }

    #[test]
    fn stream_counter_advances_per_chunk() {
        let psk = psk(Method::Aes256Gcm);
        let salt = [1u8; 32];
        let mut sealer = StreamCipher::new(&psk, &salt);
        let mut opener = StreamCipher::new(&psk, &salt);
        let mut chunks = Vec::new();
        for i in 0..3u8 {
            let mut buf = vec![i; 4 + TAG_LEN];
            sealer.seal(&mut buf).unwrap();
            chunks.push(buf);
        }
        // Same plaintext under different nonces gives different ciphertexts.
        assert_ne!(chunks[0][..4], chunks[1][..4]);
        for (i, chunk) in chunks.iter_mut().enumerate() {
            assert_eq!(opener.open(chunk).unwrap(), 4);
            assert_eq!(chunk[..4], [u8::try_from(i).unwrap(); 4]);
        }
    }

    #[test]
    fn out_of_order_chunk_fails() {
        let psk = psk(Method::Aes128Gcm);
        let mut sealer = StreamCipher::new(&psk, &[2u8; 16]);
        let mut opener = StreamCipher::new(&psk, &[2u8; 16]);
        let mut first = vec![0u8; 8 + TAG_LEN];
        let mut second = vec![0u8; 8 + TAG_LEN];
        sealer.seal(&mut first).unwrap();
        sealer.seal(&mut second).unwrap();
        assert_eq!(opener.open(&mut second), Err(ProtocolError::Auth));
    }

    #[test]
    fn stream_cipher_debug_shows_only_the_counter() {
        let mut cipher = StreamCipher::new(&psk(Method::Aes128Gcm), &[3u8; 16]);
        cipher.seal(&mut [0u8; TAG_LEN]).unwrap();
        assert_eq!(format!("{cipher:?}"), "StreamCipher { counter: 1, .. }");
    }

    #[test]
    fn header_cipher_round_trips() {
        for method in [Method::Aes128Gcm, Method::Aes256Gcm] {
            let cipher = HeaderCipher::new(&psk(method));
            let plain = *b"0123456789abcdef";
            let mut block = plain;
            cipher.encrypt(&mut block);
            assert_ne!(block, plain);
            cipher.decrypt(&mut block);
            assert_eq!(block, plain);
        }
    }
}
