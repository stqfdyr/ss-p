//! Encrypts fuzzer-chosen plaintext exactly as SIP022 specifies, written
//! from the spec rather than from the crates' internals.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ss2022::{Method, Psk};

pub const NOW: u64 = 1_700_000_000;

#[must_use]
pub fn method(selector: u8) -> Method {
    if selector & 1 == 0 {
        Method::Aes128Gcm
    } else {
        Method::Aes256Gcm
    }
}

/// A fixed key for the method.
///
/// # Panics
/// Never: the key length always matches the method.
#[must_use]
pub fn psk(method: Method) -> Psk {
    Psk::new(method, &[0x42; 32][..method.key_len()]).expect("valid key length")
}

fn subkey(psk: &Psk, salt: &[u8]) -> LessSafeKey {
    let mut material = psk.as_bytes().to_vec();
    material.extend_from_slice(salt);
    let key = blake3::derive_key("shadowsocks 2022 session subkey", &material);
    let algorithm = match psk.method() {
        Method::Aes128Gcm => &AES_128_GCM,
        Method::Aes256Gcm => &AES_256_GCM,
    };
    LessSafeKey::new(
        UnboundKey::new(algorithm, &key[..psk.method().key_len()]).expect("key length"),
    )
}

fn seal(key: &LessSafeKey, nonce: [u8; 12], plain: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(plain);
    let tag = key
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::empty(),
            &mut out[start..],
        )
        .expect("seal");
    out.extend_from_slice(tag.as_ref());
}

/// A TCP stream encoder with the u96 little-endian counter nonce.
pub struct Stream {
    key: LessSafeKey,
    counter: u128,
    pub salt: Vec<u8>,
}

impl Stream {
    #[must_use]
    pub fn new(psk: &Psk) -> Self {
        let salt = vec![0x5a; psk.method().salt_len()];
        Self {
            key: subkey(psk, &salt),
            counter: 0,
            salt,
        }
    }

    pub fn chunk(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&self.counter.to_le_bytes()[..12]);
        self.counter += 1;
        seal(&self.key, nonce, plain, out);
    }
}

/// A complete client UDP packet around an arbitrary body plaintext.
///
/// # Panics
/// Never: keys and nonces have the lengths the ciphers take.
#[must_use]
pub fn udp_packet(psk: &Psk, session_id: u64, packet_id: u64, body: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 16];
    header[..8].copy_from_slice(&session_id.to_be_bytes());
    header[8..].copy_from_slice(&packet_id.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&header[4..]);
    let mut out = Vec::with_capacity(16 + body.len() + 16);
    let mut block = header;
    match psk.method() {
        Method::Aes128Gcm => aes::Aes128::new_from_slice(psk.as_bytes())
            .expect("key")
            .encrypt_block((&mut block).into()),
        Method::Aes256Gcm => aes::Aes256::new_from_slice(psk.as_bytes())
            .expect("key")
            .encrypt_block((&mut block).into()),
    }
    out.extend_from_slice(&block);
    seal(
        &subkey(psk, &session_id.to_be_bytes()),
        nonce,
        body,
        &mut out,
    );
    out
}
