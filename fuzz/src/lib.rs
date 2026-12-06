//! Encrypts fuzzer-chosen plaintext exactly as SIP022 (and, for the QUIC
//! sniffer, RFC 9001) specifies, written from the specs rather than from the
//! crates' internals.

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

/// A client Initial packet around arbitrary frames, protected as RFC 9001
/// (v1) or RFC 9369 (v2) specify, with a 4-byte packet number.
///
/// # Panics
/// `dcid` is longer than 255 bytes, or `frames` is 16 364 bytes or longer,
/// past what the 2-byte Length field holds.
#[must_use]
pub fn quic_initial(v2: bool, dcid: &[u8], packet_number: u32, frames: &[u8]) -> Vec<u8> {
    let (version, salt, prefix, kind): (u32, [u8; 20], &str, u8) = if v2 {
        (
            0x6b33_43cf,
            hex20("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
            "quicv2 ",
            1,
        )
    } else {
        (
            1,
            hex20("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
            "quic ",
            0,
        )
    };
    let initial = hmac(&salt, dcid);
    let secret = expand_label(&initial, "client in", 32);
    let key = expand_label(&secret, &format!("{prefix}key"), 16);
    let iv = expand_label(&secret, &format!("{prefix}iv"), 12);
    let hp = expand_label(&secret, &format!("{prefix}hp"), 16);

    let mut packet = vec![0xc3 | kind << 4];
    packet.extend_from_slice(&version.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).expect("connection ID length fits a byte"));
    packet.extend_from_slice(dcid);
    packet.extend_from_slice(&[0, 0]); // no source connection ID, no token
    let length = 4 + frames.len() + 16;
    let length = u16::try_from(length)
        .ok()
        .filter(|&n| n < 0x4000)
        .expect("length fits a 2-byte varint");
    packet.extend_from_slice(&(0x4000 | length).to_be_bytes());
    let pn_offset = packet.len();
    packet.extend_from_slice(&packet_number.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for (n, p) in nonce[8..].iter_mut().zip(packet_number.to_be_bytes()) {
        *n ^= p;
    }
    let mut body = frames.to_vec();
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("key length"));
    let tag = aead
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&packet[..]),
            &mut body,
        )
        .expect("seal");
    packet.extend_from_slice(&body);
    packet.extend_from_slice(tag.as_ref());

    let mut mask: [u8; 16] = packet[pn_offset + 4..pn_offset + 20]
        .try_into()
        .expect("16-byte sample");
    aes::Aes128::new_from_slice(&hp)
        .expect("key")
        .encrypt_block((&mut mask).into());
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

fn hex20(s: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// HKDF-Expand-Label (RFC 8446 7.1) with an empty context, from HMAC.
fn expand_label(secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(len)
        .expect("output length fits u16")
        .to_be_bytes()
        .to_vec();
    info.push(u8::try_from(full.len()).expect("label fits a byte"));
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let (mut out, mut block) = (Vec::new(), Vec::new());
    for i in 1u8.. {
        let mut input = block.clone();
        input.extend_from_slice(&info);
        input.push(i);
        block = hmac(secret, &input);
        out.extend_from_slice(&block);
        if out.len() >= len {
            break;
        }
    }
    out.truncate(len);
    out
}
