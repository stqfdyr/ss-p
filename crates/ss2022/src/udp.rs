//! UDP packets, server side (SIP022 3.2).
//!
//! A packet is `AES(separate header) | AEAD(body)`. The separate header is the
//! 8-byte session ID and the big-endian packet ID, encrypted as one AES block
//! with the PSK. The body is sealed with the session's subkey, using bytes
//! 4..16 of the plaintext separate header as nonce.
//!
//! Receiving takes two steps so the caller can look the session up in between:
//! [`open_separate_header`], then [`open_client_packet`] with that session's
//! [`SessionKey`]. Only after the second step succeeds may the caller update
//! the session's [`PacketWindow`](crate::replay::PacketWindow) and its last
//! seen client address (SIP022 3.2.4).

use std::net::SocketAddr;

use crate::{
    Address, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, ProtocolError, Psk, TAG_LEN, check_timestamp,
    crypto::{HeaderCipher, PacketCipher},
    read_u64,
};

pub(crate) const SEPARATE_HEADER_LEN: usize = 16;

/// Type, timestamp, padding length.
pub(crate) const CLIENT_BODY_FIXED_LEN: usize = 1 + 8 + 2;
/// Type, timestamp, client session ID, padding length.
pub(crate) const SERVER_BODY_FIXED_LEN: usize = 1 + 8 + 8 + 2;

/// The PSK-keyed block cipher for separate headers, shared by all sessions.
pub struct HeaderKey(HeaderCipher);

impl HeaderKey {
    #[must_use]
    pub fn new(psk: &Psk) -> Self {
        Self(HeaderCipher::new(psk))
    }

    pub(crate) fn encrypt(&self, block: &mut [u8; 16]) {
        self.0.encrypt(block);
    }

    pub(crate) fn decrypt(&self, block: &mut [u8; 16]) {
        self.0.decrypt(block);
    }
}

impl std::fmt::Debug for HeaderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HeaderKey")
    }
}

/// AEAD key of one session, derived from the PSK and that session's ID.
/// Derivation costs a BLAKE3 call and an AES key schedule: keep it with the session.
pub struct SessionKey(PacketCipher);

impl SessionKey {
    #[must_use]
    pub fn new(psk: &Psk, session_id: u64) -> Self {
        Self(PacketCipher::new(psk, session_id))
    }

    pub(crate) fn seal(&self, separate_header: &[u8; 16], buf: &mut [u8]) {
        self.0.seal(separate_header, buf);
    }

    pub(crate) fn open(
        &self,
        separate_header: &[u8; 16],
        buf: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        self.0.open(separate_header, buf)
    }
}

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SeparateHeader {
    pub session_id: u64,
    pub packet_id: u64,
}

impl SeparateHeader {
    pub(crate) fn to_bytes(self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.session_id.to_be_bytes());
        bytes[8..].copy_from_slice(&self.packet_id.to_be_bytes());
        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8; 16]) -> Self {
        Self {
            session_id: read_u64(&bytes[..8]),
            packet_id: read_u64(&bytes[8..]),
        }
    }
}

/// Decrypts the separate header of a received packet in place and returns it.
///
/// The packet ID is not yet validated: check it against the session's window,
/// but commit it only after [`open_client_packet`] succeeds.
///
/// # Errors
/// [`ProtocolError::Truncated`] if the packet cannot hold a header and a tag.
pub fn open_separate_header(
    key: &HeaderKey,
    packet: &mut [u8],
) -> Result<SeparateHeader, ProtocolError> {
    let (block, body) = packet
        .split_first_chunk_mut()
        .ok_or(ProtocolError::Truncated)?;
    if body.len() < TAG_LEN {
        return Err(ProtocolError::Truncated);
    }
    key.decrypt(block);
    Ok(SeparateHeader::from_bytes(block))
}

/// A client-to-server packet, decrypted in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientPacket<'a> {
    pub target: Address<'a>,
    pub payload: &'a [u8],
}

/// Opens the body of a packet whose separate header [`open_separate_header`]
/// already decrypted in place.
///
/// # Errors
/// Failed authentication, wrong header type, timestamp out of range, or a
/// body too short for its padding and address.
pub fn open_client_packet<'a>(
    session: &SessionKey,
    packet: &'a mut [u8],
    now: u64,
) -> Result<ClientPacket<'a>, ProtocolError> {
    let (header, body) = packet
        .split_first_chunk_mut()
        .ok_or(ProtocolError::Truncated)?;
    let plain_len = session.open(header, body)?;
    let plain = &body[..plain_len];
    let fixed = plain
        .get(..CLIENT_BODY_FIXED_LEN)
        .ok_or(ProtocolError::Truncated)?;
    if fixed[0] != HEADER_TYPE_CLIENT {
        return Err(ProtocolError::HeaderType(fixed[0]));
    }
    check_timestamp(read_u64(&fixed[1..9]), now)?;
    let padding_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));
    let rest = plain
        .get(CLIENT_BODY_FIXED_LEN + padding_len..)
        .ok_or(ProtocolError::Truncated)?;
    let (target, used) = Address::parse(rest)?;
    Ok(ClientPacket {
        target,
        payload: &rest[used..],
    })
}

/// Bytes [`seal_server_packet`] needs in front of the payload.
#[must_use]
pub const fn server_prefix_len(source: SocketAddr, padding_len: u16) -> usize {
    SEPARATE_HEADER_LEN
        + SERVER_BODY_FIXED_LEN
        + padding_len as usize
        + Address::Ip(source).encoded_len()
}

/// Fields of a server-to-client packet header.
#[derive(Debug, Clone, Copy)]
pub struct ServerPacketHeader {
    /// This server session's ID and the next server packet ID.
    pub separate: SeparateHeader,
    pub client_session_id: u64,
    /// Where the payload came from.
    pub source: SocketAddr,
    /// Zero-filled padding; mind the path MTU.
    pub padding_len: u16,
}

/// Seals `[server_prefix_len() reserved][payload][TAG_LEN reserved]` in place
/// into a complete server-to-client packet.
///
/// `session` must be the key of `header.separate.session_id`, the server
/// session, never the client's (SIP022 3.2.2).
///
/// # Panics
/// `buf` is shorter than the prefix plus the tag: a caller bug.
pub fn seal_server_packet(
    key: &HeaderKey,
    session: &SessionKey,
    header: &ServerPacketHeader,
    now: u64,
    buf: &mut [u8],
) {
    let prefix_len = server_prefix_len(header.source, header.padding_len);
    assert!(
        buf.len() >= prefix_len + TAG_LEN,
        "buffer holds prefix and tag"
    );
    let separate = header.separate.to_bytes();
    let (separate_space, body) = buf.split_at_mut(SEPARATE_HEADER_LEN);
    body[0] = HEADER_TYPE_SERVER;
    body[1..9].copy_from_slice(&now.to_be_bytes());
    body[9..17].copy_from_slice(&header.client_session_id.to_be_bytes());
    body[17..19].copy_from_slice(&header.padding_len.to_be_bytes());
    let padding_end = SERVER_BODY_FIXED_LEN + usize::from(header.padding_len);
    body[SERVER_BODY_FIXED_LEN..padding_end].fill(0);
    Address::Ip(header.source).write(&mut body[padding_end..]);
    session.seal(&separate, body);
    let mut block = separate;
    key.encrypt(&mut block);
    separate_space.copy_from_slice(&block);
}
