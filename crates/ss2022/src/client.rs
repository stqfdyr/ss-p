//! Client side of the protocol.
//!
//! The server never runs this. It exists to test the server half against an
//! independent encoder, to drive fuzzing and benchmarks, and for diagnostic
//! tools. Convenience is preferred over zero-copy here.

use crate::{
    Address, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN, ProtocolError, Psk, Salt,
    TAG_LEN, check_timestamp,
    crypto::StreamCipher,
    tcp::{ChunkReader, ChunkSealer, REQUEST_FIXED_PLAIN_LEN, response_fixed_len},
    udp::{HeaderKey, SEPARATE_HEADER_LEN, SeparateHeader, SessionKey},
};

/// Builds the head of a request stream.
#[derive(Debug)]
pub struct RequestSealer {
    cipher: StreamCipher,
    salt: Salt,
}

impl RequestSealer {
    /// # Panics
    /// The salt length does not match the PSK's method.
    #[must_use]
    pub fn new(psk: &Psk, salt: Salt) -> Self {
        assert_eq!(
            salt.as_bytes().len(),
            psk.method().salt_len(),
            "salt length"
        );
        Self {
            cipher: StreamCipher::new(psk, salt.as_bytes()),
            salt,
        }
    }

    /// Appends salt, fixed header chunk and variable header chunk to `out`,
    /// and returns the sealer for the rest of the stream.
    ///
    /// # Errors
    /// Padding over [`MAX_PADDING_LEN`], a header over 65535 bytes, or an
    /// address that cannot be encoded.
    pub fn seal_head(
        mut self,
        target: &Address<'_>,
        padding_len: usize,
        initial_payload: &[u8],
        now: u64,
        out: &mut Vec<u8>,
    ) -> Result<ChunkSealer, ProtocolError> {
        if padding_len > MAX_PADDING_LEN {
            return Err(ProtocolError::Padding(padding_len));
        }
        if !target.is_encodable() {
            return Err(ProtocolError::Address);
        }
        let variable_len = target.encoded_len() + 2 + padding_len + initial_payload.len();
        let variable_len = u16::try_from(variable_len).map_err(|_| ProtocolError::Length)?;

        out.extend_from_slice(self.salt.as_bytes());
        let mut fixed = [0u8; REQUEST_FIXED_PLAIN_LEN + TAG_LEN];
        fixed[0] = HEADER_TYPE_CLIENT;
        fixed[1..9].copy_from_slice(&now.to_be_bytes());
        fixed[9..11].copy_from_slice(&variable_len.to_be_bytes());
        self.cipher.seal(&mut fixed)?;
        out.extend_from_slice(&fixed);

        let start = out.len();
        out.resize(start + usize::from(variable_len) + TAG_LEN, 0);
        let chunk = &mut out[start..];
        let mut at = target.write(chunk);
        chunk[at..at + 2].copy_from_slice(&(padding_len as u16).to_be_bytes());
        at += 2 + padding_len;
        chunk[at..at + initial_payload.len()].copy_from_slice(initial_payload);
        self.cipher.seal(chunk)?;
        Ok(ChunkSealer::new(self.cipher))
    }
}

/// Opens the response salt and header (exactly [`response_fixed_len`] bytes)
/// and returns a reader positioned at the first payload chunk.
///
/// # Errors
/// Wrong length, failed authentication, wrong header type, timestamp out of
/// range, or a request salt that is not ours.
pub fn open_response_head(
    psk: &Psk,
    buf: &mut [u8],
    request_salt: &Salt,
    now: u64,
) -> Result<ChunkReader, ProtocolError> {
    let method = psk.method();
    if buf.len() != response_fixed_len(method) {
        return Err(ProtocolError::Truncated);
    }
    let (salt, chunk) = buf.split_at_mut(method.salt_len());
    let mut cipher = StreamCipher::new(psk, salt);
    cipher.open(chunk)?;
    if chunk[0] != HEADER_TYPE_SERVER {
        return Err(ProtocolError::HeaderType(chunk[0]));
    }
    check_timestamp(crate::tcp::read_u64(&chunk[1..9]), now)?;
    let salt_len = method.salt_len();
    if &chunk[9..9 + salt_len] != request_salt.as_bytes() {
        return Err(ProtocolError::RequestSalt);
    }
    let len = usize::from(u16::from_be_bytes([
        chunk[9 + salt_len],
        chunk[10 + salt_len],
    ]));
    Ok(ChunkReader::with_pending(cipher, len))
}

/// Builds a complete client-to-server packet.
///
/// # Panics
/// The padding is over 65535 bytes or the target cannot be encoded.
#[must_use]
pub fn seal_client_packet(
    key: &HeaderKey,
    session: &SessionKey,
    separate: SeparateHeader,
    target: &Address<'_>,
    padding_len: usize,
    payload: &[u8],
    now: u64,
) -> Vec<u8> {
    let padding = u16::try_from(padding_len).unwrap_or_else(|_| panic!("padding fits u16"));
    let body_len = 1 + 8 + 2 + padding_len + target.encoded_len() + payload.len();
    let mut packet = vec![0u8; SEPARATE_HEADER_LEN + body_len + TAG_LEN];
    let separate_bytes = separate.to_bytes();
    let body = &mut packet[SEPARATE_HEADER_LEN..];
    body[0] = HEADER_TYPE_CLIENT;
    body[1..9].copy_from_slice(&now.to_be_bytes());
    body[9..11].copy_from_slice(&padding.to_be_bytes());
    let mut at = 11 + padding_len;
    at += target.write(&mut body[at..]);
    body[at..at + payload.len()].copy_from_slice(payload);
    session.seal(&separate_bytes, body);
    packet[..SEPARATE_HEADER_LEN].copy_from_slice(&separate_bytes);
    let mut block = separate_bytes;
    key.encrypt(&mut block);
    packet[..SEPARATE_HEADER_LEN].copy_from_slice(&block);
    packet
}

/// A server-to-client packet, decrypted in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerPacket<'a> {
    pub separate: SeparateHeader,
    pub client_session_id: u64,
    pub source: Address<'a>,
    pub payload: &'a [u8],
}

/// Opens a server-to-client packet, deriving the server session's key on the spot.
///
/// # Errors
/// Truncated packet, failed authentication, wrong header type, timestamp out
/// of range, or a malformed source address.
pub fn open_server_packet<'a>(
    key: &HeaderKey,
    psk: &Psk,
    packet: &'a mut [u8],
    now: u64,
) -> Result<ServerPacket<'a>, ProtocolError> {
    let separate = crate::udp::open_separate_header(key, packet)?;
    let session = SessionKey::new(psk, separate.session_id);
    let (header, body) = packet.split_at_mut(SEPARATE_HEADER_LEN);
    let header: &[u8; 16] = (&*header)
        .try_into()
        .map_err(|_| ProtocolError::Truncated)?;
    let plain_len = session.open(header, body)?;
    let plain = &body[..plain_len];
    let fixed = plain.get(..19).ok_or(ProtocolError::Truncated)?;
    if fixed[0] != HEADER_TYPE_SERVER {
        return Err(ProtocolError::HeaderType(fixed[0]));
    }
    check_timestamp(crate::tcp::read_u64(&fixed[1..9]), now)?;
    let client_session_id = crate::tcp::read_u64(&fixed[9..17]);
    let padding_len = usize::from(u16::from_be_bytes([fixed[17], fixed[18]]));
    let rest = plain
        .get(19 + padding_len..)
        .ok_or(ProtocolError::Truncated)?;
    let (source, used) = Address::parse(rest)?;
    Ok(ServerPacket {
        separate,
        client_session_id,
        source,
        payload: &rest[used..],
    })
}
