//! TCP streams, server side (SIP022 3.1).
//!
//! A request stream is `salt | fixed header chunk | variable header chunk`
//! followed by length and payload chunk pairs. The server reads it in three
//! steps: [`RequestHead::open`] on exactly [`request_fixed_len`] bytes from a
//! single read, [`RequestHead::open_variable`] on the variable header chunk,
//! then [`ChunkReader`] for the rest. Between the first two the caller checks
//! the salt against its replay pool.
//!
//! Responses are written with [`ResponseSealer`]: the first call emits the
//! salt and response header, which doubles as the first length chunk.

use crate::{
    Address, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN, Method, ProtocolError, Psk,
    Salt, TAG_LEN, check_timestamp,
    crypto::{StreamCipher, open_initial, subkey},
    read_u64,
};

/// Encrypted length chunk: a u16 plus tag.
pub const LENGTH_CHUNK_LEN: usize = 2 + TAG_LEN;

/// Largest payload in one chunk (SIP022 3.1.2): the range of the u16 length.
pub const MAX_CHUNK_PAYLOAD: usize = u16::MAX as usize;

/// Type, timestamp, length.
pub(crate) const REQUEST_FIXED_PLAIN_LEN: usize = 1 + 8 + 2;

/// Bytes the server must receive in its first read: salt plus fixed header chunk.
#[must_use]
pub const fn request_fixed_len(method: Method) -> usize {
    method.salt_len() + REQUEST_FIXED_PLAIN_LEN + TAG_LEN
}

/// Response salt plus response header chunk (type, timestamp, request salt, length).
#[must_use]
pub const fn response_fixed_len(method: Method) -> usize {
    method.salt_len() + response_header_plain_len(method) + TAG_LEN
}

pub(crate) const fn response_header_plain_len(method: Method) -> usize {
    1 + 8 + method.salt_len() + 2
}

/// A request whose fixed header authenticated; the variable header is next.
#[derive(Debug)]
pub struct RequestHead {
    cipher: StreamCipher,
    salt: Salt,
    variable_len: usize,
}

impl RequestHead {
    /// Opens the salt and fixed header chunk.
    ///
    /// `buf` must be exactly what one read returned; anything other than
    /// [`request_fixed_len`] bytes is rejected as [`ProtocolError::Truncated`].
    ///
    /// # Errors
    /// Wrong length, failed authentication, wrong header type, timestamp out of
    /// range, or a zero variable header length.
    pub fn open(psk: &Psk, buf: &mut [u8], now: u64) -> Result<Self, ProtocolError> {
        let method = psk.method();
        if buf.len() != request_fixed_len(method) {
            return Err(ProtocolError::Truncated);
        }
        let (salt, chunk) = buf.split_at_mut(method.salt_len());
        // Authenticate and validate on the stack first so rejected probes do
        // not allocate a boxed key schedule.
        let key = subkey(psk, salt);
        open_initial(&key, chunk)?;
        let header_type = chunk[0];
        if header_type != HEADER_TYPE_CLIENT {
            return Err(ProtocolError::HeaderType(header_type));
        }
        check_timestamp(read_u64(&chunk[1..9]), now)?;
        let variable_len = usize::from(u16::from_be_bytes([chunk[9], chunk[10]]));
        if variable_len == 0 {
            return Err(ProtocolError::Truncated);
        }
        Ok(Self {
            cipher: StreamCipher::from_key(key, 1),
            salt: Salt::new(salt),
            variable_len,
        })
    }

    /// The request salt: check it against the replay pool, and echo it in the response.
    #[must_use]
    pub const fn salt(&self) -> &Salt {
        &self.salt
    }

    /// Encrypted size of the variable header chunk.
    #[must_use]
    pub const fn variable_chunk_len(&self) -> usize {
        self.variable_len + TAG_LEN
    }

    /// Opens the variable header chunk (exactly [`Self::variable_chunk_len`] bytes).
    ///
    /// Enforces SIP022 3.1.4: padding at most [`MAX_PADDING_LEN`], padding or
    /// payload present, and the whole header inside this one chunk.
    ///
    /// # Errors
    /// Wrong length, failed authentication, malformed address, oversized
    /// padding, a header that does not fit, or no padding and no payload.
    pub fn open_variable(
        mut self,
        buf: &mut [u8],
    ) -> Result<(Request<'_>, ChunkReader), ProtocolError> {
        if buf.len() != self.variable_chunk_len() {
            return Err(ProtocolError::Truncated);
        }
        let plain_len = self.cipher.open(buf)?;
        let plain = &buf[..plain_len];
        let (target, used) = Address::parse(plain)?;
        let rest = &plain[used..];
        let (padding_len, rest) = rest.split_first_chunk().ok_or(ProtocolError::Truncated)?;
        let padding_len = u16::from_be_bytes(*padding_len);
        if padding_len > MAX_PADDING_LEN {
            return Err(ProtocolError::Padding(padding_len));
        }
        let initial_payload = rest
            .get(usize::from(padding_len)..)
            .ok_or(ProtocolError::Truncated)?;
        if padding_len == 0 && initial_payload.is_empty() {
            return Err(ProtocolError::EmptyHeader);
        }
        let reader = ChunkReader {
            cipher: self.cipher,
            payload_len: None,
        };
        Ok((
            Request {
                target,
                padding_len,
                initial_payload,
            },
            reader,
        ))
    }
}

/// The decoded variable header. Borrows the decrypted chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    pub target: Address<'a>,
    pub padding_len: u16,
    pub initial_payload: &'a [u8],
}

/// Decrypts the length and payload chunk pairs of a stream.
#[derive(Debug)]
pub struct ChunkReader {
    cipher: StreamCipher,
    payload_len: Option<usize>,
}

/// What one [`ChunkReader::open`] call produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk<'a> {
    /// A length chunk; the next call needs that many bytes plus the tag.
    Length(usize),
    /// A payload chunk, decrypted in place.
    Payload(&'a mut [u8]),
}

impl ChunkReader {
    pub(crate) const fn with_pending(cipher: StreamCipher, payload_len: usize) -> Self {
        Self {
            cipher,
            payload_len: Some(payload_len),
        }
    }

    /// Whether the next chunk is a length chunk, the only place a stream may end.
    #[must_use]
    pub const fn at_boundary(&self) -> bool {
        self.payload_len.is_none()
    }

    /// Encrypted bytes the next call to [`Self::open`] must receive.
    #[must_use]
    pub const fn needed(&self) -> usize {
        match self.payload_len {
            None => LENGTH_CHUNK_LEN,
            Some(len) => len + TAG_LEN,
        }
    }

    /// Opens the next chunk; `chunk` must be exactly [`Self::needed`] bytes.
    ///
    /// # Errors
    /// Wrong length or failed authentication. The stream is unusable afterwards.
    pub fn open<'b>(&mut self, chunk: &'b mut [u8]) -> Result<Chunk<'b>, ProtocolError> {
        if chunk.len() != self.needed() {
            return Err(ProtocolError::Length);
        }
        let plain_len = self.cipher.open(chunk)?;
        match self.payload_len.take() {
            None => {
                let len = usize::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                self.payload_len = Some(len);
                Ok(Chunk::Length(len))
            }
            Some(_) => Ok(Chunk::Payload(&mut chunk[..plain_len])),
        }
    }
}

/// Encrypts payload into length and payload chunk pairs.
///
/// Each call seals one pair in place in a buffer laid out as
/// `[PREFIX_LEN reserved][payload][TAG_LEN reserved]`. Several pairs can be
/// sealed back to back in one buffer and sent with one write.
#[derive(Debug)]
pub struct ChunkSealer {
    cipher: StreamCipher,
}

impl ChunkSealer {
    pub const PREFIX_LEN: usize = LENGTH_CHUNK_LEN;
    pub const SUFFIX_LEN: usize = TAG_LEN;

    pub(crate) const fn new(cipher: StreamCipher) -> Self {
        Self { cipher }
    }

    /// # Errors
    /// The payload is empty or over [`MAX_CHUNK_PAYLOAD`] bytes, or the nonce
    /// counter is exhausted.
    pub fn seal(&mut self, buf: &mut [u8]) -> Result<(), ProtocolError> {
        let payload_len = payload_len_of(buf.len(), Self::PREFIX_LEN)?;
        let (length_chunk, payload_chunk) = buf.split_at_mut(Self::PREFIX_LEN);
        length_chunk[..2].copy_from_slice(&payload_len.to_be_bytes());
        self.cipher.seal(length_chunk)?;
        self.cipher.seal(payload_chunk)
    }
}

/// Payload length of a `[prefix][payload][tag]` buffer: 1..=[`MAX_CHUNK_PAYLOAD`].
fn payload_len_of(buf_len: usize, prefix_len: usize) -> Result<u16, ProtocolError> {
    buf_len
        .checked_sub(prefix_len + TAG_LEN)
        .and_then(|len| u16::try_from(len).ok())
        .filter(|&len| len != 0)
        .ok_or(ProtocolError::Length)
}

/// Server side of the response stream.
#[derive(Debug)]
pub struct ResponseSealer {
    sealer: ChunkSealer,
    method: Method,
    /// Present until the first chunk is sealed: our salt and the request's.
    head: Option<(Salt, Salt)>,
}

impl ResponseSealer {
    /// `salt` must be fresh random bytes of the method's salt length.
    ///
    /// # Panics
    /// A salt length does not match the PSK's method.
    #[must_use]
    pub fn new(psk: &Psk, salt: Salt, request_salt: Salt) -> Self {
        let method = psk.method();
        let salt_len = method.salt_len();
        assert_eq!(salt.as_bytes().len(), salt_len, "response salt length");
        assert_eq!(
            request_salt.as_bytes().len(),
            salt_len,
            "request salt length"
        );
        Self {
            sealer: ChunkSealer::new(StreamCipher::new(psk, salt.as_bytes())),
            method,
            head: Some((salt, request_salt)),
        }
    }

    /// Whether the next [`Self::seal`] will emit the response header and needs
    /// the current wall-clock timestamp.
    #[must_use]
    pub const fn needs_head(&self) -> bool {
        self.head.is_some()
    }

    /// Bytes to reserve in front of the payload for the next [`Self::seal`].
    #[must_use]
    pub const fn prefix_len(&self) -> usize {
        if self.head.is_some() {
            response_fixed_len(self.method)
        } else {
            ChunkSealer::PREFIX_LEN
        }
    }

    /// Seals `[prefix_len() reserved][payload][TAG_LEN reserved]` in place.
    ///
    /// The first call writes salt and response header, so that header always
    /// leaves together with payload (SIP022 3.1.4).
    ///
    /// # Errors
    /// The payload is empty or over [`MAX_CHUNK_PAYLOAD`] bytes, or the nonce
    /// counter is exhausted.
    pub fn seal(&mut self, buf: &mut [u8], now: u64) -> Result<(), ProtocolError> {
        let Some((salt, request_salt)) = self.head else {
            return self.sealer.seal(buf);
        };
        let prefix_len = self.prefix_len();
        let payload_len = payload_len_of(buf.len(), prefix_len)?;
        let salt = salt.as_bytes();
        let (salt_space, rest) = buf.split_at_mut(salt.len());
        salt_space.copy_from_slice(salt);
        let (header, payload_chunk) = rest.split_at_mut(prefix_len - salt.len());
        header[0] = HEADER_TYPE_SERVER;
        header[1..9].copy_from_slice(&now.to_be_bytes());
        let request_salt = request_salt.as_bytes();
        header[9..9 + request_salt.len()].copy_from_slice(request_salt);
        let len_at = 9 + request_salt.len();
        header[len_at..len_at + 2].copy_from_slice(&payload_len.to_be_bytes());
        self.sealer.cipher.seal(header)?;
        self.sealer.cipher.seal(payload_chunk)?;
        self.head = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_700_000_000;

    /// Seals a head whose variable chunk plaintext is given verbatim.
    fn head_with_variable(psk: &Psk, variable: &[u8]) -> Vec<u8> {
        let salt = vec![3u8; psk.method().salt_len()];
        let mut cipher = StreamCipher::new(psk, &salt);
        let mut out = salt.clone();
        let mut fixed = [0u8; REQUEST_FIXED_PLAIN_LEN + TAG_LEN];
        fixed[0] = HEADER_TYPE_CLIENT;
        fixed[1..9].copy_from_slice(&NOW.to_be_bytes());
        fixed[9..11].copy_from_slice(&u16::try_from(variable.len()).unwrap().to_be_bytes());
        cipher.seal(&mut fixed).unwrap();
        out.extend_from_slice(&fixed);
        let mut chunk = variable.to_vec();
        chunk.extend_from_slice(&[0u8; TAG_LEN]);
        cipher.seal(&mut chunk).unwrap();
        out.extend_from_slice(&chunk);
        out
    }

    fn open_variable_of(variable: &[u8]) -> Result<usize, ProtocolError> {
        let psk = Psk::new(Method::Aes128Gcm, &[5u8; 16]).unwrap();
        let mut head = head_with_variable(&psk, variable);
        let (fixed, rest) = head.split_at_mut(request_fixed_len(Method::Aes128Gcm));
        let request = RequestHead::open(&psk, fixed, NOW)?;
        request
            .open_variable(rest)
            .map(|(r, _)| r.initial_payload.len())
    }

    const TARGET: [u8; 7] = [1, 192, 0, 2, 1, 0, 80];

    #[test]
    fn padding_over_900_is_rejected() {
        let mut variable = TARGET.to_vec();
        variable.extend_from_slice(&901u16.to_be_bytes());
        variable.extend_from_slice(&[0u8; 901]);
        assert_eq!(
            open_variable_of(&variable),
            Err(ProtocolError::Padding(901))
        );
    }

    #[test]
    fn padding_past_the_chunk_is_rejected() {
        let mut variable = TARGET.to_vec();
        variable.extend_from_slice(&10u16.to_be_bytes());
        variable.extend_from_slice(&[0u8; 9]);
        assert_eq!(open_variable_of(&variable), Err(ProtocolError::Truncated));
    }

    #[test]
    fn missing_padding_length_is_rejected() {
        assert_eq!(open_variable_of(&TARGET), Err(ProtocolError::Truncated));
        let mut variable = TARGET.to_vec();
        variable.push(0);
        assert_eq!(open_variable_of(&variable), Err(ProtocolError::Truncated));
    }

    #[test]
    fn address_past_the_chunk_is_rejected() {
        assert_eq!(open_variable_of(&TARGET[..5]), Err(ProtocolError::Address));
    }

    #[test]
    fn neither_padding_nor_payload_is_rejected() {
        let mut variable = TARGET.to_vec();
        variable.extend_from_slice(&[0, 0]);
        assert_eq!(open_variable_of(&variable), Err(ProtocolError::EmptyHeader));
    }

    #[test]
    fn payload_without_padding_is_accepted() {
        let mut variable = TARGET.to_vec();
        variable.extend_from_slice(&[0, 0, b'h', b'i']);
        assert_eq!(open_variable_of(&variable), Ok(2));
    }

    #[test]
    fn zero_variable_length_is_rejected() {
        let psk = Psk::new(Method::Aes128Gcm, &[5u8; 16]).unwrap();
        let mut head = head_with_variable(&psk, &[]);
        let fixed = &mut head[..request_fixed_len(Method::Aes128Gcm)];
        assert_eq!(
            RequestHead::open(&psk, fixed, NOW).unwrap_err(),
            ProtocolError::Truncated
        );
    }

    #[test]
    fn client_header_type_in_response_position_is_rejected() {
        // A request replayed back at a client must not pass as a response, and
        // a response sent to a server must not pass as a request.
        let psk = Psk::new(Method::Aes128Gcm, &[5u8; 16]).unwrap();
        let mut sealer = ResponseSealer::new(&psk, Salt::new(&[1; 16]), Salt::new(&[2; 16]));
        assert!(sealer.needs_head());
        let prefix = sealer.prefix_len();
        let mut buf = vec![0u8; prefix + 1 + TAG_LEN];
        sealer.seal(&mut buf, NOW).unwrap();
        assert!(!sealer.needs_head());
        // The response header is longer than a request's fixed header, so a
        // server reading request_fixed_len bytes authenticates a truncated
        // chunk and fails.
        let fixed = &mut buf[..request_fixed_len(Method::Aes128Gcm)];
        assert_eq!(
            RequestHead::open(&psk, fixed, NOW).unwrap_err(),
            ProtocolError::Auth
        );
    }
}
