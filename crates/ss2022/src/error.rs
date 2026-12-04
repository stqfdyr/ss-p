use thiserror::Error;

/// Every way a peer's bytes can be rejected.
///
/// Servers must react to all of these identically on the wire (SIP022 3.1.4);
/// the variants exist for counters and logs only.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("authentication failed")]
    Auth,
    #[error("unexpected header type {0}")]
    HeaderType(u8),
    #[error("timestamp off by {0} s")]
    Timestamp(i64),
    #[error("salt already seen")]
    Replay,
    #[error("salt pool full")]
    ReplayPoolFull,
    #[error("malformed target address")]
    Address,
    #[error("padding length {0} exceeds the maximum")]
    Padding(usize),
    #[error("request header carries neither padding nor payload")]
    EmptyHeader,
    #[error("header does not fit its chunk")]
    Truncated,
    #[error("response is for another request")]
    RequestSalt,
    #[error("chunk length out of range")]
    Length,
    #[error("nonce counter exhausted")]
    NonceExhausted,
}

impl ProtocolError {
    /// Stable short name for counters.
    #[must_use]
    pub const fn kind(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::HeaderType(_) => "header_type",
            Self::Timestamp(_) => "timestamp",
            Self::Replay => "replay",
            Self::ReplayPoolFull => "replay_pool_full",
            Self::Address => "address",
            Self::Padding(_) => "padding",
            Self::EmptyHeader => "empty_header",
            Self::Truncated => "truncated",
            Self::RequestSalt => "request_salt",
            Self::Length => "length",
            Self::NonceExhausted => "nonce_exhausted",
        }
    }
}
