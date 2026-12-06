//! QUIC Initial packets (RFC 9000, RFC 9001; v2 RFC 9369): removing the
//! Initial protection, whose keys depend only on the client's destination
//! connection ID, and reassembling the CRYPTO stream far enough to read the
//! `ClientHello`. A hello may span several packets and datagrams, and its
//! CRYPTO frames may come in any order.

use ring::{
    aead::{self, AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey, quic::HeaderProtectionKey},
    hkdf,
};

use crate::sniff::{Seen, client_hello, host_name};

/// Longest `ClientHello` reassembled. Post-quantum key shares put real ones
/// near 2 KiB; this bounds a sniffer's memory.
pub const MAX_HELLO: usize = 16 * 1024;
const MAX_CID: usize = 20;
const SAMPLE_LEN: usize = 16;

/// Outcome of feeding one more datagram to a [`QuicSniffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicProgress {
    /// No datagram so far held a QUIC Initial packet that decrypts.
    NotQuic,
    /// QUIC, but the `ClientHello` is not complete yet.
    NeedMore,
    /// QUIC with a complete `ClientHello`: its lowercase server name, if it
    /// has a usable one.
    Done(Option<Box<str>>),
}

/// Reads the server name from a client's QUIC Initial packets, one datagram
/// at a time. Once a datagram held an authentic Initial, later datagrams that
/// do not (other connections, garbage) are ignored rather than reported.
pub struct QuicSniffer {
    conn: Option<Conn>,
    hello: Hello,
    /// Decryption happens in place; reused between packets.
    scratch: Vec<u8>,
}

impl std::fmt::Debug for QuicSniffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicSniffer")
            .field("version", &self.conn.as_ref().map(|c| c.version))
            .field("reassembled", &self.hello.prefix)
            .finish_non_exhaustive()
    }
}

impl Default for QuicSniffer {
    fn default() -> Self {
        Self::new()
    }
}

impl QuicSniffer {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            conn: None,
            hello: Hello {
                stream: Vec::new(),
                filled: Vec::new(),
                prefix: 0,
            },
            scratch: Vec::new(),
        }
    }

    pub fn push(&mut self, datagram: &[u8]) -> QuicProgress {
        let mut rest = datagram;
        // Coalesced packets (RFC 9000 12.2): each long header carries its
        // length; a short header runs to the end of the datagram.
        while let Some((len, initial)) = long_header(rest) {
            if let Some(initial) = initial {
                self.packet(&rest[..len], &initial);
            }
            rest = &rest[len..];
        }
        if self.conn.is_none() {
            return QuicProgress::NotQuic;
        }
        self.hello.outcome()
    }

    fn packet(&mut self, packet: &[u8], initial: &Initial<'_>) {
        let derived = match &self.conn {
            None => Keys::derive(initial.version, initial.dcid),
            Some(_) => None,
        };
        let keys = match (&self.conn, &derived) {
            (Some(conn), _) if conn.version == initial.version && conn.dcid() == initial.dcid => {
                &conn.keys
            }
            (None, Some(keys)) => keys,
            // Another connection's Initial (the first one decides), or no keys.
            _ => return,
        };
        let Some(payload) = open(keys, &mut self.scratch, packet, initial.pn_offset) else {
            return;
        };
        crypto_frames(payload, &mut self.hello);
        if let Some(derived) = derived {
            let mut dcid = [0; MAX_CID];
            dcid[..initial.dcid.len()].copy_from_slice(initial.dcid);
            self.conn = Some(Conn {
                version: initial.version,
                dcid,
                dcid_len: initial.dcid.len(),
                keys: derived,
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Draft29,
    V1,
    V2,
}

impl Version {
    const fn from_wire(v: u32) -> Option<Self> {
        match v {
            0xff00_001d => Some(Self::Draft29),
            0x0000_0001 => Some(Self::V1),
            0x6b33_43cf => Some(Self::V2),
            _ => None,
        }
    }

    /// Long header packet type of Initial (v2 renumbered them) and Retry.
    const fn types(self) -> (u8, u8) {
        match self {
            Self::Draft29 | Self::V1 => (0, 3),
            Self::V2 => (1, 0),
        }
    }

    const fn salt(self) -> &'static [u8; 20] {
        match self {
            Self::Draft29 => &[
                0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61,
                0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99,
            ],
            Self::V1 => &[
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Self::V2 => &[
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    const fn label_prefix(self) -> &'static [u8] {
        match self {
            Self::Draft29 | Self::V1 => b"quic ",
            Self::V2 => b"quicv2 ",
        }
    }
}

struct Conn {
    version: Version,
    dcid: [u8; MAX_CID],
    dcid_len: usize,
    keys: Keys,
}

impl Conn {
    fn dcid(&self) -> &[u8] {
        &self.dcid[..self.dcid_len]
    }
}

/// Client Initial keys (RFC 9001 5.2).
struct Keys {
    packet: LessSafeKey,
    iv: [u8; 12],
    header: HeaderProtectionKey,
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3 HKDF-Expand-Label with an empty context.
fn expand_label(prk: &hkdf::Prk, prefix: &[u8], name: &[u8], out: &mut [u8]) -> Option<()> {
    let len = u16::try_from(out.len()).ok()?.to_be_bytes();
    let label_len = [u8::try_from(6 + prefix.len() + name.len()).ok()?];
    let info: [&[u8]; 6] = [&len, &label_len, b"tls13 ", prefix, name, &[0]];
    prk.expand(&info, Len(out.len())).ok()?.fill(out).ok()
}

impl Keys {
    fn derive(version: Version, dcid: &[u8]) -> Option<Self> {
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, version.salt()).extract(dcid);
        let mut secret = [0; 32];
        expand_label(&initial, b"", b"client in", &mut secret)?;
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
        let prefix = version.label_prefix();
        let (mut key, mut iv, mut hp) = ([0; 16], [0; 12], [0; 16]);
        expand_label(&client, prefix, b"key", &mut key)?;
        expand_label(&client, prefix, b"iv", &mut iv)?;
        expand_label(&client, prefix, b"hp", &mut hp)?;
        Some(Self {
            packet: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
            iv,
            header: HeaderProtectionKey::new(&aead::quic::AES_128, &hp).ok()?,
        })
    }
}

/// The parts of an Initial packet needed to open it.
struct Initial<'a> {
    version: Version,
    dcid: &'a [u8],
    /// Offset of the packet number, where the protected part starts.
    pn_offset: usize,
}

/// The length of the long-header packet at the start of `d`, and its parts if
/// it is an Initial of a supported version. `None`: not a long header, or one
/// whose length cannot be known (version negotiation, Retry, unknown version).
fn long_header(d: &[u8]) -> Option<(usize, Option<Initial<'_>>)> {
    let mut c = Cursor(d);
    let first = c.u8()?;
    // Header form and fixed bit; a client cannot grease the fixed bit before
    // it has seen the server's transport parameters.
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = Version::from_wire(u32::from_be_bytes(c.take(4)?.try_into().ok()?))?;
    let dcid = c.vec8()?;
    let scid = c.vec8()?;
    if dcid.len() > MAX_CID || scid.len() > MAX_CID {
        return None;
    }
    let kind = (first >> 4) & 3;
    let (initial, retry) = version.types();
    if kind == retry {
        return None;
    }
    if kind == initial {
        let token = c.varint()?;
        c.take(usize::try_from(token).ok()?)?;
    }
    let length = usize::try_from(c.varint()?).ok()?;
    let pn_offset = d.len() - c.0.len();
    let end = pn_offset
        .checked_add(length)
        .filter(|&end| end <= d.len())?;
    let parts = (kind == initial).then_some(Initial {
        version,
        dcid,
        pn_offset,
    });
    Some((end, parts))
}

/// Removes header protection and decrypts `packet` into `scratch`; the
/// plaintext frames, or `None` if the packet is not authentic.
fn open<'s>(
    keys: &Keys,
    scratch: &'s mut Vec<u8>,
    packet: &[u8],
    pn_offset: usize,
) -> Option<&'s [u8]> {
    // The sample assumes a 4-byte packet number (RFC 9001 5.4.2).
    let sample = packet.get(pn_offset + 4..pn_offset + 4 + SAMPLE_LEN)?;
    let mask = keys.header.new_mask(sample).ok()?;
    scratch.clear();
    scratch.extend_from_slice(packet);
    scratch[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(scratch[0] & 3) + 1;
    let mut pn = 0u64;
    for (byte, m) in scratch[pn_offset..pn_offset + pn_len]
        .iter_mut()
        .zip(&mask[1..])
    {
        *byte ^= m;
        pn = pn << 8 | u64::from(*byte);
    }
    // A client's first packets are numbered from 0, so the truncated number
    // is the full one.
    let mut nonce = keys.iv;
    for (n, p) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= p;
    }
    // A body shorter than the tag fails to open.
    let (header, body) = scratch.split_at_mut(pn_offset + pn_len);
    let plain = keys
        .packet
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&*header),
            body,
        )
        .ok()?;
    Some(plain)
}

/// Collects the CRYPTO frames of an Initial payload. Frames not allowed in
/// Initial packets end the walk; what came before them is kept.
fn crypto_frames(payload: &[u8], hello: &mut Hello) {
    let mut c = Cursor(payload);
    while let Some(kind) = c.u8() {
        let ok = match kind {
            // PADDING, PING
            0x00 | 0x01 => Some(()),
            // ACK, ACK with ECN counts
            0x02 | 0x03 => skip_ack(&mut c, kind == 0x03),
            // CRYPTO
            0x06 => (|| {
                let offset = c.varint()?;
                let len = usize::try_from(c.varint()?).ok()?;
                hello.write(offset, c.take(len)?);
                Some(())
            })(),
            // CONNECTION_CLOSE (transport)
            0x1c => (|| {
                c.varint()?;
                c.varint()?;
                let len = usize::try_from(c.varint()?).ok()?;
                c.take(len).map(drop)
            })(),
            _ => None,
        };
        if ok.is_none() {
            return;
        }
    }
}

fn skip_ack(c: &mut Cursor<'_>, ecn: bool) -> Option<()> {
    c.varint()?; // largest acknowledged
    c.varint()?; // delay
    let ranges = c.varint()?;
    c.varint()?; // first range
    // Each range takes at least two bytes, so a forged count ends with the data.
    for _ in 0..ranges {
        c.varint()?;
        c.varint()?;
    }
    if ecn {
        for _ in 0..3 {
            c.varint()?;
        }
    }
    Some(())
}

/// The start of the CRYPTO stream, as far as it has arrived.
struct Hello {
    stream: Vec<u8>,
    /// One bit per byte of `stream` that has arrived.
    filled: Vec<u64>,
    /// Length of the contiguous part from offset 0.
    prefix: usize,
}

impl Hello {
    fn write(&mut self, offset: u64, data: &[u8]) {
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if start >= MAX_HELLO {
            return;
        }
        let end = start.saturating_add(data.len()).min(MAX_HELLO);
        if end > self.stream.len() {
            self.stream.resize(end, 0);
            self.filled.resize(end.div_ceil(64), 0);
        }
        self.stream[start..end].copy_from_slice(&data[..end - start]);
        for i in start..end {
            self.filled[i / 64] |= 1 << (i % 64);
        }
        while self.prefix < self.stream.len()
            && self.filled[self.prefix / 64] & (1 << (self.prefix % 64)) != 0
        {
            self.prefix += 1;
        }
    }

    /// `Done(None)`: complete but without a usable name, not a `ClientHello`
    /// at all, or too large to reassemble.
    fn outcome(&self) -> QuicProgress {
        let s = &self.stream[..self.prefix];
        let Some(header) = s.get(..4) else {
            return QuicProgress::NeedMore;
        };
        if header[0] != 1 {
            return QuicProgress::Done(None);
        }
        let len = 4
            + (usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]));
        if len > MAX_HELLO {
            return QuicProgress::Done(None);
        }
        match s.get(..len) {
            Some(message) => {
                QuicProgress::Done(client_hello(message).and_then(Seen::host).map(host_name))
            }
            None => QuicProgress::NeedMore,
        }
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    /// RFC 9000 16: the top two bits give the length.
    fn varint(&mut self) -> Option<u64> {
        let first = self.u8()?;
        let rest = self.take((1 << (first >> 6)) - 1)?;
        Some(
            rest.iter()
                .fold(u64::from(first & 0x3f), |v, &b| v << 8 | u64::from(b)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StreamProgress, sniff_stream};

    struct Case {
        name: String,
        host: String,
        datagrams: Vec<Vec<u8>>,
    }

    fn cases() -> Vec<Case> {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../tests/data/quic.json")).unwrap();
        let hex = |s: &str| {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        data["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| Case {
                name: c["name"].as_str().unwrap().into(),
                host: c["host"].as_str().unwrap().into(),
                datagrams: c["datagrams"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| hex(d.as_str().unwrap()))
                    .collect(),
            })
            .collect()
    }

    /// Feeds `order` and returns how many datagrams it took.
    fn run(case: &Case, order: impl Iterator<Item = usize>) -> usize {
        let mut sniffer = QuicSniffer::new();
        for (n, i) in order.enumerate() {
            match sniffer.push(&case.datagrams[i]) {
                QuicProgress::Done(host) => {
                    assert_eq!(host.as_deref(), Some(&*case.host), "{}", case.name);
                    return n + 1;
                }
                QuicProgress::NeedMore => {}
                QuicProgress::NotQuic => panic!("{}: datagram {i} not QUIC", case.name),
            }
        }
        panic!("{}: hello incomplete", case.name);
    }

    #[test]
    fn known_clients() {
        for case in cases() {
            let n = case.datagrams.len();
            let used = run(&case, 0..n);
            // Out of order: the CRYPTO stream is reassembled by offset.
            run(&case, (0..n).rev());
            run(&case, (0..n).cycle().skip(1).take(n));
            let one_shot = QuicSniffer::new().push(&case.datagrams[0]);
            let expect = if used == 1 {
                QuicProgress::Done(Some(case.host.clone().into()))
            } else {
                QuicProgress::NeedMore
            };
            assert_eq!(one_shot, expect, "{}", case.name);
            assert_eq!(
                sniff_stream(&case.datagrams[0], &[]),
                StreamProgress::Unknown
            );
        }
    }

    #[test]
    fn coalesced_datagram() {
        let case = cases().into_iter().find(|c| c.name == "curl").unwrap();
        let joined: Vec<u8> = case.datagrams.concat();
        assert_eq!(
            QuicSniffer::new().push(&joined),
            QuicProgress::Done(Some(case.host.into()))
        );
    }

    #[test]
    fn tampered_or_truncated_is_not_quic() {
        let case = cases().into_iter().find(|c| c.name == "rfc9001").unwrap();
        let packet = &case.datagrams[0];
        for i in [0, 5, 30, 600, packet.len() - 1] {
            let mut bad = packet.clone();
            bad[i] ^= 0x10;
            assert_eq!(
                QuicSniffer::new().push(&bad),
                QuicProgress::NotQuic,
                "byte {i}"
            );
        }
        for cut in 0..packet.len() {
            assert_eq!(
                QuicSniffer::new().push(&packet[..cut]),
                QuicProgress::NotQuic
            );
        }
        let mut tls_record = vec![0x16, 3, 1, 0, 4];
        tls_record.extend_from_slice(&[1, 0, 0, 0]);
        assert_eq!(QuicSniffer::new().push(&tls_record), QuicProgress::NotQuic);
    }

    #[test]
    fn later_noise_is_ignored() {
        let case = cases().into_iter().find(|c| c.name == "chrome").unwrap();
        let mut sniffer = QuicSniffer::new();
        assert_eq!(sniffer.push(&case.datagrams[0]), QuicProgress::NeedMore);
        assert_eq!(sniffer.push(b"\x40short header"), QuicProgress::NeedMore);
        // Another connection's Initial does not mix into this one's stream.
        let other = cases().into_iter().find(|c| c.name == "rfc9001").unwrap();
        assert_eq!(sniffer.push(&other.datagrams[0]), QuicProgress::NeedMore);
        run(&case, 0..case.datagrams.len());
    }

    #[test]
    fn hello_reassembly_limits() {
        let mut hello = Hello {
            stream: Vec::new(),
            filled: Vec::new(),
            prefix: 0,
        };
        hello.write(4, &[0; 10]);
        assert_eq!(hello.outcome(), QuicProgress::NeedMore);
        hello.write(u64::MAX, &[1; 10]);
        hello.write(MAX_HELLO as u64 - 2, &[1; 10]);
        assert_eq!(hello.stream.len(), MAX_HELLO);
        // Handshake type 1, length past the cap.
        hello.write(0, &[1, 0xff, 0xff, 0xff]);
        assert_eq!(hello.prefix, 14);
        assert_eq!(hello.outcome(), QuicProgress::Done(None));
        hello.write(0, &[2]);
        assert_eq!(hello.outcome(), QuicProgress::Done(None));
    }

    fn empty_hello() -> Hello {
        Hello {
            stream: Vec::new(),
            filled: Vec::new(),
            prefix: 0,
        }
    }

    /// A `ClientHello` naming `sni`, padded to exactly `len` bytes.
    fn hello_of_len(sni: &str, len: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        let n = u16::try_from(sni.len()).unwrap();
        let mut sni_ext = vec![0, 0];
        sni_ext.extend_from_slice(&(n + 5).to_be_bytes());
        sni_ext.extend_from_slice(&(n + 3).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&n.to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());
        // Header 4, extensions length 2, padding extension header 4.
        let pad = len - 4 - body.len() - 2 - 4 - sni_ext.len();
        let mut ext = vec![0, 21];
        ext.extend_from_slice(&u16::try_from(pad).unwrap().to_be_bytes());
        ext.resize(ext.len() + pad, 0);
        ext.extend_from_slice(&sni_ext);
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut message = vec![1];
        message.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        assert_eq!(message.len(), len);
        message
    }

    #[test]
    fn hello_length_top_byte_counts() {
        let mut message = hello_of_len("x.test", 100);
        message[1] = 1;
        let mut hello = empty_hello();
        hello.write(0, &message);
        assert_eq!(hello.outcome(), QuicProgress::Done(None));
    }

    #[test]
    fn hello_up_to_the_cap() {
        let mut hello = empty_hello();
        hello.write(0, &hello_of_len("cap.test", MAX_HELLO));
        assert_eq!(hello.outcome(), QuicProgress::Done(Some("cap.test".into())));
        let mut hello = empty_hello();
        hello.write(0, &hello_of_len("cap.test", MAX_HELLO + 1));
        assert_eq!(hello.outcome(), QuicProgress::Done(None));
        // A contiguous prefix ending on a bitmap word boundary.
        let mut hello = empty_hello();
        hello.write(0, &[1; 64]);
        assert_eq!(hello.prefix, 64);
        hello.write(64, &[1; 64]);
        assert_eq!(hello.prefix, 128);
    }

    #[test]
    fn frames_allowed_in_initial_packets() {
        let crypto = [0x06, 0x00, 0x03, b'a', b'b', b'c'];
        let collected = |frames: &[u8]| {
            let mut hello = empty_hello();
            let mut payload = frames.to_vec();
            payload.extend_from_slice(&crypto);
            crypto_frames(&payload, &mut hello);
            hello.stream[..hello.prefix].to_vec()
        };
        // PADDING, PING; ACK with one extra range; ACK with ECN counts;
        // CONNECTION_CLOSE with a two-byte reason.
        let ack = [0x02, 0x05, 0x00, 0x01, 0x00, 0x01, 0x01];
        let ack_ecn = [0x03, 0x05, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03];
        let close = [0x1c, 0x0a, 0x00, 0x02, b'x', b'y'];
        for frames in [&[0x00, 0x01][..], &ack, &ack_ecn, &close] {
            assert_eq!(collected(frames), b"abc", "{frames:?}");
        }
        // A frame not allowed in Initial packets ends the walk.
        assert_eq!(collected(&[0x08]), b"");
        // A forged range count ends with the data.
        assert_eq!(
            collected(&[0x02, 0x05, 0x00, 0xbf, 0xff, 0xff, 0xff, 0x00]),
            b""
        );
    }

    #[test]
    fn long_headers() {
        let header = |first: u8, version: u32, dcid: usize, scid: usize| {
            let mut d = vec![first];
            d.extend_from_slice(&version.to_be_bytes());
            d.push(u8::try_from(dcid).unwrap());
            d.resize(d.len() + dcid, 0xaa);
            d.push(u8::try_from(scid).unwrap());
            d.resize(d.len() + scid, 0xbb);
            if first & 0x30 == 0 || version == 0x6b33_43cf && first & 0x30 == 0x10 {
                d.push(0); // token length
            }
            d.extend_from_slice(&[0x40, 30]); // length
            let pn_offset = d.len();
            d.resize(pn_offset + 30, 0);
            (d, pn_offset)
        };
        for version in [0xff00_001d, 0x0000_0001] {
            let (d, pn_offset) = header(0xc0, version, 8, 0);
            let (len, initial) = long_header(&d).unwrap();
            let initial = initial.unwrap();
            assert_eq!(
                (len, initial.pn_offset, initial.dcid),
                (d.len(), pn_offset, &[0xaa; 8][..])
            );
        }
        // QUIC v2 renumbered the types: 0x10 is Initial, 0x00 Retry.
        let (d, _) = header(0xd0, 0x6b33_43cf, 8, 0);
        assert!(long_header(&d).unwrap().1.is_some());
        assert!(long_header(&header(0xc0, 0x6b33_43cf, 8, 0).0).is_none());
        // A v1 Handshake packet: its length is known, it is not an Initial.
        let (d, _) = header(0xe0, 1, 8, 8);
        assert_eq!(
            long_header(&d).map(|(len, i)| (len, i.is_some())),
            Some((d.len(), false))
        );
        // Connection IDs are at most 20 bytes; the fixed bit must be set.
        assert!(long_header(&header(0xc0, 1, 20, 20).0).is_some());
        assert!(long_header(&header(0xc0, 1, 21, 0).0).is_none());
        assert!(long_header(&header(0xc0, 1, 0, 21).0).is_none());
        assert!(long_header(&header(0x80, 1, 8, 0).0).is_none());
        assert!(long_header(&header(0xc0, 2, 8, 0).0).is_none());
    }
}
