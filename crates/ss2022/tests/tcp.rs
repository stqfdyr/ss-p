//! TCP streams: client encoder against server decoder, and every rejection path.

#![expect(clippy::unwrap_used, reason = "a failure here fails the test")]

use std::time::Instant;

use ss2022::{
    Address, MAX_PADDING_LEN, Method, ProtocolError, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head},
    replay::SaltPool,
    tcp::{
        Chunk, ChunkReader, ChunkSealer, RequestHead, ResponseSealer, request_fixed_len,
        response_fixed_len,
    },
};

const NOW: u64 = 1_700_000_000;
const METHODS: [Method; 2] = [Method::Aes128Gcm, Method::Aes256Gcm];

fn psk(method: Method) -> Psk {
    Psk::new(method, &vec![0x11; method.key_len()]).unwrap()
}

fn salt(method: Method, fill: u8) -> Salt {
    Salt::new(&vec![fill; method.salt_len()])
}

/// Client head bytes: salt, fixed chunk, variable chunk.
fn request_head(
    method: Method,
    target: &Address<'_>,
    padding: u16,
    payload: &[u8],
    now: u64,
) -> (Vec<u8>, ChunkSealer) {
    let mut out = Vec::new();
    let sealer = RequestSealer::new(&psk(method), salt(method, 7))
        .seal_head(target, padding, payload, now, &mut out)
        .unwrap();
    (out, sealer)
}

/// Server side of the handshake on a complete head.
fn accept(
    method: Method,
    head: &mut [u8],
) -> Result<(String, u16, Vec<u8>, ChunkReader), ProtocolError> {
    let fixed_len = request_fixed_len(method);
    let (fixed, variable) = head.split_at_mut(fixed_len);
    let request = RequestHead::open(&psk(method), fixed, NOW)?;
    assert_eq!(request.variable_chunk_len(), variable.len());
    let (request, reader) = request.open_variable(variable)?;
    Ok((
        request.target.to_string(),
        request.padding_len,
        request.initial_payload.to_vec(),
        reader,
    ))
}

#[test]
fn request_round_trip() {
    for method in METHODS {
        let target = Address::Domain("example.com", 443);
        let (mut head, mut sealer) = request_head(method, &target, 0, b"hello", NOW);
        let (shown, padding, payload, mut reader) = accept(method, &mut head).unwrap();
        assert_eq!(
            (shown.as_str(), padding, payload.as_slice()),
            ("example.com:443", 0, &b"hello"[..])
        );
        assert!(reader.at_boundary());

        let largest = vec![0xaa; 0xFFFF];
        for body in [&b"x"[..], &largest[..]] {
            let mut chunk =
                vec![0u8; ChunkSealer::PREFIX_LEN + body.len() + ChunkSealer::SUFFIX_LEN];
            chunk[ChunkSealer::PREFIX_LEN..ChunkSealer::PREFIX_LEN + body.len()]
                .copy_from_slice(body);
            sealer.seal(&mut chunk).unwrap();
            let (length, payload) = chunk.split_at_mut(reader.needed());
            assert_eq!(reader.open(length).unwrap(), Chunk::Length(body.len()));
            // A stream that ends here is truncated, not finished.
            assert!(!reader.at_boundary());
            assert_eq!(reader.needed(), payload.len());
            assert_eq!(
                reader.open(payload).unwrap(),
                Chunk::Payload(body.to_vec().as_mut_slice())
            );
            assert!(reader.at_boundary());
        }
    }
}

#[test]
fn padding_only_request_is_accepted() {
    for method in METHODS {
        let (mut head, _) = request_head(
            method,
            &Address::Ip("192.0.2.1:22".parse().unwrap()),
            MAX_PADDING_LEN,
            b"",
            NOW,
        );
        let (_, padding, payload, _) = accept(method, &mut head).unwrap();
        assert_eq!((padding, payload.len()), (MAX_PADDING_LEN, 0));
    }
}

#[test]
fn response_round_trip() {
    for method in METHODS {
        let psk = psk(method);
        let request_salt = salt(method, 7);
        let mut sealer = ResponseSealer::new(&psk, salt(method, 9), request_salt);

        let first = b"first response bytes";
        let prefix = sealer.prefix_len();
        assert_eq!(prefix, response_fixed_len(method));
        let mut buf = vec![0u8; prefix + first.len() + TAG_LEN];
        buf[prefix..prefix + first.len()].copy_from_slice(first);
        sealer.seal(&mut buf, NOW).unwrap();

        let (head, rest) = buf.split_at_mut(response_fixed_len(method));
        let mut reader = open_response_head(&psk, head, &request_salt, NOW).unwrap();
        assert_eq!(
            reader.open(rest).unwrap(),
            Chunk::Payload(first.to_vec().as_mut_slice())
        );

        // Later chunks use the plain length prefix.
        assert_eq!(sealer.prefix_len(), ChunkSealer::PREFIX_LEN);
        let mut buf = vec![0u8; ChunkSealer::PREFIX_LEN + 3 + TAG_LEN];
        buf[ChunkSealer::PREFIX_LEN..ChunkSealer::PREFIX_LEN + 3].copy_from_slice(b"abc");
        sealer.seal(&mut buf, NOW).unwrap();
        let (length, payload) = buf.split_at_mut(ChunkSealer::PREFIX_LEN);
        assert_eq!(reader.open(length).unwrap(), Chunk::Length(3));
        assert_eq!(
            reader.open(payload).unwrap(),
            Chunk::Payload(b"abc".to_vec().as_mut_slice())
        );
    }
}

#[test]
fn response_header_waits_for_a_valid_payload() {
    let method = Method::Aes128Gcm;
    let mut sealer = ResponseSealer::new(&psk(method), salt(method, 9), salt(method, 7));
    let prefix = sealer.prefix_len();
    for payload_len in [0, 0x10000] {
        let mut buf = vec![0u8; prefix + payload_len + TAG_LEN];
        assert_eq!(
            sealer.seal(&mut buf, NOW).unwrap_err(),
            ProtocolError::Length
        );
        // Still owed: the header must leave with the first payload.
        assert_eq!(sealer.prefix_len(), response_fixed_len(method));
    }
}

#[test]
fn response_for_another_request_is_rejected() {
    let method = Method::Aes128Gcm;
    let psk = psk(method);
    let mut sealer = ResponseSealer::new(&psk, salt(method, 9), salt(method, 7));
    let mut buf = vec![0u8; sealer.prefix_len() + 1 + TAG_LEN];
    sealer.seal(&mut buf, NOW).unwrap();
    let head = &mut buf[..response_fixed_len(method)];
    assert_eq!(
        open_response_head(&psk, head, &salt(method, 8), NOW).unwrap_err(),
        ProtocolError::RequestSalt
    );
}

#[test]
fn every_tampered_byte_of_the_fixed_header_fails() {
    for method in METHODS {
        let (head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
        for i in 0..request_fixed_len(method) {
            let mut tampered = head.clone();
            tampered[i] ^= 0x01;
            let fixed = &mut tampered[..request_fixed_len(method)];
            assert_eq!(
                RequestHead::open(&psk(method), fixed, NOW).unwrap_err(),
                ProtocolError::Auth,
                "byte {i}"
            );
        }
    }
}

#[test]
fn wrong_psk_fails() {
    let method = Method::Aes256Gcm;
    let (mut head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
    let other = Psk::new(method, &[0x22; 32]).unwrap();
    let fixed = &mut head[..request_fixed_len(method)];
    assert_eq!(
        RequestHead::open(&other, fixed, NOW).unwrap_err(),
        ProtocolError::Auth
    );
}

#[test]
fn short_or_long_first_read_is_rejected() {
    let method = Method::Aes128Gcm;
    let (mut head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
    let fixed_len = request_fixed_len(method);
    for len in [0, 1, fixed_len - 1, fixed_len + 1] {
        assert_eq!(
            RequestHead::open(&psk(method), &mut head[..len], NOW).unwrap_err(),
            ProtocolError::Truncated,
            "len {len}"
        );
    }
}

#[test]
fn timestamp_window_is_thirty_seconds() {
    let method = Method::Aes128Gcm;
    for (sent, ok) in [
        (NOW - 30, true),
        (NOW + 30, true),
        (NOW - 31, false),
        (NOW + 31, false),
    ] {
        let (mut head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", sent);
        let result = RequestHead::open(&psk(method), &mut head[..request_fixed_len(method)], NOW);
        match (ok, result) {
            (true, Ok(_)) => {}
            (false, Err(ProtocolError::Timestamp(diff))) => assert_eq!(diff.unsigned_abs(), 31),
            (_, other) => panic!("sent {sent}: {other:?}"),
        }
    }
}

#[test]
fn empty_header_is_refused_by_the_encoder() {
    // The server side of this rule is tested in tcp.rs with a hand-made chunk.
    let sealer = RequestSealer::new(&psk(Method::Aes128Gcm), salt(Method::Aes128Gcm, 7));
    assert_eq!(
        sealer
            .seal_head(
                &Address::Domain("a.example", 80),
                0,
                b"",
                NOW,
                &mut Vec::new()
            )
            .unwrap_err(),
        ProtocolError::EmptyHeader
    );
}

#[test]
fn salt_pool_rejects_replayed_request() {
    let method = Method::Aes128Gcm;
    let (head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
    let now = Instant::now();
    let mut pool = SaltPool::new(16, now);
    for expected in [Ok(()), Err(ProtocolError::Replay)] {
        let mut copy = head.clone();
        let request =
            RequestHead::open(&psk(method), &mut copy[..request_fixed_len(method)], NOW).unwrap();
        assert_eq!(pool.check_and_insert(request.salt(), NOW, now), expected);
    }
}

#[test]
fn chunk_reader_rejects_wrong_sizes() {
    let method = Method::Aes128Gcm;
    let (mut head, _) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
    let (_, _, _, mut reader) = accept(method, &mut head).unwrap();
    assert_eq!(
        reader.open(&mut [0u8; 17]).unwrap_err(),
        ProtocolError::Length
    );
    assert_eq!(
        reader.open(&mut [0u8; 19]).unwrap_err(),
        ProtocolError::Length
    );
    assert_eq!(
        reader.open(&mut [0u8; 18]).unwrap_err(),
        ProtocolError::Auth
    );
}

#[test]
fn sealer_rejects_empty_and_oversized_payloads() {
    let method = Method::Aes128Gcm;
    let (_, mut sealer) = request_head(method, &Address::Domain("a.example", 80), 0, b"x", NOW);
    let overhead = ChunkSealer::PREFIX_LEN + ChunkSealer::SUFFIX_LEN;
    assert_eq!(
        sealer.seal(&mut vec![0u8; overhead]).unwrap_err(),
        ProtocolError::Length
    );
    assert_eq!(
        sealer.seal(&mut vec![0u8; overhead + 0x10000]).unwrap_err(),
        ProtocolError::Length
    );
    assert_eq!(
        sealer.seal(&mut vec![0u8; overhead - 1]).unwrap_err(),
        ProtocolError::Length
    );
}
