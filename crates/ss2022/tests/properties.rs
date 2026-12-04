//! Property tests: round trips over arbitrary inputs, and no panics on arbitrary bytes.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use ss2022::{
    Address, Method, Psk, Salt, TAG_LEN,
    client::RequestSealer,
    tcp::{Chunk, ChunkSealer, RequestHead, request_fixed_len},
    udp::{HeaderKey, SessionKey, open_client_packet, open_separate_header},
};

const NOW: u64 = 1_700_000_000;

fn method_strategy() -> impl Strategy<Value = Method> {
    prop_oneof![Just(Method::Aes128Gcm), Just(Method::Aes256Gcm)]
}

fn domain_strategy() -> impl Strategy<Value = String> {
    "[a-z0-9.-]{1,255}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Any target, padding, initial payload and sequence of chunks survives the trip.
    #[test]
    fn stream_round_trip(
        method in method_strategy(),
        key in prop::collection::vec(any::<u8>(), 32),
        salt in prop::collection::vec(any::<u8>(), 32),
        domain in domain_strategy(),
        port in any::<u16>(),
        padding in 0usize..=900,
        initial in prop::collection::vec(any::<u8>(), 0..2000),
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..3000), 0..8),
    ) {
        prop_assume!(padding > 0 || !initial.is_empty());
        let psk = Psk::new(method, &key[..method.key_len()]).unwrap();
        let salt = Salt::new(&salt[..method.salt_len()]);
        let target = Address::Domain(&domain, port);

        let mut wire = Vec::new();
        let mut sealer = RequestSealer::new(&psk, salt).seal_head(&target, padding, &initial, NOW, &mut wire).unwrap();
        for chunk in &chunks {
            let start = wire.len();
            wire.resize(start + ChunkSealer::PREFIX_LEN + chunk.len() + ChunkSealer::SUFFIX_LEN, 0);
            wire[start + ChunkSealer::PREFIX_LEN..start + ChunkSealer::PREFIX_LEN + chunk.len()].copy_from_slice(chunk);
            sealer.seal(&mut wire[start..]).unwrap();
        }

        let fixed_len = request_fixed_len(method);
        let (fixed, rest) = wire.split_at_mut(fixed_len);
        let head = RequestHead::open(&psk, fixed, NOW).unwrap();
        let (variable, mut rest) = rest.split_at_mut(head.variable_chunk_len());
        let (request, mut reader) = head.open_variable(variable).unwrap();
        prop_assert_eq!(request.target, target);
        prop_assert_eq!(request.padding_len, padding);
        prop_assert_eq!(request.initial_payload, initial.as_slice());

        let mut received = Vec::new();
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at_mut(reader.needed());
            if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
                received.push(plain.to_vec());
            }
            rest = tail;
        }
        prop_assert_eq!(received, chunks);
    }

    /// Arbitrary bytes never panic the TCP head parser and never authenticate.
    #[test]
    fn random_tcp_heads_are_rejected(method in method_strategy(), mut bytes in prop::collection::vec(any::<u8>(), 0..128)) {
        let psk = Psk::new(method, &vec![9u8; method.key_len()]).unwrap();
        let fixed_len = request_fixed_len(method);
        let len = bytes.len().min(fixed_len);
        prop_assert!(RequestHead::open(&psk, &mut bytes[..len], NOW).is_err());
    }

    /// Arbitrary bytes never panic the UDP parser and never authenticate.
    #[test]
    fn random_udp_packets_are_rejected(method in method_strategy(), mut bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let psk = Psk::new(method, &vec![9u8; method.key_len()]).unwrap();
        let key = HeaderKey::new(&psk);
        if let Ok(header) = open_separate_header(&key, &mut bytes) {
            let session = SessionKey::new(&psk, header.session_id);
            prop_assert!(open_client_packet(&session, &mut bytes, NOW).is_err());
        } else {
            prop_assert!(bytes.len() < 16 + TAG_LEN);
        }
    }
}
