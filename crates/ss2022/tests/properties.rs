//! Property tests: round trips over arbitrary inputs, and no panics on arbitrary bytes.

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use ss2022::{
    Address, MAX_TIME_DIFF, Method, ProtocolError, Psk, Salt, TAG_LEN,
    client::RequestSealer,
    replay::SaltPool,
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

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// SIP022 3.1.5: a salt stays until the wall clock has read more than 60
    /// seconds past its arrival, however the clock steps in between. With a
    /// clock that never steps back this holds every replay that could still
    /// pass the timestamp check.
    #[test]
    fn salt_pool_holds_salts_for_sixty_seconds_of_wall_clock(
        steps in prop::collection::vec(-150i64..=150, 1..120),
    ) {
        let mut now: i64 = 1_000_000;
        let mut pool = SaltPool::new(usize::MAX, now.unsigned_abs());
        // Salt, arrival, highest reading since.
        let mut held: Vec<(Salt, i64, i64)> = Vec::new();
        for (n, step) in steps.into_iter().enumerate() {
            now += step;
            let clock = now.unsigned_abs();
            for (salt, arrival, highest) in &mut held {
                *highest = (*highest).max(now);
                if *highest <= *arrival + 60 {
                    prop_assert_eq!(
                        pool.check_and_insert(salt, clock),
                        Err(ProtocolError::Replay),
                        "salt from {} dropped at {}", arrival, now
                    );
                }
            }
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            let salt = Salt::new(&bytes);
            prop_assert_eq!(pool.check_and_insert(&salt, clock), Ok(()));
            held.push((salt, now, now));
        }
    }

    /// The consequence for replays, with a clock that only moves forward.
    #[test]
    fn salt_pool_refuses_every_acceptable_replay_on_a_forward_clock(
        steps in prop::collection::vec((0i64..=150, -30i64..=30), 1..120),
    ) {
        let max_diff = i64::try_from(MAX_TIME_DIFF).unwrap();
        let mut now: i64 = 1_000_000;
        let mut pool = SaltPool::new(usize::MAX, now.unsigned_abs());
        let mut accepted: Vec<(Salt, i64)> = Vec::new();
        for (n, (step, skew)) in steps.into_iter().enumerate() {
            now += step;
            let clock = now.unsigned_abs();
            for (salt, timestamp) in &accepted {
                if (timestamp - now).abs() <= max_diff {
                    prop_assert_eq!(
                        pool.check_and_insert(salt, clock),
                        Err(ProtocolError::Replay),
                        "replay of a request stamped {} accepted at {}", timestamp, now
                    );
                }
            }
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&n.to_le_bytes());
            let salt = Salt::new(&bytes);
            prop_assert_eq!(pool.check_and_insert(&salt, clock), Ok(()));
            accepted.push((salt, now + skew));
        }
    }
}
