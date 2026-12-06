//! Property tests: round trips over arbitrary inputs, and no panics on arbitrary bytes.

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, SocketAddr};

use proptest::prelude::*;
use ss2022::{
    Address, MAX_TIME_DIFF, Method, ProtocolError, Psk, Salt, TAG_LEN,
    client::{RequestSealer, open_response_head, open_server_packet},
    replay::SaltPool,
    tcp::{Chunk, ChunkSealer, RequestHead, ResponseSealer, request_fixed_len, response_fixed_len},
    udp::{
        HeaderKey, SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet,
        open_separate_header, seal_server_packet, server_prefix_len,
    },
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
        padding in 0u16..=900,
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

    /// The response header leaves with the first chunk, and every chunk length
    /// the writer accepts reads back intact.
    #[test]
    fn response_round_trip(
        method in method_strategy(),
        lens in prop::collection::vec(prop_oneof![1usize..=64, 0xFF00usize..=0xFFFF], 1..4),
    ) {
        let psk = Psk::new(method, &vec![3u8; method.key_len()]).unwrap();
        let request_salt = Salt::new(&vec![7u8; method.salt_len()]);
        let mut sealer = ResponseSealer::new(&psk, Salt::new(&vec![9u8; method.salt_len()]), request_salt);
        let mut wire = Vec::new();
        for (i, &len) in lens.iter().enumerate() {
            let prefix = sealer.prefix_len();
            let start = wire.len();
            wire.resize(start + prefix + len + TAG_LEN, 0);
            wire[start + prefix..start + prefix + len].fill(u8::try_from(i).unwrap());
            sealer.seal(&mut wire[start..], NOW).unwrap();
        }

        let (head, mut rest) = wire.split_at_mut(response_fixed_len(method));
        let mut reader = open_response_head(&psk, head, &request_salt, NOW).unwrap();
        let mut received = Vec::new();
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at_mut(reader.needed());
            if let Chunk::Payload(plain) = reader.open(chunk).unwrap() {
                let fill = plain.first().copied();
                received.push((plain.len(), fill, plain.iter().all(|&b| Some(b) == fill)));
            }
            rest = tail;
        }
        let expected: Vec<_> = lens.iter().enumerate().map(|(i, &len)| (len, Some(u8::try_from(i).unwrap()), true)).collect();
        prop_assert_eq!(received, expected);
        prop_assert!(reader.at_boundary());
    }

    /// Any source address and padding round-trip through a server packet.
    #[test]
    fn server_packet_round_trip(
        method in method_strategy(),
        ip in any::<IpAddr>(),
        port in any::<u16>(),
        padding in 0u16..=1500,
        client_session_id in any::<u64>(),
        payload in prop::collection::vec(any::<u8>(), 0..1500),
    ) {
        let psk = Psk::new(method, &vec![5u8; method.key_len()]).unwrap();
        let key = HeaderKey::new(&psk);
        let source = SocketAddr::new(ip, port);
        let header = ServerPacketHeader {
            separate: SeparateHeader { session_id: 0x5e55_1011, packet_id: 3 },
            client_session_id,
            source,
            padding_len: padding,
        };
        let prefix = server_prefix_len(source, padding);
        let mut buf = vec![0u8; prefix + payload.len() + TAG_LEN];
        buf[prefix..prefix + payload.len()].copy_from_slice(&payload);
        seal_server_packet(&key, &SessionKey::new(&psk, header.separate.session_id), &header, NOW, &mut buf);

        let opened = open_server_packet(&key, &psk, &mut buf, NOW).unwrap();
        prop_assert_eq!(opened.separate, header.separate);
        prop_assert_eq!(opened.client_session_id, client_session_id);
        prop_assert_eq!(opened.source, Address::Ip(source));
        prop_assert_eq!(opened.payload, payload.as_slice());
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
