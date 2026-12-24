//! UDP packets: client encoder against server decoder, and every rejection path.

#![expect(clippy::unwrap_used, reason = "a failure here fails the test")]

use std::net::SocketAddr;

use ss2022::{
    Address, Method, ProtocolError, Psk, TAG_LEN,
    client::{open_server_packet, seal_client_packet},
    replay::PacketWindow,
    udp::{
        HeaderKey, SeparateHeader, ServerPacketHeader, SessionKey, open_client_packet,
        open_separate_header, seal_server_packet, server_prefix_len,
    },
};

const NOW: u64 = 1_700_000_000;
const METHODS: [Method; 2] = [Method::Aes128Gcm, Method::Aes256Gcm];
const CLIENT_SESSION: u64 = 0x0102_0304_0506_0708;
const SERVER_SESSION: u64 = 0x1112_1314_1516_1718;

fn psk(method: Method) -> Psk {
    Psk::new(method, &vec![0x33; method.key_len()]).unwrap()
}

fn client_packet(
    method: Method,
    packet_id: u64,
    target: &Address<'_>,
    padding: u16,
    payload: &[u8],
    now: u64,
) -> Vec<u8> {
    let psk = psk(method);
    seal_client_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, CLIENT_SESSION),
        SeparateHeader {
            session_id: CLIENT_SESSION,
            packet_id,
        },
        target,
        padding,
        payload,
        now,
    )
}

fn server_open(
    method: Method,
    packet: &mut [u8],
    now: u64,
) -> Result<(SeparateHeader, String, Vec<u8>), ProtocolError> {
    let psk = psk(method);
    let header = open_separate_header(&HeaderKey::new(&psk), packet)?;
    let session = SessionKey::new(&psk, header.session_id);
    let opened = open_client_packet(&session, packet, now)?;
    Ok((header, opened.target.to_string(), opened.payload.to_vec()))
}

#[test]
fn client_packet_round_trip() {
    for method in METHODS {
        for padding in [0, 7] {
            let mut packet = client_packet(
                method,
                42,
                &Address::Domain("dns.example", 53),
                padding,
                b"query",
                NOW,
            );
            let (header, target, payload) = server_open(method, &mut packet, NOW).unwrap();
            assert_eq!(
                header,
                SeparateHeader {
                    session_id: CLIENT_SESSION,
                    packet_id: 42
                }
            );
            assert_eq!(
                (target.as_str(), payload.as_slice()),
                ("dns.example:53", &b"query"[..])
            );
        }
    }
}

#[test]
fn empty_payload_is_allowed() {
    let mut packet = client_packet(
        Method::Aes128Gcm,
        0,
        &Address::Ip("192.0.2.9:9".parse().unwrap()),
        0,
        b"",
        NOW,
    );
    let (_, _, payload) = server_open(Method::Aes128Gcm, &mut packet, NOW).unwrap();
    assert_eq!(payload, Vec::<u8>::new());
}

#[test]
fn server_packet_round_trip() {
    for method in METHODS {
        let psk = psk(method);
        let key = HeaderKey::new(&psk);
        let source: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
        let payload = b"answer";
        for padding in [0, 5] {
            let header = ServerPacketHeader {
                separate: SeparateHeader {
                    session_id: SERVER_SESSION,
                    packet_id: 9,
                },
                client_session_id: CLIENT_SESSION,
                source,
                padding_len: padding,
            };
            let prefix = server_prefix_len(source, padding);
            let mut buf = vec![0u8; prefix + payload.len() + TAG_LEN];
            buf[prefix..prefix + payload.len()].copy_from_slice(payload);
            seal_server_packet(
                &key,
                &SessionKey::new(&psk, SERVER_SESSION),
                &header,
                NOW,
                &mut buf,
            );

            let opened = open_server_packet(&key, &psk, &mut buf, NOW).unwrap();
            assert_eq!(opened.separate, header.separate);
            assert_eq!(opened.client_session_id, CLIENT_SESSION);
            assert_eq!(opened.source, Address::Ip(source));
            assert_eq!(opened.payload, payload);
        }
    }
}

#[test]
fn server_packet_is_not_accepted_as_client_packet() {
    let method = Method::Aes128Gcm;
    let psk = psk(method);
    let source: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let header = ServerPacketHeader {
        separate: SeparateHeader {
            session_id: SERVER_SESSION,
            packet_id: 1,
        },
        client_session_id: CLIENT_SESSION,
        source,
        padding_len: 0,
    };
    let prefix = server_prefix_len(source, 0);
    let mut buf = vec![0u8; prefix + 4 + TAG_LEN];
    seal_server_packet(
        &HeaderKey::new(&psk),
        &SessionKey::new(&psk, SERVER_SESSION),
        &header,
        NOW,
        &mut buf,
    );
    assert_eq!(
        server_open(method, &mut buf, NOW).unwrap_err(),
        ProtocolError::HeaderType(1)
    );
}

#[test]
fn tampering_anywhere_fails_authentication() {
    let method = Method::Aes128Gcm;
    let packet = client_packet(
        method,
        1,
        &Address::Domain("a.example", 443),
        0,
        b"data",
        NOW,
    );
    for i in 0..packet.len() {
        let mut tampered = packet.clone();
        tampered[i] ^= 0x80;
        assert_eq!(
            server_open(method, &mut tampered, NOW).unwrap_err(),
            ProtocolError::Auth,
            "byte {i}"
        );
    }
}

#[test]
fn timestamp_window_is_thirty_seconds() {
    let method = Method::Aes256Gcm;
    for (sent, ok) in [
        (NOW - 30, true),
        (NOW + 30, true),
        (NOW - 31, false),
        (NOW + 31, false),
    ] {
        let mut packet =
            client_packet(method, 1, &Address::Domain("a.example", 443), 0, b"x", sent);
        assert_eq!(
            server_open(method, &mut packet, NOW).is_ok(),
            ok,
            "sent {sent}"
        );
    }
}

#[test]
fn truncated_packets_are_rejected() {
    let method = Method::Aes128Gcm;
    let packet = client_packet(method, 1, &Address::Domain("a.example", 443), 0, b"x", NOW);
    for len in [0, 15, 16, 31] {
        let mut short = packet[..len].to_vec();
        assert_eq!(
            server_open(method, &mut short, NOW).unwrap_err(),
            ProtocolError::Truncated,
            "len {len}"
        );
    }
}

/// SIP022 3.2.4: window and last-seen address change only after full validation.
#[test]
fn window_commits_only_after_validation() {
    let method = Method::Aes128Gcm;
    let psk = psk(method);
    let key = HeaderKey::new(&psk);
    let session = SessionKey::new(&psk, CLIENT_SESSION);
    let mut window = PacketWindow::new();

    // A stale packet: the header decrypts, the packet ID is new, but the body is too old.
    let mut stale = client_packet(
        method,
        5,
        &Address::Domain("a.example", 443),
        0,
        b"x",
        NOW - 100,
    );
    let header = open_separate_header(&key, &mut stale).unwrap();
    assert!(window.check(header.packet_id));
    assert!(open_client_packet(&session, &mut stale, NOW).is_err());
    // Not committed: the same ID in a fresh packet is still accepted.
    let mut fresh = client_packet(method, 5, &Address::Domain("a.example", 443), 0, b"x", NOW);
    let header = open_separate_header(&key, &mut fresh).unwrap();
    assert!(window.check(header.packet_id));
    open_client_packet(&session, &mut fresh, NOW).unwrap();
    assert!(window.commit(header.packet_id));
    // Replaying the accepted packet is caught by the window.
    let mut replay = client_packet(method, 5, &Address::Domain("a.example", 443), 0, b"x", NOW);
    let header = open_separate_header(&key, &mut replay).unwrap();
    assert!(!window.check(header.packet_id));
}

#[test]
fn key_debug_hides_key_material() {
    let psk = psk(Method::Aes128Gcm);
    assert_eq!(format!("{:?}", HeaderKey::new(&psk)), "HeaderKey");
    assert_eq!(
        format!("{:?}", SessionKey::new(&psk, CLIENT_SESSION)),
        "SessionKey"
    );
}
