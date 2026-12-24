//! Known-answer vectors captured on the wire between shadowsocks-rust 1.25.0
//! `sslocal` and `ssserver`: an independent implementation, so a layout or
//! nonce mistake shared by our encoder and decoder still fails here.
//!
//! Each vector is one TCP connection and one UDP exchange through a SOCKS5
//! client to an echo server at `127.0.0.1:echo_port`.

#![expect(clippy::unwrap_used, reason = "a failure here fails the test")]

use std::net::SocketAddr;

use ss2022::{
    Address, Method, Psk, Salt,
    client::{open_response_head, open_server_packet},
    tcp::{Chunk, ChunkReader, RequestHead, request_fixed_len, response_fixed_len},
    udp::{HeaderKey, SessionKey, open_client_packet, open_separate_header},
};

const TCP_PAYLOAD: &[u8] = b"ss-p tcp vector";
const UDP_PAYLOAD: &[u8] = b"ss-p udp vector";

struct Vector {
    method: Method,
    key: &'static str,
    captured_at: u64,
    echo_port: u16,
    /// sslocal to ssserver, the whole TCP stream.
    request: &'static str,
    /// ssserver to sslocal, the whole TCP stream.
    response: &'static str,
    /// The first UDP datagram each way.
    client_packet: &'static str,
    server_packet: &'static str,
}

const VECTORS: [Vector; 2] = [
    Vector {
        method: Method::Aes128Gcm,
        key: "0102030405060708090a0b0c0d0e0f10",
        captured_at: 1_796_422_878,
        echo_port: 38999,
        request: concat!(
            "6ad593734ba16770f32680a16a5748d061eeb1578e0e72a310bdace1874ebab7",
            "f05f98f993c1c5adfd7afd708b5ea0e4fc70951a6e2407c81061050b2e0f8419",
            "2fb3a5c6d71270c82747f0bbe40d11ffc0c04d",
        ),
        response: concat!(
            "117ad5421a6db3cdbfefa97664d3ec1a8e53d3fb1c1a0f3f7b3f614df4416fe4",
            "7778f8b6c8886120d344221099d463e91f6d73997c99a4139b790957bba356c9",
            "d1fc5c71b631f9dfc58ece7b84153f68eb34596d5f0770a658fd",
        ),
        client_packet: concat!(
            "d07451c4cf04003923b428c18862c4a22143edd28a6a8efee22c863204ca1500",
            "d7df38276fa97359cd1cfc8d1d71499c3b5295dea2a603e4af9b76090bd98e38",
            "ac",
        ),
        server_packet: concat!(
            "65a0f08a56376c472eaced4ab5e187e1ef473df7c2cca0062ae353b3afa66f4c",
            "feabd08eb585253504bb41a58ebbd1138a4a9204d1dd880afc9860db654ca0b7",
            "d4b9aba02f9121f302",
        ),
    },
    Vector {
        method: Method::Aes256Gcm,
        key: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        captured_at: 1_796_422_879,
        echo_port: 53927,
        request: concat!(
            "7f66c6783a1eb2250956530bd36fd4426894d65f2bf5859ee41c7d33821651c4",
            "816e327abfe0a334bc48797d57dc9c9fc52925ddc9d8587fbd0189a380ba59be",
            "ab854f9d6b739c3bdf459f27dfd0cfa411ceee58c7416b7402acdeb6791f7716",
            "b6fe6c",
        ),
        response: concat!(
            "edd8cab1ae2ff51408c69326e7e3babca739b1d37c1c51a788b07792f1022227",
            "276647296e49b235d2d97db3cec15400b776573c9399600c15576284e267ed39",
            "569b93ab57a0e3ddb5c4a689888a4e3972a78ad6ecdb591092c10a02f859b8ab",
            "3fcde5ab9e95e9b50d552676fc99bd111b0857cb9ceeaa343ac0",
        ),
        client_packet: concat!(
            "94a57dfbac302067ce156729d70a4c8e4cb68192a6eb0544db64e2e101ec95cd",
            "506542b762a9e8c67b799414f9cda76185289f3cea6ffb9a5a145b753e212e6a",
            "30",
        ),
        server_packet: concat!(
            "1e8299a538e37cc77d4ded2faa1319277bbb6d57b7cca8c1f9c133a361a57b18",
            "01889ea01df8087618a239d59cf74a2db913fc0800032ae06f3ed6014e71f01c",
            "c1bed8e104a3872df8",
        ),
    },
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

impl Vector {
    fn psk(&self) -> Psk {
        Psk::new(self.method, &hex(self.key)).unwrap()
    }

    fn echo(&self) -> Address<'static> {
        Address::Ip(SocketAddr::from(([127, 0, 0, 1], self.echo_port)))
    }
}

/// Reads payload chunks until `stream` is used up.
fn read_payload(mut reader: ChunkReader, mut stream: &mut [u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    while !stream.is_empty() {
        let (chunk, rest) = stream.split_at_mut(reader.needed());
        if let Chunk::Payload(data) = reader.open(chunk).unwrap() {
            payload.extend_from_slice(data);
        }
        stream = rest;
    }
    assert!(reader.at_boundary());
    payload
}

#[test]
fn tcp_request_from_ss_rust() {
    for v in &VECTORS {
        let psk = v.psk();
        let mut stream = hex(v.request);
        let (fixed, rest) = stream.split_at_mut(request_fixed_len(v.method));
        let head = RequestHead::open(&psk, fixed, v.captured_at).unwrap();
        let (variable, rest) = rest.split_at_mut(head.variable_chunk_len());
        let (request, reader) = head.open_variable(variable).unwrap();
        assert_eq!(request.target, v.echo());
        let mut payload = request.initial_payload.to_vec();
        payload.extend(read_payload(reader, rest));
        assert_eq!(payload, TCP_PAYLOAD, "{}", v.method);
    }
}

#[test]
fn tcp_response_from_ss_rust() {
    for v in &VECTORS {
        let psk = v.psk();
        let request = hex(v.request);
        let request_salt = Salt::new(&request[..v.method.salt_len()]);
        let mut stream = hex(v.response);
        let (head, rest) = stream.split_at_mut(response_fixed_len(v.method));
        let reader = open_response_head(&psk, head, &request_salt, v.captured_at).unwrap();
        assert_eq!(read_payload(reader, rest), TCP_PAYLOAD, "{}", v.method);
    }
}

#[test]
fn udp_client_packet_from_ss_rust() {
    for v in &VECTORS {
        let psk = v.psk();
        let mut packet = hex(v.client_packet);
        let header = open_separate_header(&HeaderKey::new(&psk), &mut packet).unwrap();
        // SIP022 3.2.2 starts the counter at zero; ss-rust increments before sending.
        assert_eq!(header.packet_id, 1, "{}", v.method);
        let session = SessionKey::new(&psk, header.session_id);
        let opened = open_client_packet(&session, &mut packet, v.captured_at).unwrap();
        assert_eq!(opened.target, v.echo());
        assert_eq!(opened.payload, UDP_PAYLOAD, "{}", v.method);
    }
}

#[test]
fn udp_server_packet_from_ss_rust() {
    for v in &VECTORS {
        let psk = v.psk();
        let key = HeaderKey::new(&psk);
        let mut request = hex(v.client_packet);
        let client_session = open_separate_header(&key, &mut request).unwrap().session_id;
        let mut packet = hex(v.server_packet);
        let opened = open_server_packet(&key, &psk, &mut packet, v.captured_at).unwrap();
        assert_eq!(opened.separate.packet_id, 1, "{}", v.method);
        assert_ne!(opened.separate.session_id, client_session);
        assert_eq!(opened.client_session_id, client_session);
        assert_eq!(opened.source, v.echo());
        assert_eq!(opened.payload, UDP_PAYLOAD, "{}", v.method);
    }
}
