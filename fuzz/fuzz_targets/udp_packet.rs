//! Authenticated client packets with arbitrary body plaintext.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022::udp::{HeaderKey, SessionKey, open_client_packet, open_separate_header};
use ss2022_fuzz::{NOW, method, psk, udp_packet};

fuzz_target!(|data: &[u8]| {
    let [selector, body @ ..] = data else { return };
    let psk = psk(method(*selector));
    let mut packet = udp_packet(&psk, 0x0102_0304_0506_0708, 7, body);
    let header = open_separate_header(&HeaderKey::new(&psk), &mut packet).expect("valid header");
    assert_eq!(
        (header.session_id, header.packet_id),
        (0x0102_0304_0506_0708, 7)
    );
    let session = SessionKey::new(&psk, header.session_id);
    if let Ok(request) = open_client_packet(&session, &mut packet, NOW) {
        assert!(request.target.encoded_len() + request.payload.len() <= body.len());
        assert!(body.ends_with(request.payload));
    }
});
