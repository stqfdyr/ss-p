//! Raw bytes from the network, before any authentication: must be rejected
//! without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022::{
    tcp::RequestHead,
    udp::{HeaderKey, SessionKey, open_client_packet, open_separate_header},
};
use ss2022_fuzz::{NOW, method, psk};

fuzz_target!(|data: &[u8]| {
    let [selector, rest @ ..] = data else { return };
    let psk = psk(method(*selector));
    let mut tcp = rest.to_vec();
    assert!(RequestHead::open(&psk, &mut tcp, NOW).is_err());
    let mut udp = rest.to_vec();
    if let Ok(header) = open_separate_header(&HeaderKey::new(&psk), &mut udp) {
        let session = SessionKey::new(&psk, header.session_id);
        assert!(open_client_packet(&session, &mut udp, NOW).is_err());
    }
});
