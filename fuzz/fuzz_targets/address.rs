//! SOCKS address parsing: never panics, and what parses re-encodes identically.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022::Address;

fuzz_target!(|data: &[u8]| {
    let Ok((address, used)) = Address::parse(data) else {
        return;
    };
    assert_eq!(used, address.encoded_len());
    assert!(address.is_encodable());
    let mut out = [0u8; ss2022::addr::MAX_ENCODED_LEN];
    let written = address.write(&mut out);
    assert_eq!(&out[..written], &data[..used]);
});
