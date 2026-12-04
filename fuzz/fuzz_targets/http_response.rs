//! Rule-set downloads read whatever the server sends: parsing must not
//! panic and must never return more body than the limit allows.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp::fetch::parse_response;

fuzz_target!(|data: &[u8]| {
    for limit in [0, 16, 4096] {
        if let Ok(response) = parse_response(data, limit) {
            assert!(response.body.len() <= limit);
        }
    }
});
