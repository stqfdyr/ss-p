//! Rule-set downloads read whatever the server sends: parsing must not
//! panic, must never return more body than the limit allows, and a
//! `Location` must resolve to a URL whose request target needs no escaping.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp::fetch::{Url, parse_response};

fuzz_target!(|data: &[u8]| {
    let base = Url::parse("https://h/a/b?q").expect("valid base");
    for limit in [0, 16, 4096] {
        if let Ok(response) = parse_response(data, limit) {
            assert!(response.body.len() <= limit);
            if let Some(next) = response.location.and_then(|l| base.join(&l).ok()) {
                assert!(next.path.starts_with('/'));
                assert!(next.path.bytes().all(|b| (b'!'..=b'~').contains(&b)));
                assert_eq!(Url::parse(&next.to_string()).as_ref(), Ok(&next));
            }
        }
    }
});
