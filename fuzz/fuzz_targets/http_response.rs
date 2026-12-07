//! Rule-set downloads read whatever the server sends: parsing must not
//! panic, must never return more body than the limit allows, must not
//! depend on how the bytes arrive, and a `Location` must resolve to a URL
//! whose request target needs no escaping.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp::fetch::{ResponseParser, Url, parse_response};

fuzz_target!(|data: &[u8]| {
    let base = Url::parse("https://h/a/b?q").expect("valid base");
    // The first byte picks where the input splits in two.
    let at = data
        .first()
        .map_or(0, |&b| usize::from(b) * data.len() / 256);
    for limit in [0, 16, 4096] {
        let whole = parse_response(data, limit);
        let mut parser = ResponseParser::new(limit);
        let split = parser
            .push(&data[..at])
            .and_then(|_| parser.push(&data[at..]))
            .and_then(|_| parser.finish());
        assert_eq!(split, whole);
        if let Ok(response) = whole {
            assert!(response.body.len() <= limit);
            assert!(response.body.capacity() <= limit.max(response.body.len()));
            if let Some(next) = response.location.and_then(|l| base.join(&l).ok()) {
                assert!(next.path.starts_with('/'));
                assert!(next.path.bytes().all(|b| (b'!'..=b'~').contains(&b)));
                assert_eq!(Url::parse(&next.to_string()).as_ref(), Ok(&next));
            }
        }
    }
});
