//! The first bytes of a client's stream are sniffed before any rule decides:
//! no input may panic, a sniffed host is always a short lowercase ASCII
//! name, and once the bytes are recognized or ruled out, more bytes do not
//! bring back `NeedMore`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp_route::{MAX_DOMAIN_LEN, StreamProgress, sniff_stream};

fuzz_target!(|data: &[u8]| {
    let mut settled = false;
    // Every prefix, as the bytes would arrive over several reads.
    for end in (0..=data.len())
        .step_by(data.len() / 64 + 1)
        .chain([data.len()])
    {
        match sniff_stream(&data[..end], &[]) {
            StreamProgress::NeedMore => assert!(!settled, "NeedMore after a verdict at {end}"),
            StreamProgress::Unknown | StreamProgress::Done(_, None) => settled = true,
            StreamProgress::Done(_, Some(host)) => {
                settled = true;
                assert!(!host.is_empty() && host.len() <= MAX_DOMAIN_LEN);
                assert!(
                    host.bytes()
                        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
                );
            }
        }
    }
});
