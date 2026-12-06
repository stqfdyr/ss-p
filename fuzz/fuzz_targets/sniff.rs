//! The first bytes of a client's stream are sniffed before any rule decides:
//! no input may panic, a sniffed host is always a short lowercase ASCII
//! name, and once the bytes are recognized or ruled out, or there are
//! `MAX_STREAM_SNIFF` of them, more bytes do not change the answer.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp_route::{MAX_DOMAIN_LEN, MAX_STREAM_SNIFF, StreamProgress, sniff_stream};

fuzz_target!(|data: &[u8]| {
    let mut settled: Option<StreamProgress> = None;
    // The protocol a NeedMore named: what the server reports on a timeout,
    // so a later answer may only confirm it or rule it out.
    let mut begun = None;
    // Every prefix, as the bytes would arrive over several reads.
    for end in (0..=data.len())
        .step_by(data.len() / 64 + 1)
        .chain([data.len()])
    {
        let progress = sniff_stream(&data[..end], &[]);
        if let (StreamProgress::Done(protocol, _), Some(p)) = (&progress, begun) {
            assert_eq!(
                *protocol, p,
                "begun as one protocol, done as another at {end}"
            );
        }
        match &progress {
            StreamProgress::NeedMore(seen) => {
                assert!(settled.is_none(), "NeedMore after a verdict at {end}");
                if begun.is_some() {
                    assert_eq!(seen, &begun, "begun protocol changed at {end}");
                }
                begun = *seen;
                assert!(end < MAX_STREAM_SNIFF, "NeedMore at {end} bytes");
                continue;
            }
            StreamProgress::Unknown | StreamProgress::Done(_, None) => {}
            StreamProgress::Done(_, Some(host)) => {
                assert!(!host.is_empty() && host.len() <= MAX_DOMAIN_LEN);
                assert!(
                    host.bytes()
                        .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
                );
            }
        }
        if let Some(first) = &settled {
            assert_eq!(first, &progress, "verdict changed at {end}");
        }
        settled.get_or_insert(progress);
    }
});
