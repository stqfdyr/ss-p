//! DNS responses come off the network: parsing must not panic, and whatever
//! parses must respect the address cap and come from the CNAME chain.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ssp_dns::{Answer, Family, MAX_ADDRS, MAX_QUERY_LEN, encode_query, parse_response};

fuzz_target!(|data: &[u8]| {
    for (family, name) in [(Family::V4, "www.example.com"), (Family::V6, "a.b")] {
        // Answers the matching query when the fuzzer reuses its first 12 + n bytes.
        let id = data
            .get(..2)
            .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
        if let Ok(Answer::Addresses { addrs, .. }) = parse_response(data, id, name, family) {
            assert!(!addrs.is_empty() && addrs.len() <= MAX_ADDRS);
            assert!(addrs.iter().all(|a| a.is_ipv4() == (family == Family::V4)));
        }
        // Splice the fuzz input after a valid query header and question.
        let mut q = [0u8; MAX_QUERY_LEN];
        let n = encode_query(id, name, family, &mut q).expect("valid name") - 11;
        let mut msg = q[..n].to_vec();
        msg[2] = 0x81;
        msg[3] = 0x80;
        if let (Some(&an), Some(&ns), Some(&ar)) = (data.get(2), data.get(3), data.get(4)) {
            msg[7] = an % 32;
            msg[9] = ns % 4;
            msg[11] = ar % 4;
        }
        msg.extend_from_slice(data.get(5..).unwrap_or_default());
        let _ = parse_response(&msg, id, name, family);
    }
});
