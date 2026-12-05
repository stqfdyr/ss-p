//! QUIC datagrams are sniffed before UDP rules decide: no input may panic, a
//! sniffed host is a short lowercase ASCII name, and once a datagram held QUIC
//! the sniffer never reports "not QUIC" again. Odd modes wrap the fuzzer's
//! frames in authentic Initial packets so it reaches CRYPTO reassembly and
//! the `ClientHello` parser.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022_fuzz::quic_initial;
use ssp_route::{MAX_DOMAIN_LEN, Network, QuicProgress, QuicSniffer, sniff};

const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn check(host: &str) {
    assert!(!host.is_empty() && host.len() <= MAX_DOMAIN_LEN);
    assert!(
        host.bytes()
            .all(|b| b.is_ascii() && !b.is_ascii_uppercase())
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, mut rest)) = data.split_first() else {
        return;
    };
    let mut sniffer = QuicSniffer::new();
    let mut seen_quic = false;
    let mut packet_number = 0;
    // Each datagram: a 2-byte length (12 bits used), then its bytes.
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let len = usize::from(u16::from_be_bytes(*len) & 0x0fff).min(tail.len());
        let (body, tail) = tail.split_at(len);
        rest = tail;
        let datagram = if mode & 1 == 0 {
            body.to_vec()
        } else {
            packet_number += 1;
            quic_initial(mode & 2 != 0, &DCID, packet_number, body)
        };
        let progress = sniffer.push(&datagram);
        match &progress {
            QuicProgress::NotQuic => assert!(!seen_quic && mode & 1 == 0),
            QuicProgress::NeedMore | QuicProgress::Done(None) => seen_quic = true,
            QuicProgress::Done(Some(host)) => {
                seen_quic = true;
                check(host);
            }
        }
        if let Some((_, Some(host))) = sniff(Network::Udp, &datagram, &[]) {
            check(&host);
        }
    }
});
