//! Length and payload chunks with arbitrary length fields and sizes, fed
//! through `ChunkReader` the way a server would.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022::tcp::{Chunk, RequestHead, request_fixed_len};
use ss2022_fuzz::{NOW, Stream, method, psk};

/// Target 127.0.0.1:80, one byte of padding, no initial payload.
const VARIABLE: [u8; 10] = [1, 127, 0, 0, 1, 0, 80, 0, 1, 0];

fuzz_target!(|data: &[u8]| {
    let [selector, rest @ ..] = data else { return };
    let psk = psk(method(*selector));
    let mut stream = Stream::new(&psk);
    let mut wire = stream.salt.clone();
    let mut fixed = [0u8; 11];
    fixed[1..9].copy_from_slice(&NOW.to_be_bytes());
    fixed[9..].copy_from_slice(
        &u16::try_from(VARIABLE.len())
            .expect("10 bytes")
            .to_be_bytes(),
    );
    stream.chunk(&fixed, &mut wire);
    stream.chunk(&VARIABLE, &mut wire);
    // Each record: u16 length field, then that many plaintext bytes (or fewer).
    let mut records = Vec::new();
    let mut input = rest;
    while let [hi, lo, tail @ ..] = input {
        let claimed = usize::from(u16::from_be_bytes([*hi, *lo]));
        stream.chunk(&[*hi, *lo], &mut wire);
        let (payload, tail) = tail.split_at(claimed.min(tail.len()));
        stream.chunk(payload, &mut wire);
        records.push((claimed, payload));
        input = tail;
    }

    let fixed_len = request_fixed_len(psk.method());
    let (head, rest) = wire.split_at_mut(fixed_len);
    let head = RequestHead::open(&psk, head, NOW).expect("well-formed head");
    let (variable, mut rest) = rest.split_at_mut(head.variable_chunk_len());
    let (_, mut reader) = head
        .open_variable(variable)
        .expect("well-formed variable header");
    // A payload shorter than its claimed length desynchronizes the stream;
    // until then every chunk must read back exactly as written.
    let mut records = records.into_iter();
    let mut current = None;
    while rest.len() >= reader.needed() {
        let (chunk, tail) = rest.split_at_mut(reader.needed());
        match reader.open(chunk) {
            Ok(Chunk::Length(len)) => {
                let record = records.next().expect("a length chunk per record");
                assert_eq!(len, record.0);
                current = Some(record.1);
            }
            Ok(Chunk::Payload(payload)) => {
                assert_eq!(Some(&*payload), current.take());
            }
            Err(_) => return,
        }
        rest = tail;
    }
});
