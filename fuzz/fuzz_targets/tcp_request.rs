//! Authenticated request heads with arbitrary header type, timestamp and
//! variable header plaintext.
#![no_main]

use libfuzzer_sys::fuzz_target;
use ss2022::{
    MAX_PADDING_LEN,
    tcp::{RequestHead, request_fixed_len},
};
use ss2022_fuzz::{NOW, Stream, method, psk};

fuzz_target!(|data: &[u8]| {
    let [selector, header_type, skew, variable @ ..] = data else {
        return;
    };
    let variable = &variable[..variable.len().min(0xFFFF)];
    let psk = psk(method(*selector));
    let mut stream = Stream::new(&psk);
    let mut wire = stream.salt.clone();
    let mut fixed = [0u8; 11];
    // Mostly the valid type 0, so the fuzzer spends its time past the type check.
    fixed[0] = if *header_type < 0x80 { 0 } else { *header_type };
    fixed[1..9].copy_from_slice(
        &NOW.wrapping_add_signed(i64::from(skew.cast_signed()))
            .to_be_bytes(),
    );
    fixed[9..].copy_from_slice(
        &u16::try_from(variable.len())
            .expect("clamped to 0xFFFF")
            .to_be_bytes(),
    );
    stream.chunk(&fixed, &mut wire);
    stream.chunk(variable, &mut wire);

    let fixed_len = request_fixed_len(psk.method());
    let (head, rest) = wire.split_at_mut(fixed_len);
    let Ok(head) = RequestHead::open(&psk, head, NOW) else {
        return;
    };
    assert_eq!(head.variable_chunk_len(), rest.len());
    let Ok((request, _)) = head.open_variable(rest) else {
        return;
    };
    assert!(request.padding_len <= MAX_PADDING_LEN);
    assert!(request.padding_len > 0 || !request.initial_payload.is_empty());
    assert_eq!(
        request.target.encoded_len()
            + 2
            + usize::from(request.padding_len)
            + request.initial_payload.len(),
        variable.len()
    );
});
