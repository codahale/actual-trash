#![no_main]

use std::io::Cursor as IoCursor;

use actual_trash::{
    Error, authenticate, decrypt, decrypt_reader, strip_index, verify, verify_range, verify_reader,
    verify_stream,
};
use actual_trash_fuzz::{Cursor, fixtures::keys, layout::FLAT};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    let off = input.u16();
    let len = input.u16();
    let bytes = input.rest();
    let (keys, senders, _) = keys();

    // Encrypted message entrypoints: panic-free, zero leaked plaintext, opaque rejection.
    assert!(matches!(
        authenticate(keys, senders, bytes),
        Err(Error::InvalidMessage)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        decrypt(keys, senders, bytes, &mut out),
        Err(Error::InvalidMessage)
    ));
    assert!(out.is_empty());
    assert!(matches!(
        decrypt_reader(keys, senders, IoCursor::new(bytes)),
        Err(Error::InvalidMessage)
    ));

    // Detached signature entrypoints: panic-free, zero leaked bytes, opaque rejection.
    assert!(matches!(
        verify(senders, bytes, bytes),
        Err(Error::InvalidSignature)
    ));
    out.clear();
    assert!(matches!(
        verify_reader(senders, bytes, bytes, &mut out),
        Err(Error::InvalidSignature)
    ));
    assert!(out.is_empty());
    out.clear();
    assert!(matches!(
        verify_stream(senders, bytes, bytes, &mut out),
        Err(Error::InvalidSignature)
    ));
    assert!(out.is_empty());
    out.clear();
    assert!(matches!(
        verify_range(
            senders,
            IoCursor::new(bytes),
            IoCursor::new(bytes),
            u64::from(off),
            Some(u64::from(len)),
            &mut out,
        ),
        Err(Error::InvalidSignature | Error::InvalidLength)
    ));
    assert!(out.is_empty());
    if bytes.len() < FLAT {
        assert!(matches!(strip_index(bytes), Err(Error::InvalidSignature)));
    }
});
