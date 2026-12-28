#![no_main]

use std::{
    io::{Cursor as IoCursor, Read},
    sync::LazyLock,
};

use actual_trash::{
    Error, Identity, VerifyingKey87, authenticate, decrypt, decrypt_reader, encrypt,
    index_signature, sign, strip_index, verify, verify_range, verify_reader, verify_stream,
};
use actual_trash_fuzz::{
    Cursor,
    fixtures::{indexed, keys, recipient_pairs, test_keys},
    layout::{FLAT, VK},
};
use libfuzzer_sys::fuzz_target;

struct UntrustedTemplates {
    frame: Vec<u8>,
    flat_sig: Vec<u8>,
    indexed_sig: Vec<u8>,
}

fn templates() -> &'static UntrustedTemplates {
    static BUILT: LazyLock<UntrustedTemplates> = LazyLock::new(|| {
        // Use key 9, which is not in `keys()`/`senders` (key 1), so structurally
        // valid frames and signatures cross all length/framing checks yet fail auth.
        let keys = test_keys();
        let untrusted_sk = &keys.signing[9];
        let untrusted_rec = &recipient_pairs()[9..10];
        let mut frame = Vec::new();
        encrypt(
            untrusted_sk,
            untrusted_rec,
            b"untrusted-seed".as_slice(),
            &mut frame,
        )
        .unwrap();
        let flat_sig = sign(untrusted_sk, b"untrusted-seed".as_slice())
            .unwrap()
            .to_vec();
        let indexed_sig = indexed(untrusted_sk, b"untrusted-seed");
        UntrustedTemplates {
            frame,
            flat_sig,
            indexed_sig,
        }
    });
    &BUILT
}

fn splice(template: &[u8], pos: u32, raw: &[u8]) -> Vec<u8> {
    let mut out = template.to_vec();
    if !out.is_empty() && !raw.is_empty() {
        let start = (pos as usize) % out.len();
        for (i, &b) in raw.iter().enumerate() {
            let idx = start + i;
            if idx < out.len() {
                out[idx] ^= b;
            } else {
                out.push(b);
            }
        }
    }
    out
}

fn check(bytes: &[u8], off: u64, len: u64) {
    let (_, receivers, senders, _) = keys();
    let mut out = Vec::new();
    let auth = authenticate(receivers, senders, bytes);
    let decrypted = decrypt(receivers, senders, bytes, &mut out);
    let opened = decrypt_reader(receivers, senders, IoCursor::new(bytes));
    match (auth, decrypted) {
        (Ok(auth), Ok(ids)) => {
            assert_eq!(auth.identities, ids);
            assert_eq!(auth.payload_len, out.len() as u64);
            let (matched, mut reader) = opened.unwrap();
            assert_eq!(matched, ids);
            let mut plaintext = Vec::new();
            reader.read_to_end(&mut plaintext).unwrap();
            assert_eq!(plaintext, out);
        }
        (Err(Error::InvalidMessage), Err(Error::InvalidMessage)) => {
            // Decryption can stage bytes before EOF. Opening skips unread chunks and padding.
            assert!(matches!(opened, Ok(_) | Err(Error::InvalidMessage)));
        }
        other => panic!("inconsistent message results: {other:?}"),
    }

    out.clear();
    let whole = verify(senders, bytes, bytes);
    let staged = verify_reader(senders, bytes, bytes, &mut out);
    match (&whole, staged) {
        (Ok(expected), Ok(actual)) => {
            assert_eq!(*expected, actual);
            assert_eq!(out, bytes);
        }
        (Err(Error::InvalidSignature), Err(Error::InvalidSignature)) => {
            assert!(bytes.starts_with(&out));
        }
        other => panic!("inconsistent signature results: {other:?}"),
    }

    out.clear();
    let stream = verify_stream(senders, bytes, bytes, &mut out);
    if let (Some(1), Ok(expected)) = (bytes.first(), whole) {
        assert_eq!(stream.unwrap(), expected);
        assert_eq!(out, bytes);
    } else {
        assert!(matches!(stream, Err(Error::InvalidSignature)));
        assert!(bytes.starts_with(&out));
    }

    out.clear();
    let range = verify_range(
        senders,
        IoCursor::new(bytes),
        IoCursor::new(bytes),
        off,
        Some(len),
        &mut out,
    );
    match range {
        Ok(verified) => {
            assert_eq!(verified.file_len, bytes.len() as u64);
            assert_eq!(out, &bytes[off as usize..(off + len) as usize]);
        }
        Err(Error::InvalidLength) => assert!(out.is_empty()),
        Err(Error::InvalidSignature) => {
            assert!(
                out.is_empty()
                    || (out.len() as u64 <= len && bytes[off as usize..].starts_with(&out))
            );
        }
        Err(other) => panic!("unexpected range error: {other:?}"),
    }

    out.clear();
    match index_signature(bytes, bytes, IoCursor::new(Vec::new()), &mut out) {
        Ok(()) => {
            let vk = VerifyingKey87::from_bytes(bytes[1..1 + VK].try_into().unwrap());
            verify(&[Identity::from(vk)], bytes, &out).unwrap();
            assert_eq!(
                strip_index(out.as_slice()).unwrap(),
                strip_index(bytes).unwrap()
            );
        }
        Err(Error::InvalidSignature) => assert!(out.is_empty()),
        Err(other) => panic!("unexpected rebuild error: {other:?}"),
    }

    // strip_index does not verify signatures: verify structural invariants on >= FLAT too.
    match strip_index(bytes) {
        Ok(flat) => {
            assert!(bytes.len() >= FLAT);
            assert_eq!(flat.len(), FLAT);
            assert_eq!(flat[0], 0);
            assert_eq!(strip_index(flat.as_slice()).unwrap(), flat);
        }
        Err(Error::InvalidSignature) => {}
        Err(other) => panic!("unexpected strip_index error: {other:?}"),
    }
}

fn check_fixtures() {
    let (sk, receivers, senders, recipients) = keys();
    let tpl = templates();
    let mut out = Vec::new();
    assert!(matches!(
        authenticate(receivers, senders, tpl.frame.as_slice()),
        Err(Error::InvalidMessage)
    ));
    assert!(matches!(
        decrypt(receivers, senders, tpl.frame.as_slice(), &mut out),
        Err(Error::InvalidMessage)
    ));
    assert!(out.is_empty());
    assert!(matches!(
        decrypt_reader(receivers, senders, IoCursor::new(&tpl.frame)),
        Err(Error::InvalidMessage)
    ));
    let file = b"untrusted-seed".as_slice();
    for sig in [tpl.flat_sig.as_slice(), tpl.indexed_sig.as_slice()] {
        assert!(matches!(
            verify(senders, file, sig),
            Err(Error::InvalidSignature)
        ));
        assert!(matches!(
            verify_reader(senders, file, sig, &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(matches!(
            verify_stream(senders, file, sig, &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(matches!(
            verify_range(
                senders,
                IoCursor::new(file),
                IoCursor::new(sig),
                0,
                None,
                &mut out
            ),
            Err(Error::InvalidSignature)
        ));
        assert!(out.is_empty());
    }

    // Exercise valid input and failures that can leave nonempty staging.
    let mut frame = Vec::new();
    encrypt(sk, recipients, b"data".as_slice(), &mut frame).unwrap();
    check(&frame, 0, 1);
    *frame.last_mut().unwrap() ^= 1;
    check(&frame, 0, 1);
    check(sign(sk, b"data".as_slice()).unwrap().as_slice(), 0, 1);
}

fuzz_target!(
    init: { check_fixtures(); },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 4;
        let off = input.u16();
        let len = input.u16();
        let pos = input.u32();
        let raw = input.rest();
        let tpl = templates();

        let owned;
        let bytes: &[u8] = match mode {
            0 => raw,
            1 => {
                owned = splice(&tpl.frame, pos, raw);
                &owned
            }
            2 => {
                owned = splice(&tpl.flat_sig, pos, raw);
                &owned
            }
            _ => {
                owned = splice(&tpl.indexed_sig, pos, raw);
                &owned
            }
        };

        check(bytes, u64::from(off), u64::from(len));
    }
);
