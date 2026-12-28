#![no_main]

use std::{io::Cursor as IoCursor, sync::LazyLock};

use actual_trash::{
    Error, authenticate, decrypt, decrypt_reader, encrypt, index_signature, sign, strip_index,
    verify, verify_range, verify_reader, verify_stream,
};
use actual_trash_fuzz::{
    Cursor,
    fixtures::{indexed, keys, recipient_pairs, test_keys},
    layout::FLAT,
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

fuzz_target!(
    init: {
        let _ = keys();
        let _ = templates();
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 4;
        let off = input.u16();
        let len = input.u16();
        let pos = input.u32();
        let raw = input.rest();
        let (_, keys, senders, _) = keys();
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

        // index_signature verifies σ under the embedded vk_S before emitting output.
        out.clear();
        assert!(matches!(
            index_signature(bytes, bytes, IoCursor::new(Vec::new()), &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(out.is_empty());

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
);
