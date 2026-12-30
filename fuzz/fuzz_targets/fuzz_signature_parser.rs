#![no_main]

use std::{
    io::{self, Cursor as IoCursor, Read},
    sync::LazyLock,
};

use actual_trash_fuzz::{
    Cursor,
    fixtures::{indexed, keys, pools, test_keys},
    layout::{FLAT, VK},
    mutate_template,
};
use actual_trash_messages::{
    Error, Identity, VerifiedReader, VerifyingKey87, index_signature, sign, strip_index, verify,
    verify_range, verify_reader, verify_stream,
};
use libfuzzer_sys::fuzz_target;

const TRUSTED_FILE: &[u8] = b"trusted-seed";
const UNTRUSTED_FILE: &[u8] = b"untrusted-seed";

struct SigTemplates {
    trusted_flat: Vec<u8>,
    trusted_indexed: Vec<u8>,
    trusted_empty_indexed: Vec<u8>,
    untrusted_flat: Vec<u8>,
    untrusted_indexed: Vec<u8>,
}

fn templates() -> &'static SigTemplates {
    static BUILT: LazyLock<SigTemplates> = LazyLock::new(|| {
        let all = test_keys();
        let trusted_sk = &all.signing[1];
        let untrusted_sk = &all.signing[9];
        SigTemplates {
            trusted_flat: sign(trusted_sk, TRUSTED_FILE).unwrap().to_vec(),
            trusted_indexed: indexed(trusted_sk, TRUSTED_FILE),
            trusted_empty_indexed: indexed(trusted_sk, b""),
            untrusted_flat: sign(untrusted_sk, UNTRUSTED_FILE).unwrap().to_vec(),
            untrusted_indexed: indexed(untrusted_sk, UNTRUSTED_FILE),
        }
    });
    &BUILT
}

fn prefixed_cursor(base: usize, data: &[u8]) -> IoCursor<Vec<u8>> {
    let mut buf = vec![0xaa; base + data.len()];
    buf[base..].copy_from_slice(data);
    let mut cursor = IoCursor::new(buf);
    cursor.set_position(base as u64);
    cursor
}

#[allow(clippy::too_many_arguments)]
fn check(
    senders: &[Identity],
    sig: &[u8],
    file: &[u8],
    off: u64,
    len_opt: Option<u64>,
    file_base: usize,
    sig_base: usize,
) {
    let mut out = Vec::new();
    let whole = verify(senders, file, sig);
    let staged = verify_reader(senders, file, sig, &mut out);
    match (&whole, staged) {
        (Ok(expected), Ok(actual)) => {
            assert!(std::ptr::eq(expected.signer, actual.signer));
            assert_eq!(expected.verifying_key, actual.verifying_key);
            assert_eq!(expected.file_len, file.len() as u64);
            assert_eq!(actual.file_len, file.len() as u64);
            assert_eq!(out, file);
        }
        (Err(Error::InvalidSignature), Err(Error::InvalidSignature)) => {
            assert!(file.starts_with(&out));
        }
        other => panic!("inconsistent signature results: {other:?}"),
    }

    out.clear();
    let stream = verify_stream(senders, file, sig, &mut out);
    if let (Some(1), Ok(expected)) = (sig.first(), &whole) {
        let actual = stream.unwrap();
        assert!(std::ptr::eq(expected.signer, actual.signer));
        assert_eq!(expected.verifying_key, actual.verifying_key);
        assert_eq!(expected.file_len, actual.file_len);
        assert_eq!(out, file);
    } else {
        std::assert_matches!(stream, Err(Error::InvalidSignature));
        assert!(file.starts_with(&out));
    }

    out.clear();
    let range = verify_range(
        senders,
        prefixed_cursor(file_base, file),
        prefixed_cursor(sig_base, sig),
        off,
        len_opt,
        &mut out,
    );
    match range {
        Ok(verified) => {
            assert_eq!(verified.file_len, file.len() as u64);
            let end = len_opt.map_or(file.len() as u64, |n| off + n);
            assert_eq!(out, &file[off as usize..end as usize]);
        }
        Err(Error::InvalidLength) => assert!(out.is_empty()),
        Err(Error::InvalidSignature) => {
            assert!(
                out.is_empty()
                    || (len_opt.is_none_or(|n| out.len() as u64 <= n)
                        && file
                            .get(off as usize..)
                            .is_some_and(|tail| tail.starts_with(&out)))
            );
        }
        Err(other) => panic!("unexpected range error: {other:?}"),
    }

    match VerifiedReader::open(
        senders,
        prefixed_cursor(file_base, file),
        prefixed_cursor(sig_base, sig),
    ) {
        Ok((meta, mut reader)) => {
            assert_eq!(meta.file_len, file.len() as u64);
            out.clear();
            match reader.read_to_end(&mut out) {
                Ok(n) => {
                    assert_eq!(n, file.len());
                    assert_eq!(out, file);
                    assert!(whole.is_ok());
                }
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
                    assert!(file.starts_with(&out));
                }
            }
        }
        Err(Error::InvalidSignature) => {}
        Err(other) => panic!("unexpected VerifiedReader::open error: {other:?}"),
    }

    out.clear();
    match index_signature(sig, file, IoCursor::new(Vec::new()), &mut out) {
        Ok(()) => {
            let vk = VerifyingKey87::from_bytes(sig[1..1 + VK].try_into().unwrap());
            verify(&[Identity::from(vk)], file, &out).unwrap();
            assert_eq!(
                strip_index(out.as_slice()).unwrap(),
                strip_index(sig).unwrap()
            );
        }
        Err(Error::InvalidSignature) => assert!(out.is_empty()),
        Err(other) => panic!("unexpected index_signature error: {other:?}"),
    }

    match strip_index(sig) {
        Ok(flat) => {
            assert!(sig.len() >= FLAT);
            assert_eq!(flat.len(), FLAT);
            assert_eq!(flat[0], 0);
            assert_eq!(strip_index(flat.as_slice()).unwrap(), flat);
        }
        Err(Error::InvalidSignature) => {
            assert!(sig.len() < FLAT || (sig[0] != 0 && sig[0] != 1));
        }
        Err(other) => panic!("unexpected strip_index error: {other:?}"),
    }
}

fn check_fixtures() {
    let (_, _, senders, _) = keys();
    let tpl = templates();
    check(senders, &tpl.trusted_flat, TRUSTED_FILE, 0, None, 0, 0);
    check(
        senders,
        &tpl.trusted_indexed,
        TRUSTED_FILE,
        2,
        Some(5),
        7,
        13,
    );
    check(senders, &tpl.trusted_empty_indexed, b"", 0, Some(0), 3, 5);
    check(
        senders,
        &tpl.untrusted_indexed,
        UNTRUSTED_FILE,
        0,
        None,
        0,
        0,
    );
}

fuzz_target!(
    init: { check_fixtures(); },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let sig_mode = input.u8() % 6;
        let file_mode = input.u8() % 3;
        let sig_op = input.u8();
        let file_op = input.u8();
        let sig_pos = input.u32();
        let sig_aux = input.u16();
        let file_pos = input.u32();
        let file_aux = input.u16();
        let signer_mode = input.u8() % 4;
        let off_mode = input.u8() % 5;
        let len_mode = input.u8() % 5;
        let off_u16 = input.u16();
        let off_u64 = input.u64();
        let len_u16 = input.u16();
        let len_u64 = input.u64();
        let file_base = usize::from(input.u8() % 32);
        let sig_base = usize::from(input.u8() % 32);
        let raw_sig = input.bytes(16_384);
        let raw_file = input.rest();

        let tpl = templates();
        let all = test_keys();
        let multi_senders = [all.identities[9], all.identities[1], all.identities[1]];
        let senders: &[Identity] = match signer_mode {
            0 => &[],
            1 => &all.identities[1..2],
            2 => &multi_senders,
            _ => &all.identities[2..3],
        };

        let owned_sig;
        let sig: &[u8] = match sig_mode {
            0 => raw_sig,
            1 => {
                owned_sig = mutate_template(&tpl.trusted_flat, sig_op, sig_pos, sig_aux, raw_sig);
                &owned_sig
            }
            2 => {
                owned_sig =
                    mutate_template(&tpl.trusted_indexed, sig_op, sig_pos, sig_aux, raw_sig);
                &owned_sig
            }
            3 => {
                owned_sig = mutate_template(
                    &tpl.trusted_empty_indexed,
                    sig_op,
                    sig_pos,
                    sig_aux,
                    raw_sig,
                );
                &owned_sig
            }
            4 => {
                owned_sig =
                    mutate_template(&tpl.untrusted_flat, sig_op, sig_pos, sig_aux, raw_sig);
                &owned_sig
            }
            _ => {
                owned_sig =
                    mutate_template(&tpl.untrusted_indexed, sig_op, sig_pos, sig_aux, raw_sig);
                &owned_sig
            }
        };

        let base_file = match sig_mode {
            3 => b"".as_slice(),
            4 | 5 => UNTRUSTED_FILE,
            _ => TRUSTED_FILE,
        };
        let owned_file;
        let file: &[u8] = match file_mode {
            0 => raw_file,
            1 => {
                owned_file = mutate_template(base_file, file_op, file_pos, file_aux, raw_file);
                &owned_file
            }
            _ => base_file,
        };

        let off = match off_mode {
            0 => 0,
            1 => u64::from(off_u16),
            2 => off_u64,
            3 => file.len() as u64,
            _ => (file.len() as u64).saturating_add(1),
        };
        let len_opt = match len_mode {
            0 => None,
            1 => Some(0),
            2 => Some(u64::from(len_u16)),
            3 => Some(len_u64),
            _ => Some(u64::MAX),
        };

        pools().0.install(|| {
            check(senders, sig, file, off, len_opt, file_base, sig_base);
        });
    }
);
