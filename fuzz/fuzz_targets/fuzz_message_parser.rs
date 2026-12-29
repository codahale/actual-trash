#![no_main]

use std::{
    io::{self, Cursor as IoCursor, Read},
    sync::LazyLock,
};

use actual_trash_fuzz::{
    Cursor,
    fixtures::{pools, receiver_pairs, recipient_pairs, test_keys},
    mutate_template,
};
use actual_trash_messages::{
    DecapsulationKey1024, Error, Identity, authenticate, decrypt, decrypt_reader, encrypt,
};
use libfuzzer_sys::fuzz_target;

struct MessageTemplates {
    trusted_empty: Vec<u8>,
    trusted_small: Vec<u8>,
    trusted_multi_rec: Vec<u8>,
    untrusted_small: Vec<u8>,
}

fn templates() -> &'static MessageTemplates {
    static BUILT: LazyLock<MessageTemplates> = LazyLock::new(|| {
        let keys = test_keys();
        let sender = &keys.signing[2];
        let untrusted = &keys.signing[9];

        let mut trusted_empty = Vec::new();
        encrypt(
            sender,
            &recipient_pairs()[1..2],
            b"".as_slice(),
            &mut trusted_empty,
        )
        .unwrap();

        let mut trusted_small = Vec::new();
        encrypt(
            sender,
            &recipient_pairs()[1..2],
            b"trusted-seed".as_slice(),
            &mut trusted_small,
        )
        .unwrap();

        // 9 recipients pads to s = 10 (> MIN_PADDED_RECIPIENTS = 8), exercising
        // recipient batch growth (1 -> 8 -> 32) and lookahead retention.
        let mut trusted_multi_rec = Vec::new();
        encrypt(
            sender,
            &recipient_pairs()[1..10],
            b"multi-recipient".as_slice(),
            &mut trusted_multi_rec,
        )
        .unwrap();

        let mut untrusted_small = Vec::new();
        encrypt(
            untrusted,
            &recipient_pairs()[9..10],
            b"untrusted-seed".as_slice(),
            &mut untrusted_small,
        )
        .unwrap();

        MessageTemplates {
            trusted_empty,
            trusted_small,
            trusted_multi_rec,
            untrusted_small,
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

fn check(
    receivers: &[(Identity, &DecapsulationKey1024)],
    senders: &[Identity],
    bytes: &[u8],
    base: usize,
) {
    let mut out = Vec::new();
    let auth = authenticate(receivers, senders, bytes);
    let decrypted = decrypt(receivers, senders, bytes, &mut out);
    let opened = decrypt_reader(receivers, senders, prefixed_cursor(base, bytes));
    match (auth, decrypted) {
        (Ok(auth), Ok(ids)) => {
            assert_eq!(auth.identities, ids);
            assert_eq!(auth.payload_len, out.len() as u64);
            let (matched, mut reader) = opened.unwrap();
            assert_eq!(matched, ids);
            assert_eq!(reader.payload_len(), auth.payload_len);
            let mut plaintext = Vec::new();
            reader.read_to_end(&mut plaintext).unwrap();
            assert_eq!(plaintext, out);
        }
        (Err(Error::InvalidMessage), Err(Error::InvalidMessage)) => {
            // Decryption checks the entire message including padding. Opening skips
            // padding and unread chunks, so it may succeed on padding-only damage.
            match opened {
                Ok((_, mut reader)) => {
                    let mut plaintext = Vec::new();
                    if let Err(err) = reader.read_to_end(&mut plaintext) {
                        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                    }
                }
                Err(Error::InvalidMessage) => {}
                Err(other) => panic!("unexpected decrypt_reader error: {other:?}"),
            }
        }
        other => panic!("inconsistent message results: {other:?}"),
    }
}

fn check_fixtures() {
    let keys = test_keys();
    let tpl = templates();
    let receivers = &receiver_pairs()[1..2];
    let senders = &keys.identities[2..3];
    check(receivers, senders, &tpl.trusted_empty, 0);
    check(receivers, senders, &tpl.trusted_small, 11);
    check(&receiver_pairs()[1..4], senders, &tpl.trusted_multi_rec, 5);
    check(receivers, senders, &tpl.untrusted_small, 0);
    let mut damaged_pad = tpl.trusted_small.clone();
    // Flip a byte inside the padding region before the trailer.
    let pad_pos = damaged_pad.len() - 4_779 - 1;
    damaged_pad[pad_pos] ^= 1;
    check(receivers, senders, &damaged_pad, 7);
}

fuzz_target!(
    init: { check_fixtures(); },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let mode = input.u8() % 5;
        let op = input.u8();
        let pos = input.u32();
        let aux = input.u16();
        let recv_mode = input.u8() % 4;
        let sender_mode = input.u8() % 3;
        let base = usize::from(input.u8() % 32);
        let raw = input.rest();

        let tpl = templates();
        let keys = test_keys();
        let receivers: &[(Identity, &DecapsulationKey1024)] = match recv_mode {
            0 => &[],
            1 => &receiver_pairs()[1..2],
            2 => &receiver_pairs()[1..4],
            _ => &receiver_pairs()[9..10],
        };
        let multi_senders = [keys.identities[0], keys.identities[2], keys.identities[2]];
        let senders: &[Identity] = match sender_mode {
            0 => &[],
            1 => &keys.identities[2..3],
            _ => &multi_senders,
        };

        let owned;
        let bytes: &[u8] = match mode {
            0 => raw,
            1 => {
                owned = mutate_template(&tpl.trusted_empty, op, pos, aux, raw);
                &owned
            }
            2 => {
                owned = mutate_template(&tpl.trusted_small, op, pos, aux, raw);
                &owned
            }
            3 => {
                owned = mutate_template(&tpl.trusted_multi_rec, op, pos, aux, raw);
                &owned
            }
            _ => {
                owned = mutate_template(&tpl.untrusted_small, op, pos, aux, raw);
                &owned
            }
        };

        pools().0.install(|| {
            check(receivers, senders, bytes, base);
        });
    }
);
