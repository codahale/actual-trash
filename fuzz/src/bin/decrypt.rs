#![forbid(unsafe_code)]

use std::io::{self, Cursor};

use actual_trash::{Error, SecretKey, authenticate_frame, decrypt, decrypt_frame, encrypt};
use actual_trash_fuzz::{FailReadAfter, Scheduled, run};

fn schedule(code: u8) -> [usize; 3] {
    [(code & 15) as usize, (code >> 4) as usize * 1024, 4096]
}

fn target() -> impl Fn(&[u8]) {
    let keys = [SecretKey::from_seed(&[1; 32]).unwrap()];
    let public = [keys[0].public_key()];
    let wrong_keys = [SecretKey::from_seed(&[2; 32]).unwrap()];
    let wrong_public = [wrong_keys[0].public_key()];
    let mixed_keys = [
        SecretKey::from_seed(&[2; 32]).unwrap(),
        SecretKey::from_seed(&[1; 32]).unwrap(),
    ];
    let mixed_public = [wrong_public[0].clone(), public[0].clone()];
    let body: Vec<_> = (0..=250u8).cycle().take((1 << 20) + 17).collect();
    let fixtures = [0, 257, body.len()].map(|len| {
        let mut message = Cursor::new(vec![0; 255]);
        message.set_position(255);
        encrypt(&keys[0], &public, &body[..len], &mut message).unwrap();
        (len, message.into_inner())
    });

    move |input| {
        if input.len() == 17 && input.starts_with(b"frm") {
            let (len, message) = &fixtures[input[3] as usize % fixtures.len()];
            let frame = &message[255..];
            let declared = match input[4] % 8 {
                0 => frame.len() as u64,
                1 => frame.len() as u64 - 1,
                2 => frame.len() as u64 + 1,
                3 => 0,
                4 => 4724,
                5 => 4725,
                6 => u64::MAX,
                _ => u64::from_le_bytes(input[7..15].try_into().unwrap()),
            };
            let receivers = match input[5] % 4 {
                0 => &keys[..],
                1 => &wrong_keys[..],
                2 => &[],
                _ => &mixed_keys[..],
            };
            let senders = match input[6] % 4 {
                0 => &public[..],
                1 => &wrong_public[..],
                2 => &[],
                _ => &mixed_public[..],
            };
            let valid = declared == frame.len() as u64
                && input[5] % 4 != 1
                && input[5] % 4 != 2
                && input[6] % 4 != 1
                && input[6] % 4 != 2;
            let mut joined = frame.to_vec();
            joined.extend_from_slice(b"next");
            let mut source = joined.as_slice();
            let read_schedule = schedule(input[15]);
            let write_schedule = schedule(input[16]);
            let authenticated = authenticate_frame(
                receivers,
                senders,
                Scheduled::new(&mut source, &read_schedule),
                declared,
            );
            if valid {
                let accepted = authenticated.unwrap();
                assert_eq!(accepted.identities.sender, public[0]);
                assert_eq!(accepted.identities.recipient, public[0]);
                assert_eq!(accepted.payload_len, *len as u64);
            } else {
                assert!(matches!(authenticated, Err(Error::InvalidMessage)));
            }
            if declared == frame.len() as u64 {
                assert_eq!(source, b"next");
            }

            let mut source = joined.as_slice();
            let mut out = Vec::new();
            let result = decrypt_frame(
                receivers,
                senders,
                Scheduled::new(&mut source, &read_schedule),
                declared,
                Scheduled::new(&mut out, &write_schedule),
            );
            if valid {
                let identities = result.unwrap();
                assert_eq!(identities.sender, public[0]);
                assert_eq!(identities.recipient, public[0]);
                assert_eq!(out, body[..*len]);
            } else {
                assert!(matches!(result, Err(Error::InvalidMessage)));
                assert!(out.is_empty());
            }
            if declared == frame.len() as u64 {
                assert_eq!(source, b"next");
            }
            return;
        }
        let &[case, offset, read, write, failure, ..] = input else {
            return;
        };
        let (len, message) = &fixtures[case as usize % fixtures.len()];
        let expected = &body[..*len];
        let message = &message[255 - offset as usize..];
        let size = message.len() - offset as usize;
        let limit = match failure % 6 {
            0 => usize::MAX,
            1 => 0,
            2 => 4725,
            3 => size / 2,
            4 => size - 1,
            _ => size, // The EOF check is part of complete authentication.
        };
        let mut input = FailReadAfter(Cursor::new(message), limit);
        input.0.set_position(offset as u64);
        let mut out = Vec::new();
        let result = decrypt(
            &keys,
            &public,
            Scheduled::new(&mut input, &schedule(read)),
            Scheduled::new(&mut out, &schedule(write)),
        );

        if limit == usize::MAX {
            let matched = result.unwrap();
            assert_eq!(matched.sender, public[0]);
            assert_eq!(matched.recipient, public[0]);
            assert_eq!(input.0.position(), message.len() as u64);
            assert!(out == expected);
        } else {
            assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
            assert!(expected.starts_with(&out));
            assert!(out.len() == expected.len() || out.len() % (1 << 20) == 0);
        }
    }
}

fn main() {
    run(target, &[1, 1, 0, 0, 0]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
