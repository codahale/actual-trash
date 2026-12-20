#![forbid(unsafe_code)]

use std::io::{self, Cursor};

use actual_trash::{Error, SecretKey, decrypt, encrypt};
use actual_trash_fuzz::{FailReadAfter, Scheduled, run};

fn schedule(code: u8) -> [usize; 3] {
    [(code & 15) as usize, (code >> 4) as usize * 1024, 4096]
}

fn target() -> impl Fn(&[u8]) {
    let keys = [SecretKey::from_seed(&[1; 32]).unwrap()];
    let public = [keys[0].public_key()];
    let body: Vec<_> = (0..=250u8).cycle().take((1 << 20) + 17).collect();
    let fixtures = [0, 257, body.len()].map(|len| {
        let mut message = Cursor::new(vec![0; 255]);
        message.set_position(255);
        encrypt(&keys[0], &public, &body[..len], &mut message).unwrap();
        (len, message.into_inner())
    });

    move |input| {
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
