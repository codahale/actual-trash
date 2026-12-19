#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use actual_trash::{Error, SecretKey, decrypt, encrypt};
use actual_trash_fuzz::{Scheduled, run};

struct Input<'a> {
    data: Cursor<&'a [u8]>,
    seeks: usize,
    fail_at: usize,
}

impl Read for Input<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read(buf)
    }
}

impl Seek for Input<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.seeks += 1;
        if self.seeks == self.fail_at {
            return Err(io::Error::other("seek failed"));
        }
        self.data.seek(pos)
    }
}

fn schedule(code: u8) -> [usize; 3] {
    [(code & 15) as usize, (code >> 4) as usize * 1024, 4096]
}

fn target() -> impl Fn(&[u8]) {
    let keys = [SecretKey::from_seed(&[1; 32]).unwrap()];
    let public = [keys[0].public_key()];
    let body: Vec<_> = (0..=250u8).cycle().take((1 << 20) + 17).collect();
    let fixtures = [0, 257, body.len()].map(|len| {
        let mut message = vec![0; 255];
        encrypt(&keys[0], &public, &body[..len], &mut message).unwrap();
        (len, message)
    });

    move |input| {
        let &[case, offset, read, write, failure, ..] = input else {
            return;
        };
        let (len, message) = &fixtures[case as usize % fixtures.len()];
        let expected = &body[..*len];
        let message = &message[255 - offset as usize..];
        let mut input = Input {
            data: Cursor::new(message),
            seeks: 0,
            fail_at: (failure % 6) as usize,
        };
        input.data.set_position(offset as u64);
        let mut out = Vec::new();
        let result = decrypt(
            &keys,
            &public,
            Scheduled::new(&mut input, &schedule(read)),
            Scheduled::new(&mut out, &schedule(write)),
        );

        if input.fail_at == 0 {
            let matched = result.unwrap();
            assert_eq!(matched.sender, public[0]);
            assert_eq!(matched.recipient, public[0]);
            assert_eq!(input.data.position(), message.len() as u64);
            assert!(out == expected);
        } else {
            assert_eq!(input.seeks, input.fail_at);
            assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
            // Authentication makes three seeks. The second pass seeks to the
            // payload before writing, then skips the trailer after writing.
            if input.fail_at == 5 {
                assert!(out == expected);
            } else {
                assert!(out.is_empty());
            }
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
