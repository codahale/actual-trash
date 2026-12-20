#![forbid(unsafe_code)]

use std::{
    cell::{Cell, RefCell},
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom},
    rc::Rc,
};

use actual_trash::{PublicKey, SecretKey, decrypt_reader, encrypt};

const SEGMENT: usize = 1 << 20;
const HEADER: usize = 4725 + 2032; // One recipient (DESIGN.md §5).
const MAX_OPS: usize = 64;

struct MutableInput {
    bytes: Rc<RefCell<Vec<u8>>>,
    position: u64,
}

impl Read for MutableInput {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bytes = self.bytes.borrow();
        let start = usize::try_from(self.position).unwrap_or(usize::MAX);
        if start >= bytes.len() {
            return Ok(0);
        }
        let count = out.len().min(bytes.len() - start);
        out[..count].copy_from_slice(&bytes[start..start + count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for MutableInput {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        let position = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(n) => self.position as i128 + n as i128,
            SeekFrom::End(n) => self.bytes.borrow().len() as i128 + n as i128,
        };
        self.position = u64::try_from(position).map_err(|_| io::ErrorKind::InvalidInput)?;
        Ok(self.position)
    }
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    ReadAfter(usize),
    Seek,
    Interrupt,
    Fired,
}

struct Input<'a> {
    data: Cursor<&'a [u8]>,
    fault: &'a Cell<Fault>,
}

impl Read for Input<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.fault.get() {
            Fault::ReadAfter(0) => {
                self.fault.set(Fault::Fired);
                Err(io::Error::other("read failed"))
            }
            Fault::ReadAfter(left) => {
                let limit = left.min(buf.len());
                let n = self.data.read(&mut buf[..limit])?;
                self.fault.set(Fault::ReadAfter(left - n));
                Ok(n)
            }
            Fault::Interrupt => {
                self.fault.set(Fault::None);
                Err(io::ErrorKind::Interrupted.into())
            }
            _ => self.data.read(buf),
        }
    }
}

impl Seek for Input<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if matches!(self.fault.get(), Fault::Seek) {
            self.fault.set(Fault::Fired);
            self.data.set_position(0);
            return Err(io::Error::other("seek failed"));
        }
        self.data.seek(pos)
    }
}

struct Fixture {
    key: SecretKey,
    public: PublicKey,
    plaintext: Vec<u8>,
    message: Vec<u8>,
}

impl Fixture {
    fn new(len: usize) -> Self {
        let key = SecretKey::from_seed(&[1; 32]).unwrap();
        let public = key.public_key();
        let plaintext: Vec<_> = (0..=250u8).cycle().take(len).collect();
        let mut message = Vec::new();
        encrypt(
            &key,
            std::slice::from_ref(&public),
            &plaintext[..],
            Cursor::new(&mut message),
        )
        .unwrap();
        Self {
            key,
            public,
            plaintext,
            message,
        }
    }

    fn check(&self, ops: &[u8]) {
        let fault = Cell::new(Fault::None);
        let input = Input {
            data: Cursor::new(&self.message),
            fault: &fault,
        };
        let (_, mut reader) = decrypt_reader(
            std::slice::from_ref(&self.key),
            std::slice::from_ref(&self.public),
            input,
        )
        .unwrap();
        let mut model = Cursor::new(&self.plaintext);
        // Authentication leaves the ciphertext at EOF until a segment is loaded.
        let mut ciphertext_pos = Some(self.message.len());
        assert_eq!(reader.payload_len(), self.plaintext.len() as u64);
        assert_eq!(reader.stream_position().unwrap(), 0);

        // Each byte is one operation. Bound the number of segment reloads per case.
        for &op in ops.iter().take(MAX_OPS) {
            let n = (op & 31) as usize;
            let delta = n as i64 - 16;
            let start = model.position();
            let result = match op >> 5 {
                0 => {
                    let mut buf = [0; 32];
                    reader.read(&mut buf[..n]).map(|count| {
                        // A legal short read can stop at the segment boundary.
                        let expected = model.fill_buf().unwrap();
                        assert!(count <= n);
                        assert_eq!(count == 0, n == 0 || expected.is_empty());
                        assert_eq!(&buf[..count], &expected[..count]);
                        (count, count != 0)
                    })
                }
                1 => reader.fill_buf().map(|buf| {
                    let remaining = SEGMENT - start as usize % SEGMENT;
                    let expected = model.fill_buf().unwrap();
                    assert_eq!(buf.len(), remaining.min(expected.len()));
                    assert!(expected.starts_with(buf));
                    (n.min(buf.len()), !buf.is_empty())
                }),
                // Arm the next underlying I/O, even across cached reads and plaintext seeks.
                7 if (1..=22).contains(&n) => {
                    fault.set(match n {
                        1..=16 => Fault::ReadAfter(n - 1),
                        17 => Fault::Seek,
                        18 => Fault::Interrupt,
                        19 => Fault::ReadAfter(16),
                        20 => Fault::ReadAfter(17),
                        21 => Fault::ReadAfter(SEGMENT / 2),
                        22 => Fault::ReadAfter(SEGMENT - 1),
                        _ => unreachable!(),
                    });
                    Ok((0, false))
                }
                kind => {
                    let pos = match kind {
                        2 => SeekFrom::Start(n as u64),
                        3 => SeekFrom::Start((SEGMENT as i64 + delta) as u64),
                        4 => SeekFrom::Current(delta),
                        5 => SeekFrom::End(delta),
                        6 => SeekFrom::Start(u64::MAX - n as u64),
                        7 => SeekFrom::Start(n as u64 * SEGMENT as u64 / 32),
                        _ => unreachable!(),
                    };
                    let expected = match model.seek(pos) {
                        Ok(n) if n > self.plaintext.len() as u64 => {
                            model.set_position(start);
                            Err(io::ErrorKind::InvalidInput)
                        }
                        result => result.map_err(|e| e.kind()),
                    };
                    assert_eq!(reader.seek(pos).map_err(|e| e.kind()), expected);
                    Ok((0, false))
                }
            };
            if matches!(fault.get(), Fault::Fired) {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
                fault.set(Fault::None);
                // After an I/O error only the plaintext position is specified.
                ciphertext_pos = None;
            } else {
                let (count, accessed_segment) = result.unwrap();
                if op >> 5 == 1 {
                    reader.consume(count);
                }
                model.consume(count);
                if accessed_segment {
                    let end = (start as usize / SEGMENT + 1) * SEGMENT;
                    // The first two leaves share 28 ancestors. The third
                    // follows one more node in these three-leaf fixtures.
                    let nodes = if end > 2 * SEGMENT { 29 } else { 28 };
                    ciphertext_pos = Some(HEADER + nodes * 128 + end.min(self.plaintext.len()));
                }
            }
            assert_eq!(reader.stream_position().unwrap(), model.position());
        }
        if let Some(pos) = ciphertext_pos {
            assert_eq!(reader.into_inner().data.position(), pos as u64);
        }
    }

    fn check_mutation(&self, ops: &[u8]) {
        assert_eq!(self.plaintext.len(), SEGMENT + 17);
        let bytes = Rc::new(RefCell::new(self.message.clone()));
        let input = MutableInput {
            bytes: Rc::clone(&bytes),
            position: 0,
        };
        let (_, mut reader) = decrypt_reader(
            std::slice::from_ref(&self.key),
            std::slice::from_ref(&self.public),
            input,
        )
        .unwrap();
        let warm = (ops[3] & 1) as usize;
        let zone = ops[4] % 3; // First leaf, second leaf, or signed root node.
        let offset = u16::from_le_bytes([ops[5], ops[6]]) as usize;
        let first_leaf = HEADER + 28 * 128;
        let position = match zone {
            0 => first_leaf + offset % SEGMENT,
            1 => first_leaf + SEGMENT + offset % 17,
            _ => HEADER + offset % 128,
        };
        let check_leaf =
            |reader: &mut actual_trash::DecryptReader<MutableInput>, leaf: usize, valid: bool| {
                reader
                    .seek(SeekFrom::Start((leaf * SEGMENT) as u64))
                    .unwrap();
                if valid {
                    let end = ((leaf + 1) * SEGMENT).min(self.plaintext.len());
                    assert_eq!(
                        reader.fill_buf().unwrap(),
                        &self.plaintext[leaf * SEGMENT..end]
                    );
                } else {
                    assert_eq!(
                        reader.fill_buf().unwrap_err().kind(),
                        io::ErrorKind::InvalidData
                    );
                }
            };

        check_leaf(&mut reader, warm, true);
        bytes.borrow_mut()[position] ^= 1 << (ops[7] & 7);
        // The previously authenticated leaf may still be cached.
        check_leaf(&mut reader, warm, true);
        let other = 1 - warm;
        check_leaf(&mut reader, other, zone != 2 && zone as usize != other);
        check_leaf(&mut reader, warm, zone != 2 && zone as usize != warm);
        bytes.borrow_mut()[position] ^= 1 << (ops[7] & 7);
        check_leaf(&mut reader, other, true);
        check_leaf(&mut reader, warm, true);
    }
}

fn target() -> impl Fn(&[u8]) {
    // End(-16) lands at the start of the third segment in the last fixture.
    let fixtures = [0, SEGMENT, SEGMENT + 17, 2 * SEGMENT + 16].map(Fixture::new);
    move |ops| {
        if ops.len() == 8 && ops.starts_with(b"mut") {
            fixtures[2].check_mutation(ops);
            return;
        }
        for fixture in &fixtures {
            fixture.check(ops);
        }
    }
}

fn main() {
    actual_trash_fuzz::run(target, &[1]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
