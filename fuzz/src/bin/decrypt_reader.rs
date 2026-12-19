#![forbid(unsafe_code)]

use std::io::{BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{PublicKey, SecretKey, decrypt_reader, encrypt};

const SEGMENT: usize = 1 << 20;
const HEADER: usize = 67 + 1680; // One recipient (DESIGN.md §5).
const MAX_OPS: usize = 64;

struct Fixture {
    key: SecretKey,
    public: PublicKey,
    plaintext: Vec<u8>,
    message: Vec<u8>,
}

fn fixtures() -> [Fixture; 3] {
    [0, SEGMENT, SEGMENT + 17].map(Fixture::new)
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
            &mut message,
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
        let (_, mut reader) = decrypt_reader(
            std::slice::from_ref(&self.key),
            std::slice::from_ref(&self.public),
            Cursor::new(&self.message),
        )
        .unwrap();
        let mut model = Cursor::new(&self.plaintext);
        // Authentication leaves the ciphertext at EOF until a segment is loaded.
        let mut ciphertext_pos = self.message.len();
        assert_eq!(reader.payload_len(), self.plaintext.len() as u64);
        assert_eq!(reader.stream_position().unwrap(), 0);

        // Each byte is one operation. Bound the number of segment reloads per case.
        for &op in ops.iter().take(MAX_OPS) {
            let n = (op & 31) as usize;
            let delta = n as i64 - 16;
            let start = model.position();
            let accessed_segment = match op >> 5 {
                0 => {
                    let mut buf = [0; 32];
                    let count = reader.read(&mut buf[..n]).unwrap();
                    // A legal short read can stop at the segment boundary.
                    let expected = model.fill_buf().unwrap();
                    assert!(count <= n);
                    assert_eq!(count == 0, n == 0 || expected.is_empty());
                    assert_eq!(&buf[..count], &expected[..count]);
                    model.consume(count);
                    count != 0
                }
                1 => {
                    let buf = reader.fill_buf().unwrap();
                    // DecryptReader exposes the rest of the current segment.
                    let remaining = SEGMENT - start as usize % SEGMENT;
                    let expected = model.fill_buf().unwrap();
                    assert_eq!(buf.len(), remaining.min(expected.len()));
                    assert!(expected.starts_with(buf));
                    let count = n.min(buf.len());
                    reader.consume(count);
                    model.consume(count);
                    start < self.plaintext.len() as u64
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
                    assert_eq!(
                        reader.seek(pos).map_err(|e| e.kind()),
                        model.seek(pos).map_err(|e| e.kind())
                    );
                    false
                }
            };
            if accessed_segment {
                let end = (start as usize / SEGMENT + 1) * SEGMENT;
                ciphertext_pos = HEADER + end.min(self.plaintext.len());
            }
            assert_eq!(reader.stream_position().unwrap(), model.position());
        }
        assert_eq!(reader.into_inner().position(), ciphertext_pos as u64);
    }
}

#[cfg(fuzzing)]
fn main() {
    // Keep setup out of the first case without forking a multithreaded process.
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .use_current_thread()
        .build_global()
        .unwrap();
    let fixtures = fixtures();
    // Warm up the reader before AFL measures the first iteration.
    for fixture in &fixtures {
        fixture.check(&[1]);
    }
    afl::fuzz!(|ops: &[u8]| {
        for fixture in &fixtures {
            fixture.check(ops);
        }
    });
}

#[cfg(not(fuzzing))]
fn main() {
    let mut ops = Vec::new();
    std::io::stdin()
        .take(MAX_OPS as u64)
        .read_to_end(&mut ops)
        .unwrap();
    for fixture in fixtures() {
        fixture.check(&ops);
    }
}

#[test]
fn replay_corpus() {
    let fixtures = fixtures();
    for entry in std::fs::read_dir("corpus/decrypt_reader").unwrap() {
        let path = entry.unwrap().path();
        eprintln!("Replaying {}", path.display());
        let ops = std::fs::read(path).unwrap();
        for fixture in &fixtures {
            fixture.check(&ops);
        }
    }
}
