#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read, Write};

use actual_trash::{Error, PublicKey, SecretKey, decrypt, decrypt_seekable, encrypt, verify};
use fastrand::Rng;

const SEGMENT: usize = 1 << 20;

// Force a retry before each short transfer, including the first read or write.
struct Choppy<T> {
    inner: T,
    limit: usize,
    interrupt: bool,
}

impl<T> Choppy<T> {
    fn new(inner: T, rng: &mut Rng) -> Self {
        Self {
            inner,
            limit: rng.usize(1..=4096),
            interrupt: true,
        }
    }

    fn next(&mut self, len: usize) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            Ok(len.min(self.limit))
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    }
}

impl<T: Read> Read for Choppy<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.read(&mut buf[..n])
    }
}

impl<T: Write> Write for Choppy<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.write(&buf[..n])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn public_key_encoding_is_canonical() {
    let mut rng = Rng::with_seed(1);
    for _ in 0..64 {
        let mut seed = [0; 32];
        rng.fill(&mut seed);
        let key = SecretKey::from_seed(&seed).unwrap().public_key();
        let mut encoded = key.encode().into_bytes();
        assert_eq!(PublicKey::decode(&encoded).unwrap(), key);
        let i = rng.usize(..encoded.len());
        encoded[i] = rng.u8(..);
        if let Ok(decoded) = PublicKey::decode(&encoded) {
            assert_eq!(decoded.encode().as_bytes(), encoded);
        }
        encoded[i] = b'=';
        assert!(matches!(
            PublicKey::decode(&encoded),
            Err(Error::InvalidKey)
        ));
    }
}

#[test]
fn round_trips_survive_short_and_interrupted_io() {
    let mut rng = Rng::with_seed(2);
    let keys = [SecretKey::from_seed(&[1; 32]).unwrap()];
    let public = [keys[0].public_key()];
    let mut lengths = vec![0, 1, 15, 16, 17, SEGMENT - 1, SEGMENT, SEGMENT + 1];
    lengths.extend((0..24).map(|_| rng.usize(1..65536)));
    for n in lengths {
        let mut body = vec![0; n];
        rng.fill(&mut body);
        let sig = keys[0].sign(Choppy::new(&body[..], &mut rng)).unwrap();
        verify(&public, Choppy::new(&body[..], &mut rng), &sig).unwrap();
        verify(&public, &body[..], &sig).unwrap();

        let mut msg = Vec::new();
        encrypt(
            &keys[0],
            &public,
            Choppy::new(&body[..], &mut rng),
            Choppy::new(&mut msg, &mut rng),
        )
        .unwrap();
        let mut out = Vec::new();
        let matched = decrypt(
            &keys,
            &public,
            Choppy::new(&msg[..], &mut rng),
            Choppy::new(&mut out, &mut rng),
        )
        .unwrap();
        assert_eq!(out, body, "length {n}");

        // The seekable API starts at the caller's current position.
        let offset = rng.usize(1..256);
        let mut input = Cursor::new([vec![0; offset], msg].concat());
        input.set_position(offset as u64);
        out.clear();
        let seekable = decrypt_seekable(&keys, &public, &mut input, &mut out).unwrap();
        assert_eq!(input.position(), input.get_ref().len() as u64);
        assert_eq!(matched, seekable);
        assert_eq!(out, body, "length {n}");

        let i = rng.usize(offset..input.get_ref().len());
        input.get_mut()[i] ^= 1 << rng.u8(0..8);
        input.set_position(offset as u64);
        out.clear();
        let result = decrypt_seekable(&keys, &public, input, &mut out);
        assert!(matches!(result, Err(Error::InvalidMessage)), "length {n}");
        assert!(out.is_empty());
    }
}
