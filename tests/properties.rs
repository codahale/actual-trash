#![forbid(unsafe_code)]

use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom, Write};

use actual_trash::{
    Error, PublicKey, SIGNATURE_SIZE, SecretKey, decrypt, decrypt_reader, encrypt, verify,
    verify_many, verify_many_with_staging,
};
use proptest::{prelude::*, sample::Index, test_runner::FileFailurePersistence};
use verified_garbage::hashes::sha3::Shake256;

const SEGMENT: usize = 1 << 20;

fn lengths() -> impl Strategy<Value = usize> {
    prop_oneof![
        5 => 0usize..=65536,
        4 => prop::sample::select(vec![0, 1, 15, 16, 17, 31, 32, 33]),
        2 => SEGMENT - 1..=SEGMENT + 1,
        1 => (prop::sample::select(vec![2, 4, 8]), 0usize..=2)
            .prop_map(|(segments, delta)| segments * SEGMENT - 1 + delta),
    ]
}

// Keep the generated input small enough to shrink and print even for large bodies.
fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0; len];
    Shake256::digest(&seed.to_le_bytes(), &mut body);
    body
}

// Zero means Interrupted. Each cycle must allow at least one transfer.
fn schedule() -> impl Strategy<Value = Vec<usize>> {
    prop::collection::vec(prop_oneof![1 => Just(0), 3 => 1usize..=4096], 1..=8)
        .prop_filter("must make progress", |steps| steps.iter().any(|&n| n > 0))
}

struct Choppy<'a, T> {
    inner: T,
    steps: std::iter::Cycle<std::slice::Iter<'a, usize>>,
}

impl<'a, T> Choppy<'a, T> {
    fn new(inner: T, schedule: &'a [usize]) -> Self {
        Self {
            inner,
            steps: schedule.iter().cycle(),
        }
    }

    fn next(&mut self, len: usize) -> io::Result<usize> {
        match *self.steps.next().unwrap() {
            0 => Err(io::ErrorKind::Interrupted.into()),
            limit => Ok(len.min(limit)),
        }
    }
}

impl<T: Read> Read for Choppy<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.read(&mut buf[..n])
    }
}

impl<T: Seek> Seek for Choppy<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl<T: Write> Write for Choppy<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.next(buf.len())?;
        self.inner.write(&buf[..n])
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Fail once, counting bytes across seeks so the error can occur on either pass.
struct FailReadAfter<'a>(Cursor<&'a [u8]>, usize);

impl Read for FailReadAfter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1 == 0 && !buf.is_empty() {
            self.1 = usize::MAX;
            return Err(io::Error::other("read failed"));
        }
        let limit = self.1.min(buf.len());
        let n = self.0.read(&mut buf[..limit])?;
        self.1 -= n;
        Ok(n)
    }
}

impl Seek for FailReadAfter<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

struct FailAfter(usize);

impl Write for FailAfter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0 == 0 {
            return Err(io::Error::other("write failed"));
        }
        let n = self.0.min(buf.len());
        self.0 -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[track_caller]
fn assert_io_error<T>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
}

fn keys() -> ([SecretKey; 1], [PublicKey; 1]) {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let public = key.public_key();
    ([key], [public])
}

fn check_signature(body: &[u8], sign: &[usize], check: &[usize]) {
    let (keys, public) = keys();
    let sig = keys[0].sign(Choppy::new(body, sign)).unwrap();
    verify(&public, Choppy::new(body, check), &sig).unwrap();
    verify(&public, body, &sig).unwrap();
}

fn check_encryption(
    body: &[u8],
    read: &[usize],
    write: &[usize],
    reread: &[usize],
    output: &[usize],
) {
    let (keys, public) = keys();
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &public,
        Choppy::new(body, read),
        Choppy::new(&mut msg, write),
    )
    .unwrap();
    let mut out = Vec::new();
    let matched = decrypt(
        &keys,
        &public,
        Choppy::new(Cursor::new(&msg), reread),
        Choppy::new(&mut out, output),
    )
    .unwrap();
    assert!(out == body);
    assert!(matched.sender == public[0]);
    assert!(matched.recipient == public[0]);
}

fn prefixed_message(
    sender: &SecretKey,
    recipients: &[PublicKey],
    body: &[u8],
    offset: usize,
) -> Cursor<Vec<u8>> {
    let mut msg = vec![0; offset];
    encrypt(sender, recipients, body, &mut msg).unwrap();
    let mut input = Cursor::new(msg);
    input.set_position(offset as u64);
    input
}

fn check_decryption(body: &[u8], offset: usize) {
    let (keys, public) = keys();
    let mut input = prefixed_message(&keys[0], &public, body, offset);
    let mut out = Vec::new();
    decrypt(&keys, &public, &mut input, &mut out).unwrap();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    assert!(out == body);
}

fn check_corruption(body: &[u8], offset: usize, bit: usize) {
    let (keys, public) = keys();
    let mut input = prefixed_message(&keys[0], &public, body, offset);
    let msg = &mut input.get_mut()[offset..];
    let i = (bit / 8) % msg.len();
    msg[i] ^= 1 << (bit % 8);

    let mut out = Vec::new();
    let result = decrypt(&keys, &public, input, &mut out);
    assert!(matches!(result, Err(Error::InvalidMessage)));
    assert!(out.is_empty());
}

#[test]
fn reader_recovers_after_a_partial_segment_read() {
    let (keys, public) = keys();
    let body = payload(42, SEGMENT + 17);
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, &body[..], &mut msg).unwrap();

    for rewind in [false, true] {
        // Read the entire message for authentication, then one segment and seven bytes.
        let input = FailReadAfter(Cursor::new(&msg), msg.len() + SEGMENT + 7);
        let input = Choppy::new(input, &[0, 307, 4096]);
        let (_, mut reader) = decrypt_reader(&keys, &public, input).unwrap();
        assert!(reader.fill_buf().unwrap() == &body[..SEGMENT]);
        reader.consume(SEGMENT);
        assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(reader.stream_position().unwrap(), SEGMENT as u64);

        // Retry in place or revisit the segment whose cache was partially overwritten.
        if rewind {
            reader.rewind().unwrap();
        }
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        let start = if rewind { 0 } else { SEGMENT };
        assert!(out == body[start..]);
        assert_eq!(reader.stream_position().unwrap(), body.len() as u64);
    }
}

#[test]
fn verification_propagates_staging_failures() {
    let (keys, public) = keys();
    let body = b"payload".as_slice();
    let signatures = [keys[0].sign(body).unwrap()];
    assert_io_error(verify_many_with_staging(
        &public,
        body,
        &signatures,
        1,
        FailAfter(3),
    ));
    let mut staged = Vec::new();
    verify_many_with_staging(
        &public,
        body,
        &signatures,
        1,
        Choppy::new(&mut staged, &[0, 2]),
    )
    .unwrap();
    assert_eq!(staged, body);
}

#[test]
fn output_operations_propagate_flush_failures() {
    struct FailFlush;

    impl Write for FailFlush {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    let (keys, public) = keys();
    let body = b"payload".as_slice();
    let signatures = [keys[0].sign(body).unwrap()];
    assert_io_error(verify_many_with_staging(
        &public,
        body,
        &signatures,
        1,
        FailFlush,
    ));
    assert_io_error(encrypt(&keys[0], &public, body, FailFlush));
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, body, &mut msg).unwrap();
    assert_io_error(decrypt(&keys, &public, Cursor::new(msg), FailFlush));
}

#[test]
fn multibatch_messages_and_signatures_work_across_worker_counts() {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let one = pool(1);
    let four = pool(4);
    let (keys, public) = keys();
    let body = payload(42, 9 * SEGMENT + 17);
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut msg = Vec::new();
        let sig = writer.install(|| {
            encrypt(&keys[0], &public, &body[..], &mut msg).unwrap();
            keys[0].sign(&body[..]).unwrap()
        });
        reader.install(|| {
            verify(&public, &body[..], &sig).unwrap();
            let mut out = Vec::new();
            decrypt(&keys, &public, Cursor::new(&msg), &mut out).unwrap();
            assert!(out == body);
        });
    }
}

#[test]
fn streaming_round_trips_survive_different_batch_and_io_boundaries() {
    let body = payload(17, 6 * SEGMENT + 1);
    let small = &[0, 307, 17];
    let large = &[SEGMENT - 1, 0, SEGMENT + 1];
    for workers in [1, 3, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            check_encryption(&body, small, large, large, small);
            check_encryption(&body, large, small, small, large);
        });
    }
}

#[test]
fn block_and_segment_boundaries() {
    let steps = &[0, 307];
    for len in [0, 1, 15, 16, 17, SEGMENT - 1, SEGMENT, SEGMENT + 1] {
        let body = payload(2, len);
        check_signature(&body, steps, steps);
        check_encryption(&body, steps, steps, steps, steps);
        check_decryption(&body, 17);
        check_corruption(&body, 17, len * 8);
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn public_key_encoding_is_canonical(
        seed in any::<[u8; 32]>(), index in any::<Index>(), replacement in any::<u8>(),
    ) {
        let key = SecretKey::from_seed(&seed).unwrap().public_key();
        let mut encoded = key.encode().into_bytes();
        prop_assert!(PublicKey::decode(&encoded).unwrap() == key);
        let i = index.index(encoded.len());
        encoded[i] = replacement;
        if let Ok(decoded) = PublicKey::decode(&encoded) {
            prop_assert!(decoded.encode().as_bytes() == encoded);
        }
        encoded[i] = b'=';
        prop_assert!(matches!(PublicKey::decode(&encoded), Err(Error::InvalidKey)));
    }

    #[test]
    fn first_acceptable_signer(
        others in prop::collection::vec(1u8..=4, 1..=6),
        first in any::<Index>(), second in any::<Index>(),
    ) {
        let key = SecretKey::from_seed(&[0; 32]).unwrap();
        let sig = key.sign(io::empty()).unwrap();
        let mut signers: Vec<_> = others.into_iter()
            .map(|id| SecretKey::from_seed(&[id; 32]).unwrap().public_key())
            .collect();
        prop_assert!(matches!(verify(&[], io::empty(), &sig), Err(Error::InvalidKey)));
        prop_assert!(matches!(verify(&signers, io::empty(), &sig), Err(Error::InvalidSignature)));

        let i = first.index(signers.len() + 1);
        signers.insert(i, key.public_key());
        let j = second.index(signers.len() + 1);
        signers.insert(j, key.public_key());
        let matched = verify(&signers, io::empty(), &sig).unwrap();
        prop_assert!(std::ptr::eq(matched, &signers[i.min(j)]));
    }

    #[test]
    fn signature_thresholds_match_individual_verification(
        signer_ids in prop::collection::vec(0usize..3, 1..=6),
        signature_ids in prop::collection::vec(0usize..3, 0..=8),
    ) {
        let file = b"release".as_slice();
        let keys = [1, 2, 3].map(|id| SecretKey::from_seed(&[id; 32]).unwrap());
        let signed = keys.each_ref().map(|key| key.sign(file).unwrap());
        let signers: Vec<_> = signer_ids.iter().map(|&i| keys[i].public_key()).collect();
        let signatures: Vec<_> = signature_ids.iter().map(|&i| &signed[i]).collect();

        let mut expected = Vec::new();
        for &signature in &signatures {
            match verify(&signers, file, signature) {
                Ok(key) if !expected.contains(&key) => expected.push(key),
                Ok(_) | Err(Error::InvalidSignature) => {}
                Err(e) => return Err(TestCaseError::fail(e.to_string())),
            }
        }
        for threshold in 0..=expected.len() + 1 {
            let result = verify_many(&signers, file, &signatures, threshold);
            if threshold == 0 || threshold > expected.len() {
                prop_assert!(matches!(result, Err(Error::InvalidSignature)));
            } else {
                prop_assert_eq!(&result.unwrap(), &expected);
            }
        }
    }

    #[test]
    fn rejects_changed_signatures_and_files(
        seed in any::<u64>(), len in lengths(), index in any::<Index>(),
        bit in 0u8..8, suffix in prop::collection::vec(any::<u8>(), 1..=16),
    ) {
        let (keys, public) = keys();
        let mut body = payload(seed, len.max(1));
        let mut sig = keys[0].sign(&body[..]).unwrap();
        let rejected = |file: &[u8], signature: &[u8]| {
            matches!(verify(&public, file, signature), Err(Error::InvalidSignature))
        };

        let i = index.index(sig.len());
        sig[i] ^= 1 << bit;
        prop_assert!(rejected(&body, &sig));
        sig[i] ^= 1 << bit;
        prop_assert!(rejected(&body, &sig[..i]));
        prop_assert!(rejected(&body, &sig[..SIGNATURE_SIZE - 1]));
        let extended = [sig.as_slice(), &suffix].concat();
        prop_assert!(rejected(&body, &extended[..SIGNATURE_SIZE + 1]));
        prop_assert!(rejected(&body, &extended));

        let i = index.index(body.len());
        body[i] ^= 1 << bit;
        prop_assert!(rejected(&body, &sig));
        body[i] ^= 1 << bit;
        prop_assert!(rejected(&body[..i], &sig));
        body.extend_from_slice(&suffix);
        prop_assert!(rejected(&body, &sig));
    }

    #[test]
    fn io_errors_never_sign_or_verify_a_prefix(offset in lengths()) {
        let (keys, public) = keys();
        let prefix = vec![23; offset];
        let sig = keys[0].sign(&prefix[..]).unwrap();
        let input = || FailReadAfter(Cursor::new(&prefix[..]), offset);
        assert_io_error(keys[0].sign(input()));
        assert_io_error(verify(&public, input(), &sig));
    }

    #[test]
    fn signcryption_propagates_io_failures(
        offset in lengths(), wire in any::<Index>(),
    ) {
        let (keys, public) = keys();
        let body = vec![23; offset + 1];
        let mut msg = Vec::new();
        encrypt(&keys[0], &public, &body[..], &mut msg).unwrap();
        let cut = if offset == 0 { 0 } else { wire.index(msg.len()) };
        let input = FailReadAfter(Cursor::new(&body[..]), offset);
        assert_io_error(encrypt(&keys[0], &public, input, io::sink()));
        assert_io_error(encrypt(&keys[0], &public, &body[..], FailAfter(cut)));
        assert_io_error(decrypt(&keys, &public, Cursor::new(&msg), FailAfter(offset)));

        let mut out = Vec::new();
        let input = FailReadAfter(Cursor::new(&msg), cut);
        assert_io_error(decrypt(&keys, &public, input, &mut out));
        prop_assert!(out.is_empty());

        let input = FailReadAfter(Cursor::new(&msg), msg.len() + offset);
        assert_io_error(decrypt(&keys, &public, input, &mut out));
        prop_assert!(body.starts_with(&out));
    }

    #[test]
    fn signatures_survive_short_and_interrupted_io(
        seed in any::<u64>(), len in lengths(), sign in schedule(), check in schedule(),
    ) {
        check_signature(&payload(seed, len), &sign, &check);
    }

    #[test]
    fn encryption_survives_short_and_interrupted_io(
        seed in any::<u64>(), len in lengths(),
        read in schedule(), write in schedule(), reread in schedule(), output in schedule(),
    ) {
        check_encryption(&payload(seed, len), &read, &write, &reread, &output);
    }

    #[test]
    fn decryption_starts_at_current_position_and_ends_at_eof(seed in any::<u64>(), len in lengths(), offset in 1usize..256) {
        check_decryption(&payload(seed, len), offset);
    }

    #[test]
    fn corruption_releases_no_plaintext(
        seed in any::<u64>(), len in lengths(), offset in 0usize..256, bit in any::<usize>(),
    ) {
        check_corruption(&payload(seed, len), offset, bit);
    }
}
