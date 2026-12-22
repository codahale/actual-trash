use std::io::{self, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, SecretKey, verify, verify_many, verify_range, verify_readers, verify_stream,
};
// cargo bolero instruments all integration binaries, even those without properties.
use bolero as _;

#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;
#[path = "support/fail_read_after.rs"]
mod fail_read_after;
use fail_read_after::FailReadAfter;

#[path = "support/layout.rs"]
pub mod layout;
use layout::{FLAT, INDEX_ROOT, NODE, OUTBOARD, SALT, SEGMENT as S};

fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut out)
        .unwrap();
    out
}

#[test]
fn mixed_signatures_share_one_pass_and_preserve_matching_order() {
    let [a, b, c] = [1, 2, 3].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let signers = [a.public_key(), b.public_key(), c.public_key()];
    let file = vec![5; 4 * S + 1];
    let first = indexed(&b, &file);
    let second = a.sign(file.as_slice()).unwrap();
    let mut bad = indexed(&c, &file);
    *bad.last_mut().unwrap() ^= 1;
    let signatures = [bad.as_slice(), &first, &second, &first[..FLAT]];
    let steps = [0, 311, 19];
    let mut readers = signatures.map(|s| Scheduled::new(s, &steps));
    let mut staged = Vec::new();
    let keys = verify_readers(
        &signers,
        Scheduled::new(file.as_slice(), &steps),
        &mut readers,
        2,
        &mut staged,
    )
    .unwrap();
    assert_eq!(keys, [&signers[1], &signers[0]]);
    assert_eq!(staged, file);
    assert!(matches!(
        verify_many(&signers, file.as_slice(), &signatures, 3),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn rejection_stops_at_an_impossible_threshold_and_preserves_shared_salts() {
    let [a, b] = [1, 2].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let keys = [a.public_key(), b.public_key()];
    let data = vec![7; 2 * S + 1];
    let first = indexed(&a, &data);
    let second = indexed(&b, &data);
    let short = indexed(&b, b"short");
    let mut bad = second.clone();
    bad[OUTBOARD] ^= 1;

    // One worker makes the first batch exactly one leaf.
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            let file = |limit| FailReadAfter::new(&data, limit);
            assert!(matches!(
                verify_many(&keys, file(0), &[&first, &short], 2),
                Err(Error::InvalidSignature)
            ));
            assert!(matches!(
                verify_many(&keys, file(S), &[&first, &first, &bad], 2),
                Err(Error::InvalidSignature)
            ));
            for surviving in [second.as_slice(), &second[..FLAT]] {
                let signatures = [bad.as_slice(), &first, surviving];
                let matched = verify_many(&keys, data.as_slice(), &signatures, 2).unwrap();
                assert_eq!(matched, [&keys[0], &keys[1]]);
            }
        });
}

#[test]
fn an_invalid_index_never_counts_as_its_prefix() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let signers = [key.public_key()];
    for length in [0, 1, 2 * S + 13] {
        let file = vec![42; length];
        let mut sig = indexed(&key, &file);
        let check = |s: &[u8]| verify(&signers, file.as_slice(), s).is_ok();
        for at in [0, FLAT - 1, FLAT, FLAT + 1, OUTBOARD - 1, sig.len() - 1] {
            assert_eq!(check(&sig[..at]), at == FLAT);
        }
        for at in [0, SALT, FLAT, INDEX_ROOT, sig.len() - 1] {
            sig[at] ^= 1;
            assert!(!check(&sig));
            sig[at] ^= 1;
        }
        sig.push(0);
        assert!(!check(&sig));
        assert_eq!(
            verify_many(&signers, file.as_slice(), &[&sig[..], &sig[..FLAT]], 1).unwrap(),
            [&signers[0]]
        );
    }
}

#[test]
fn a_signature_read_error_fails_the_whole_operation() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let file = vec![0; S + 1];
    let sig = indexed(&key, &file);
    for at in [0, FLAT, OUTBOARD, sig.len()] {
        let mut readers = [sig.len() + 1, at].map(|cut| FailReadAfter::new(&sig, cut));
        assert!(matches!(
            verify_readers(
                &[key.public_key()],
                file.as_slice(),
                &mut readers,
                1,
                io::sink()
            ),
            Err(Error::Io(_))
        ));
    }
}

#[test]
fn one_signature_per_key_must_cover_every_released_byte() {
    let [a, b, c] = [1, 2, 3].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let keys = [a.public_key(), b.public_key(), c.public_key()];
    let mut data = vec![2; S + 1];
    let good = indexed(&b, &data);
    data[S] ^= 1;
    let first = indexed(&a, &data);
    data[S] ^= 1;
    data[0] ^= 1;
    let last = indexed(&c, &data);
    let last_by_a = indexed(&a, &data);
    data[0] ^= 1;
    for other in [&last, &last_by_a] {
        let mut inputs = [first.as_slice(), &good, other];
        let mut seekable = inputs.map(Cursor::new);
        let mut out = Vec::new();
        assert!(matches!(
            verify_stream(&keys, data.as_slice(), &mut inputs, 2, &mut out),
            Err(Error::InvalidSignature)
        ));
        assert_eq!(out, &data[..S]);
        out.clear();
        assert!(matches!(
            verify_range(
                &keys,
                Cursor::new(&data),
                &mut seekable,
                2,
                (S - 1) as u64,
                None,
                &mut out
            ),
            Err(Error::InvalidSignature)
        ));
        assert_eq!(out, &data[S - 1..S]);
    }
}

#[test]
fn surviving_signatures_determine_key_order_after_late_rejection() {
    let [a, b] = [1, 2].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let keys = [a.public_key(), b.public_key()];
    let mut data = vec![7; S + 1];
    let first = indexed(&a, &data);
    let second = indexed(&b, &data);
    let mut trailing = first.clone();
    trailing.push(0);
    data[S] ^= 1;
    let wrong_last = indexed(&a, &data);
    data[S] ^= 1;

    for bad in [&wrong_last, &trailing] {
        let mut inputs = [bad.as_slice(), &second, &first];
        let mut seekable = inputs.map(Cursor::new);
        let expected = [&keys[1], &keys[0]];
        assert_eq!(
            verify_stream(&keys, data.as_slice(), &mut inputs, 2, io::sink()).unwrap(),
            expected
        );
        assert_eq!(
            verify_range(
                &keys,
                Cursor::new(&data),
                &mut seekable,
                2,
                0,
                None,
                io::sink()
            )
            .unwrap(),
            expected
        );
    }
}

#[test]
fn release_precedes_later_read_and_end_checks() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let keys = [key.public_key()];
    let data = vec![7; S + 3];
    let sig = indexed(&key, &data);
    let mut out = Vec::new();
    let file = FailReadAfter::new(&data, S);
    assert!(matches!(
        verify_stream(&keys, file, &mut [sig.as_slice()], 1, &mut out),
        Err(Error::Io(_))
    ));
    assert_eq!(out, &data[..S]);
    let mut extra = sig.clone();
    extra.push(0);
    out.clear();
    assert!(matches!(
        verify_stream(&keys, data.as_slice(), &mut [extra.as_slice()], 1, &mut out),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, data);
    out.clear();
    let mut readers = [extra.as_slice(), &sig].map(|s| Scheduled::new(s, &[0, 131, 13]));
    let file = Scheduled::new(data.as_slice(), &[37, 0, 1017]);
    assert_eq!(
        verify_stream(&keys, file, &mut readers, 1, &mut out).unwrap(),
        [&keys[0]]
    );
    assert_eq!(out, data);
}

#[test]
fn empty_reads_check_signatures_lengths_and_threshold() {
    let [a, b] = [1, 2].map(|x| SecretKey::from_seed(&[x; 32]).unwrap());
    let keys = [a.public_key(), b.public_key()];
    for data in [b"".as_slice(), b"x"] {
        let first = indexed(&a, data);
        let second = indexed(&b, data);
        let other = indexed(&b, b"wrong length");
        let mut extra = second.clone();
        extra.push(0);
        for (sig, ok) in [
            (second.as_slice(), true),
            (&first, false),
            (&second[..FLAT], false),
            (&other, false),
            (&extra, false),
        ] {
            let mut readers = [first.as_slice(), sig];
            let mut seekable = readers.map(Cursor::new);
            assert_eq!(
                verify_stream(&keys, data, &mut readers, 2, io::sink()).is_ok(),
                ok
            );
            assert_eq!(
                verify_range(
                    &keys,
                    Cursor::new(data),
                    &mut seekable,
                    2,
                    data.len() as u64,
                    Some(0),
                    io::sink()
                )
                .is_ok(),
                ok
            );
        }
        for (x, n) in [(data.len() as u64 + 1, 0), (0, u64::MAX)] {
            assert!(matches!(
                verify_range(
                    &keys,
                    Cursor::new(data),
                    &mut [Cursor::new(&first)],
                    1,
                    x,
                    Some(n),
                    io::sink()
                ),
                Err(Error::InvalidLength)
            ));
        }
    }
}

#[test]
fn ranges_check_only_required_paths_and_whole_intersecting_leaves() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let keys = [key.public_key()];
    let mut file: Vec<u8> = (0u8..=250).cycle().take(6 * S + 37).collect();
    let mut sig = indexed(&key, &file);
    for (x, n) in [
        (0, 1),
        (S - 3, 6),
        (4 * S - 1, 5),
        (5 * S + 14, S + 23),
        (6 * S, 37),
    ] {
        let mut out = Vec::new();
        verify_range(
            &keys,
            Cursor::new(&file),
            &mut [Cursor::new(&sig)],
            1,
            x as u64,
            Some(n as u64),
            &mut out,
        )
        .unwrap();
        assert_eq!(out, &file[x..x + n]);
    }
    // The last leaf needs only the root and its right child on this path.
    sig[OUTBOARD + NODE] ^= 1;
    file[0] ^= 1;
    let mut out = Vec::new();
    verify_range(
        &keys,
        FailReadAfter::new(&file, 38),
        &mut [FailReadAfter::new(&sig, OUTBOARD + 2 * NODE + 1)],
        1,
        (6 * S) as u64,
        Some(1),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, &file[6 * S..6 * S + 1]);
    file[6 * S + 36] ^= 1;
    assert!(matches!(
        verify_range(
            &keys,
            Cursor::new(&file),
            &mut [Cursor::new(&sig)],
            1,
            (6 * S) as u64,
            Some(1),
            io::sink()
        ),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn range_offsets_are_relative_to_the_current_positions() {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let file = vec![42; 2 * S + 1];
    let sig = indexed(&key, &file[3..]);
    let mut data = Cursor::new(file);
    data.seek(SeekFrom::Start(3)).unwrap();
    let mut input = Cursor::new([&[0; 7][..], &sig].concat());
    input.seek(SeekFrom::Start(7)).unwrap();
    let mut out = Vec::new();
    verify_range(
        &[key.public_key()],
        &mut data,
        &mut [input],
        1,
        S as u64,
        None,
        &mut out,
    )
    .unwrap();
    assert_eq!(out, vec![42; S - 2]);
}

#[test]
fn range_paths_seek_only_to_roots_and_right_subtrees() {
    struct Tracked(Cursor<Vec<u8>>, Vec<u64>);
    impl Read for Tracked {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.0.read(bytes)
        }
    }
    impl Seek for Tracked {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            if let SeekFrom::Start(offset) = pos {
                self.1.push(offset);
            }
            self.0.seek(pos)
        }
    }

    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let file = vec![17; 3 * S + 1];
    let mut index = Tracked(Cursor::new(indexed(&key, &file)), Vec::new());
    verify_range(
        &[key.public_key()],
        Cursor::new(file),
        std::slice::from_mut(&mut index),
        1,
        0,
        None,
        io::sink(),
    )
    .unwrap();
    let root = OUTBOARD as u64;
    let right = root + 2 * NODE as u64;
    assert_eq!(index.1, [root, root, root, right, root, right]);
}

#[test]
fn a_range_rechecks_the_original_root_after_an_index_changes() {
    struct Changed(Cursor<Vec<u8>>);
    impl Seek for Changed {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    impl Read for Changed {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let start = self.0.position();
            let n = self.0.read(bytes)?;
            if start == OUTBOARD as u64 && n > 0 {
                self.0.get_mut()[OUTBOARD] ^= 1;
            }
            Ok(n)
        }
    }
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let data = vec![17; S + 1];
    let mut index = Changed(Cursor::new(indexed(&key, &data)));
    let mut out = Vec::new();
    assert!(matches!(
        verify_range(
            &[key.public_key()],
            Cursor::new(&data),
            std::slice::from_mut(&mut index),
            1,
            (S - 1) as u64,
            None,
            &mut out
        ),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, [17]);
}
