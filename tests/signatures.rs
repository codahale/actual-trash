use std::io::{self, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, SecretKey, strip_index, verify, verify_range, verify_reader, verify_stream,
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
use layout::{FLAT, INDEX_ROOT, NODE, OUTBOARD, SALT, SEGMENT as S, TAG, VK};

fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut out)
        .unwrap();
    out
}

#[test]
fn flat_and_indexed_signatures_verify_and_stage_in_one_pass() {
    let [a, b] = [1, 2].map(|x| SecretKey::from_slh_seed(&[x; 96]));
    let signers = [a.identity(), b.identity(), b.identity()];
    let file = vec![5; 4 * S + 1];
    let idx = indexed(&b, &file);
    let flat = a.sign(file.as_slice()).unwrap();
    let steps = [0, 311, 19];

    for (sig, expected_idx) in [(idx.as_slice(), 1), (flat.as_slice(), 0)] {
        let mut staged = Vec::new();
        let matched = verify_reader(
            &signers,
            Scheduled::new(file.as_slice(), &steps),
            Scheduled::new(sig, &steps),
            &mut staged,
        )
        .unwrap();
        assert!(std::ptr::eq(matched, &signers[expected_idx]));
        assert_eq!(staged, file);
    }

    assert!(matches!(
        verify_reader::<actual_trash::Identity>(&[], file.as_slice(), flat.as_slice(), io::sink()),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn an_invalid_index_never_counts_as_its_prefix() {
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let signers = [key.identity()];
    for length in [0, 1, 2 * S + 13] {
        let file = vec![42; length];
        let mut sig = indexed(&key, &file);
        let check = |s: &[u8]| verify(&signers, file.as_slice(), s).is_ok();
        // Truncating an indexed signature to FLAT leaves leading tag 1, so it is rejected.
        for at in [0, FLAT - 1, FLAT, FLAT + 1, OUTBOARD - 1, sig.len() - 1] {
            assert!(!check(&sig[..at]), "unexpected accept at len {at}");
        }
        // Explicitly stripping the index rewrites tag 1 -> 0 and verifies as a flat signature.
        let stripped = strip_index(sig.as_slice()).unwrap();
        assert!(check(stripped.as_slice()));
        for at in [
            0,
            TAG,
            TAG + VK,
            TAG + VK + SALT,
            FLAT,
            INDEX_ROOT,
            sig.len() - 1,
        ] {
            sig[at] ^= 1;
            assert!(!check(&sig));
            sig[at] ^= 1;
        }
        sig.push(0);
        assert!(!check(&sig));
    }
}

#[test]
fn a_signature_read_error_fails_the_whole_operation() {
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let file = vec![0; S + 1];
    let sig = indexed(&key, &file);
    for at in [0, FLAT, OUTBOARD, sig.len()] {
        let reader = FailReadAfter::new(&sig, at);
        assert!(matches!(
            verify_reader(&[key.identity()], file.as_slice(), reader, io::sink()),
            Err(Error::Io(_))
        ));
    }
}

#[test]
fn release_precedes_later_read_and_end_checks() {
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let keys = [key.identity()];
    let data = vec![7; S + 3];
    let sig = indexed(&key, &data);
    let mut out = Vec::new();
    let file = FailReadAfter::new(&data, S);
    assert!(matches!(
        verify_stream(&keys, file, sig.as_slice(), &mut out),
        Err(Error::Io(_))
    ));
    assert_eq!(out, &data[..S]);
    let mut extra = sig.clone();
    extra.push(0);
    out.clear();
    assert!(matches!(
        verify_stream(&keys, data.as_slice(), extra.as_slice(), &mut out),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, data);
    out.clear();
    let reader = Scheduled::new(sig.as_slice(), &[0, 131, 13]);
    let file = Scheduled::new(data.as_slice(), &[37, 0, 1017]);
    assert!(std::ptr::eq(
        verify_stream(&keys, file, reader, &mut out).unwrap(),
        &keys[0]
    ));
    assert_eq!(out, data);
}

#[test]
fn empty_reads_check_signature_and_length() {
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let keys = [key.identity()];
    for data in [b"".as_slice(), b"x"] {
        let good = indexed(&key, data);
        let flat = strip_index(good.as_slice()).unwrap();
        let other = indexed(&key, b"wrong length");
        let mut extra = good.clone();
        extra.push(0);
        for (sig, ok) in [
            (good.as_slice(), true),
            (&good[..FLAT], false),
            (flat.as_slice(), false),
            (&other, false),
            (&extra, false),
        ] {
            assert_eq!(verify_stream(&keys, data, sig, io::sink()).is_ok(), ok);
            assert_eq!(
                verify_range(
                    &keys,
                    Cursor::new(data),
                    Cursor::new(sig),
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
                    Cursor::new(&good),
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
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let keys = [key.identity()];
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
            Cursor::new(&sig),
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
        FailReadAfter::new(&sig, OUTBOARD + 2 * NODE + 1),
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
            Cursor::new(&sig),
            (6 * S) as u64,
            Some(1),
            io::sink()
        ),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn range_offsets_are_relative_to_the_current_positions() {
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let file = vec![42; 2 * S + 1];
    let sig = indexed(&key, &file[3..]);
    let mut data = Cursor::new(file);
    data.seek(SeekFrom::Start(3)).unwrap();
    let mut input = Cursor::new([&[0; 7][..], &sig].concat());
    input.seek(SeekFrom::Start(7)).unwrap();
    let mut out = Vec::new();
    verify_range(
        &[key.identity()],
        &mut data,
        input,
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

    let key = SecretKey::from_slh_seed(&[1; 96]);
    let file = vec![17; 3 * S + 1];
    let mut index = Tracked(Cursor::new(indexed(&key, &file)), Vec::new());
    verify_range(
        &[key.identity()],
        Cursor::new(file),
        &mut index,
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
    let key = SecretKey::from_slh_seed(&[1; 96]);
    let data = vec![17; S + 1];
    let mut index = Changed(Cursor::new(indexed(&key, &data)));
    let mut out = Vec::new();
    assert!(matches!(
        verify_range(
            &[key.identity()],
            Cursor::new(&data),
            &mut index,
            (S - 1) as u64,
            None,
            &mut out
        ),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, [17]);
}
