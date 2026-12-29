use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash_messages::{
    Error, Identity, SigningKey87, VerifiedReader, sign, strip_index, verify, verify_range,
    verify_reader, verify_stream,
};

mod support;
use support::{
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{indexed, keys},
    layout::{CHUNK as S, FLAT, INDEX_ROOT, NODE, OUTBOARD, SALT, TAG, VK, indexed_len},
    scheduled::Scheduled,
    signatures::{SIG_LENGTHS, SigMutation, check_sig_mutation},
};

#[test]
fn flat_and_indexed_signatures_verify_and_stage_in_one_pass() {
    let [a, b] = [1, 2].map(|x| SigningKey87::from_seed(&[x; 32]).unwrap());
    let signers = [
        Identity::from(a.verifying_key()),
        Identity::from(b.verifying_key()),
        Identity::from(b.verifying_key()),
    ];
    let file = vec![5; 4 * S + 1];
    let idx = indexed(&b, &file);
    let flat = sign(&a, file.as_slice()).unwrap();
    let steps = [0, 311, 19];

    for (sig, expected_idx, expected_vk) in [
        (idx.as_slice(), 1, b.verifying_key()),
        (flat.as_slice(), 0, a.verifying_key()),
    ] {
        let mut staged = Vec::new();
        let matched = verify_reader(
            &signers,
            Scheduled::new(file.as_slice(), &steps),
            Scheduled::new(sig, &steps),
            &mut staged,
        )
        .unwrap();
        assert!(std::ptr::eq(matched.signer, &signers[expected_idx]));
        assert_eq!(&matched.verifying_key, expected_vk);
        assert_eq!(matched.file_len, file.len() as u64);
        assert_eq!(staged, file);
    }
}

#[test]
fn verify_rejects_empty_signer_list() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let file = b"data".as_slice();
    let flat = sign(&key, file).unwrap();
    let idx = indexed(&key, file);
    let empty: &[Identity] = &[];
    assert!(matches!(
        verify(empty, file, flat.as_slice()),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        verify_reader(empty, file, flat.as_slice(), io::sink()),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        verify_stream(empty, file, idx.as_slice(), io::sink()),
        Err(Error::InvalidSignature)
    ));
    assert!(matches!(
        verify_range(
            empty,
            Cursor::new(file),
            Cursor::new(idx.as_slice()),
            0,
            None,
            io::sink()
        ),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn an_invalid_index_never_counts_as_its_prefix() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let signers = [Identity::from(key.verifying_key())];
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
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let file = vec![0; S + 1];
    let sig = indexed(&key, &file);
    for at in [0, FLAT, OUTBOARD, sig.len()] {
        let reader = FailReadAfter::new(&sig, at);
        assert!(matches!(
            verify_reader(
                &[Identity::from(key.verifying_key())],
                file.as_slice(),
                reader,
                io::sink()
            ),
            Err(Error::Io(_))
        ));
    }
}

#[test]
fn release_precedes_later_read_and_end_checks() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let keys = [Identity::from(key.verifying_key())];
    let data = vec![7; S + 3];
    let sig = indexed(&key, &data);
    let mut out = Vec::new();
    let file = FailReadAfter::new(&data, S);
    assert!(matches!(
        verify_stream(&keys, file, sig.as_slice(), &mut out),
        Err(Error::Io(_))
    ));
    assert_eq!(out, &data[..S]);
    // A failed first write must leave the next leaf unread, even on a pool.
    support::fixtures::pools().1.install(|| {
        let mut input = data.as_slice();
        let output = Fail::new(io::sink(), Fault::Write(0));
        assert!(matches!(
            verify_stream(&keys, &mut input, sig.as_slice(), output),
            Err(Error::Io(_))
        ));
        assert_eq!(input, &data[S..]);
    });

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
    let verified = verify_stream(&keys, file, reader, &mut out).unwrap();
    assert!(std::ptr::eq(verified.signer, &keys[0]));
    assert_eq!(&verified.verifying_key, key.verifying_key());
    assert_eq!(verified.file_len, data.len() as u64);
    assert_eq!(out, data);
}

#[test]
fn empty_reads_check_signature_and_length() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let keys = [Identity::from(key.verifying_key())];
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
                VerifiedReader::open(&keys, Cursor::new(data), Cursor::new(sig)).is_ok(),
                ok
            );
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
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let keys = [Identity::from(key.verifying_key())];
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
        let verified = verify_range(
            &keys,
            Cursor::new(&file),
            Cursor::new(&sig),
            x as u64,
            Some(n as u64),
            &mut out,
        )
        .unwrap();
        assert!(std::ptr::eq(verified.signer, &keys[0]));
        assert_eq!(&verified.verifying_key, key.verifying_key());
        assert_eq!(verified.file_len, file.len() as u64);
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
fn range_read_failure_releases_all_complete_leaves() {
    let (sk, _, signers, _) = keys();
    let mut file = support::fixtures::payload(37, 6 * S + 17);
    let sig = indexed(sk, &file);
    // Read past the initial buffers and fail partway through the final leaf.
    support::fixtures::pools().1.install(|| {
        let mut out = Vec::new();
        let start = S + 7;
        let verify = |bytes: &[u8], out: &mut Vec<u8>| {
            verify_range(
                signers,
                FailReadAfter::new(bytes, 5 * S + 3),
                Cursor::new(&sig),
                start as u64,
                None,
                out,
            )
        };
        assert!(matches!(verify(&file, &mut out), Err(Error::Io(_))));
        assert!(out == file[start..6 * S]);

        // An earlier invalid leaf takes precedence over the later read error.
        file[5 * S] ^= 1;
        out.clear();
        assert!(matches!(
            verify(&file, &mut out),
            Err(Error::InvalidSignature)
        ));
        assert!(out == file[start..5 * S]);
    });
}

#[test]
fn range_offsets_are_relative_to_the_current_positions() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let file = vec![42; 2 * S + 1];
    let sig = indexed(&key, &file[3..]);
    let mut data = Cursor::new(file);
    data.seek(SeekFrom::Start(3)).unwrap();
    let mut input = Cursor::new([&[0; 7][..], &sig].concat());
    input.seek(SeekFrom::Start(7)).unwrap();
    let mut out = Vec::new();
    verify_range(
        &[Identity::from(key.verifying_key())],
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
fn verified_reader_opens_at_current_positions_and_checks_only_visited_paths() {
    let (sk, _, signers, _) = keys();
    let data = support::fixtures::payload(41, 6 * S + 37);
    let mut sig = indexed(sk, &data[3..]);
    let file = || {
        let mut f = Cursor::new(&data);
        f.set_position(3);
        f
    };
    assert!(matches!(
        VerifiedReader::open(&[] as &[Identity], file(), Cursor::new(&sig)),
        Err(Error::InvalidSignature)
    ));

    // Corrupt the left subtree. The short rightmost leaf is still readable.
    sig[OUTBOARD + NODE] ^= 1;
    let mut index = Cursor::new([&[42; 7][..], &sig].concat());
    index.set_position(7);
    let (meta, mut reader) =
        VerifiedReader::open(signers, file(), Scheduled::new(index, &[0, 97, 53])).unwrap();
    assert_eq!(meta.file_len, data.len() as u64 - 3);
    reader.seek(SeekFrom::End(-34)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), &data[6 * S + 3..]);
    reader.rewind().unwrap();
    let mut byte = [99];
    assert_eq!(
        reader.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(byte, [99]);
    assert_eq!(reader.stream_position().unwrap(), 0);
}

#[test]
fn verified_reader_reuses_one_leaf_and_its_path() {
    let (sk, _, signers, _) = keys();
    let file = support::fixtures::payload(13, 2 * S + 3);
    let sig = indexed(sk, &file);
    let (file_input, arm_file) = FailReadAfter::controlled(&file);
    let (index, arm_index) = FailReadAfter::controlled(&sig);
    let (_, mut reader) = VerifiedReader::open(signers, file_input, index).unwrap();
    arm_file(0);
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
    assert!(reader.fill_buf().unwrap() == &file[..S]);
    arm_index(0);
    arm_file(0);
    reader.seek(SeekFrom::Start(S as u64 - 3)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), &file[S - 3..S]);
    reader.consume(3);
    // The sibling needs new file bytes but no additional path reads.
    assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
    assert!(reader.fill_buf().unwrap() == &file[S..2 * S]);
    reader.seek(SeekFrom::End(-3)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), &file[2 * S..]);
    // Returning to the left subtree must reload its evicted node.
    reader.rewind().unwrap();
    assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
    assert!(reader.fill_buf().unwrap() == &file[..S]);
}

#[test]
fn range_reads_each_required_pair_once() {
    struct Tracked {
        input: Cursor<Vec<u8>>,
        nodes: Vec<u64>,
        seeks: usize,
    }
    impl Read for Tracked {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let start = self.input.position();
            if start >= OUTBOARD as u64 {
                self.nodes.push((start - OUTBOARD as u64) / NODE as u64);
            }
            self.input.read(bytes)
        }
    }
    impl Seek for Tracked {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            if !matches!(pos, SeekFrom::Current(0) | SeekFrom::End(0)) {
                self.seeks += 1;
            }
            self.input.seek(pos)
        }
    }

    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let file = vec![17; 6 * S + 1];
    let mut index = Tracked {
        input: Cursor::new(indexed(&key, &file)),
        nodes: Vec::new(),
        seeks: 0,
    };
    for (start, len, pairs, seeks) in [
        (0, file.len(), &[0, 1, 2, 3, 4, 5][..], 1),
        (3 * S - 1, 2 * S + 2, &[0, 1, 3, 4, 5], 2),
        (4 * S, 1, &[0, 4, 5], 2),
        (6 * S, 1, &[0, 4], 2),
        (S, 0, &[], 0),
    ] {
        index.input.rewind().unwrap();
        index.nodes.clear();
        index.seeks = 0;
        verify_range(
            &[Identity::from(key.verifying_key())],
            Cursor::new(&file),
            &mut index,
            start as u64,
            Some(len as u64),
            io::sink(),
        )
        .unwrap();
        assert_eq!(index.nodes, pairs);
        assert_eq!(index.seeks, seeks);
    }
}

// Change a byte in the backing store immediately after a particular read.
struct Changed(Cursor<Vec<u8>>, usize, usize);
impl Seek for Changed {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}
impl Read for Changed {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let start = self.0.position() as usize;
        let n = self.0.read(bytes)?;
        if start == self.1 && n > 0 {
            self.0.get_mut()[self.2] ^= 1;
        }
        Ok(n)
    }
}

#[test]
fn verified_reader_rechecks_changed_data_after_eviction() {
    let (sk, _, signers, _) = keys();
    let data = vec![17; S + 1];
    let sig = indexed(sk, &data);
    let file = Changed(Cursor::new(data), 0, 0);
    let (_, mut reader) = VerifiedReader::open(signers, file, Cursor::new(sig)).unwrap();
    assert_eq!(reader.fill_buf().unwrap()[0], 17);
    reader.seek(SeekFrom::End(-1)).unwrap();
    reader.rewind().unwrap();
    assert_eq!(reader.fill_buf().unwrap()[0], 17);
    reader.seek(SeekFrom::End(-1)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), &[17]);
    reader.rewind().unwrap();
    assert_eq!(
        reader.fill_buf().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    // The failed read flipped the backing byte back. Retry from the same position.
    assert_eq!(reader.fill_buf().unwrap()[0], 17);
}

#[test]
fn a_range_reuses_only_authenticated_hashes_within_one_call() {
    let key = SigningKey87::from_seed(&[1; 32]).unwrap();
    let signers = [Identity::from(key.verifying_key())];
    let data = vec![17; 3 * S + 1];
    let sig = indexed(&key, &data);
    let start = (2 * S - 1) as u64;
    let mut out = Vec::new();

    // The root pair changes after it was read. Its authenticated right hash
    // still verifies the second subtree, but a fresh call must check it again.
    let mut index = Changed(Cursor::new(sig.clone()), OUTBOARD, OUTBOARD + NODE / 2);
    verify_range(
        &signers,
        Cursor::new(&data),
        &mut index,
        start,
        Some(2),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, [17, 17]);
    index.rewind().unwrap();
    out.clear();
    assert!(matches!(
        verify_range(
            &signers,
            Cursor::new(&data),
            &mut index,
            start,
            Some(2),
            &mut out
        ),
        Err(Error::InvalidSignature)
    ));
    assert!(out.is_empty());

    // Changing the unread right pair or the unread file leaf (even outside
    // the requested slice) must stop output at the first verified byte.
    let changed_index = Changed(Cursor::new(sig.clone()), OUTBOARD, OUTBOARD + 2 * NODE);
    assert!(matches!(
        verify_range(
            &signers,
            Cursor::new(&data),
            changed_index,
            start,
            Some(2),
            &mut out
        ),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, [17]);
    out.clear();
    let changed_file = Changed(Cursor::new(data), S, 3 * S - 1);
    assert!(matches!(
        verify_range(
            &signers,
            changed_file,
            Cursor::new(sig),
            start,
            Some(2),
            &mut out
        ),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(out, [17]);
}

#[test]
fn verification_propagates_staging_failures() {
    let (sk, _, senders, _) = keys();
    let body = b"payload".as_slice();
    let signature = sign(sk, body).unwrap();
    let result = verify_reader(
        senders,
        body,
        signature.as_slice(),
        Fail::new(Cursor::new(Vec::new()), Fault::Write(3)),
    );
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));

    // A rejected flat signature must not flush the bytes already staged.
    let mut staging = Fail::new(Vec::new(), Fault::Flush);
    let wrong = b"different file".as_slice();
    assert!(matches!(
        verify_reader(senders, wrong, signature.as_slice(), &mut staging),
        Err(Error::InvalidSignature)
    ));
    assert_eq!(staging.inner, wrong);
}

#[test]
fn damaged_signatures_boundaries() {
    for case in 0..SIG_LENGTHS.len() {
        check_sig_mutation(case, SigMutation::Intact, 0);
    }
    let case = 15; // 8 * CHUNK + 1
    let len = SIG_LENGTHS[case];
    let size = indexed_len(len);
    for at in [
        0,
        TAG,
        TAG + VK,
        TAG + VK + SALT,
        FLAT - 1,
        FLAT,
        INDEX_ROOT,
        OUTBOARD - 1,
        OUTBOARD,
        size - 1,
        size,
    ] {
        check_sig_mutation(case, SigMutation::SigTruncate, at);
        check_sig_mutation(case, SigMutation::SigFlip, at);
    }
    for at in [0, S - 1, S, 4 * S, len - 1] {
        check_sig_mutation(case, SigMutation::FileFlip, at);
        check_sig_mutation(case, SigMutation::FileTruncate, at);
    }
    check_sig_mutation(case, SigMutation::FileAppend, 0);
    check_sig_mutation(0, SigMutation::SigTruncate, FLAT);
    check_sig_mutation(0, SigMutation::SigFlip, OUTBOARD);
    check_sig_mutation(0, SigMutation::FileAppend, 0);
}
