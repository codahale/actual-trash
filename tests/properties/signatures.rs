use super::*;
use actual_trash::{verify_range, verify_readers, verify_stream};

const NODES: usize = FLAT_SIGNATURE_SIZE + 8 + 64;

// Identify the first leaf that needs a given preorder node.
fn first_leaf(mut leaves: usize, mut node: usize) -> usize {
    let mut first = 0;
    while node > 0 {
        let left = leaves.next_power_of_two() / 2;
        if node < left {
            node -= 1;
            leaves = left;
        } else {
            first += left;
            leaves -= left;
            node -= left;
        }
    }
    first
}

#[test]
fn mixed_signatures_count_only_surviving_signers() {
    let keys = [1, 2, 3].map(|n| SecretKey::from_seed(&[n; 32]).unwrap());
    let public = keys.each_ref().map(SecretKey::public_key);
    let bytes = payload(23, 9 * SEGMENT + 1);
    let mut lengths = vec![0];
    for n in [1, 2, 3, 7, 8, 9] {
        lengths.extend(n * SEGMENT - 1..=n * SEGMENT + 1);
    }
    let check = |len: usize, cut: bool, at: usize, threshold: usize| {
        let file = &bytes[..len];
        let leaves = len.div_ceil(SEGMENT);
        let size = NODES + leaves.saturating_sub(1) * 128;
        let mut a = indexed(&keys[0], file);
        assert_eq!(a.len(), size);
        assert_eq!(&a[FLAT_SIGNATURE_SIZE..][..8], &(len as u64).to_be_bytes());
        let b = indexed(&keys[1], file);
        let c = keys[2].sign(file).unwrap();
        let mut bad_flat = a[..FLAT_SIGNATURE_SIZE].to_vec();
        bad_flat[0] ^= 1;
        if cut {
            a.truncate(at);
        } else if at == size {
            a.push(1);
        } else {
            a[at] ^= 1;
        }
        let intact = cut && at == size;
        let flat = cut && at == FLAT_SIGNATURE_SIZE;
        let signatures = [a.as_slice(), &b, &bad_flat, &c, &b];
        let expect = |result: Result<Vec<&PublicKey>, Error>, expected: &[&PublicKey]| {
            if (1..=expected.len()).contains(&threshold) {
                assert_eq!(result.unwrap(), expected);
            } else {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            }
        };
        let mut out = Vec::new();
        let all = [&public[0], &public[1], &public[2]];
        let valid = &all[usize::from(!intact && !flat)..];
        let mut inputs = signatures;
        expect(
            verify_readers(&public, file, &mut inputs, threshold, &mut out),
            valid,
        );
        if (1..=valid.len()).contains(&threshold) {
            assert!(out == file);
        } else {
            assert!(file.starts_with(&out));
        }

        // Only A and B can supply indexes. A malformed pair stops release
        // at its first leaf. A trailing byte is detected after streaming.
        let valid = &all[usize::from(!intact)..2];
        let prefix = match threshold {
            1 => len,
            2 if at == size => len,
            2 if at >= NODES => first_leaf(leaves, (at - NODES) / 128) * SEGMENT,
            _ => 0,
        };
        out.clear();
        let mut inputs = signatures;
        expect(
            verify_stream(&public, file, &mut inputs, threshold, &mut out),
            valid,
        );
        assert!(out == file[..prefix]);
        out.clear();
        let mut inputs = signatures.map(Cursor::new);
        expect(
            verify_range(
                &public,
                Cursor::new(file),
                &mut inputs,
                threshold,
                0,
                None,
                &mut out,
            ),
            valid,
        );
        // Seekable indexes have their exact size checked before output.
        let prefix = if threshold == 2 && a.len() != size {
            0
        } else {
            prefix
        };
        assert!(out == file[..prefix]);
    };
    for &len in &lengths {
        let size = NODES + len.div_ceil(SEGMENT).saturating_sub(1) * 128;
        check(len, true, size, 2);
    }
    let len = 8 * SEGMENT + 1;
    let size = NODES + 8 * 128;
    for at in [
        0,
        32,
        FLAT_SIGNATURE_SIZE - 1,
        FLAT_SIGNATURE_SIZE,
        FLAT_SIGNATURE_SIZE + 8,
        NODES - 1,
        NODES,
        size - 1,
        size,
    ] {
        check(len, true, at, 2);
        check(len, false, at, 2);
    }
    check(0, true, FLAT_SIGNATURE_SIZE, 3);
    check(0, false, NODES, 1);
    let inputs = (
        one_value_of(lengths.as_slice()),
        produce::<bool>(),
        0usize..6,
        produce::<usize>(),
        0usize..=4,
    );
    property!(inputs).for_each(|(len, cut, region, position, threshold)| {
        let size = NODES + len.div_ceil(SEGMENT).saturating_sub(1) * 128;
        let fields = [
            0,
            32,
            FLAT_SIGNATURE_SIZE,
            FLAT_SIGNATURE_SIZE + 8,
            NODES,
            size,
            size + 1,
        ];
        let start = fields[region];
        let at = start + index(position, fields[region + 1] - start);
        check(len, cut, at, threshold);
    });
}

#[test]
fn incompatible_files_require_the_same_signers_across_the_requested_bytes() {
    let keys = [1, 2, 3].map(|n| SecretKey::from_seed(&[n; 32]).unwrap());
    let bytes = payload(47, 2 * SEGMENT + 18);
    let file = &bytes[..bytes.len() - 1];
    let short = &file[..SEGMENT];
    let mut wrong_first = file.to_vec();
    wrong_first[0] ^= 1;
    let mut wrong_last = file.to_vec();
    wrong_last[2 * SEGMENT] ^= 1;

    // Keep each signature paired with its signer and the exact bytes signed.
    let fixtures = [
        (0, file, true),
        (1, file, true),
        (0, short, true),
        (2, short, true),
        (0, &wrong_first, true),
        (0, &wrong_last, true),
        (2, &wrong_last, true),
        (2, &bytes, true),
        (2, file, false),
        (1, short, false),
    ]
    .map(|(key, signed, index)| {
        let sig = if index {
            indexed(&keys[key], signed)
        } else {
            keys[key].sign(signed).unwrap().to_vec()
        };
        (key, signed, index, sig)
    });
    let check = |order: &[usize], threshold: usize, start: usize, end: usize| {
        // Duplicate the first signature's key ahead of the usual signer list.
        let signers = [fixtures[order[0]].0, 0, 1, 2];
        let public = signers.map(|i| keys[i].public_key());
        let signatures: Vec<_> = order.iter().map(|&i| fixtures[i].3.as_slice()).collect();
        let indexes: Vec<_> = order.iter().copied().filter(|&i| fixtures[i].2).collect();
        let matching = |ids: &[usize], length: usize, from: usize, to: usize| {
            let mut matching_ids = Vec::new();
            for &i in ids {
                let (key, signed, _, _) = fixtures[i];
                if signed.len() == length && signed.get(from..to) == file.get(from..to) {
                    matching_ids.push(key);
                }
            }
            expected_signers(&signers, &matching_ids)
                .into_iter()
                .map(|i| &public[i])
                .collect::<Vec<_>>()
        };
        let expect = |result: Result<Vec<&PublicKey>, Error>, matched: &[&PublicKey]| {
            if (1..=matched.len()).contains(&threshold) {
                let got = result.unwrap();
                assert_eq!(got, matched);
                assert!(got.iter().zip(matched).all(|(a, b)| std::ptr::eq(*a, *b)));
            } else {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            }
        };

        // One batch. The partial final leaf differs from every longer file.
        // Until EOF each flat signature could still supply a distinct signer.
        let possible =
            matching(&indexes, file.len(), 0, file.len()).len() + order.len() - indexes.len();
        let mut out = Vec::new();
        expect(
            verify_many_with_staging(&public, file, &signatures, threshold, &mut out),
            &matching(order, file.len(), 0, file.len()),
        );
        let staged = if (1..=possible.min(keys.len())).contains(&threshold) {
            file.len()
        } else {
            0
        };
        assert!(out == file[..staged]);

        // An index must agree with every visited leaf, including bytes
        // outside the requested slice. Recompute matches from the full span.
        let prefix = |length: usize, start: usize, end: usize| {
            let mut matched = matching(&indexes, length, 0, 0);
            let mut stop = start;
            let first = start / SEGMENT * SEGMENT;
            while stop < end && threshold > 0 {
                let next = ((stop / SEGMENT + 1) * SEGMENT).min(length);
                matched = matching(&indexes, length, first, next);
                if matched.len() < threshold {
                    break;
                }
                stop = next.min(end);
            }
            (matched, stop)
        };
        // The first length to reach the threshold determines the stream.
        let length = indexes
            .iter()
            .enumerate()
            .find_map(|(i, &id)| {
                let n = fixtures[id].1.len();
                (matching(&indexes[..=i], n, 0, 0).len() == threshold).then_some(n)
            })
            .unwrap_or(0);
        let (mut matched, stop) = prefix(length, 0, length);
        if length != file.len() {
            matched.clear();
        }
        out.clear();
        let mut readers = signatures.clone();
        expect(
            verify_stream(&public, file, &mut readers, threshold, &mut out),
            &matched,
        );
        assert!(out == file[..stop]);

        let (matched, stop) = prefix(file.len(), start, end);
        out.clear();
        let mut readers: Vec<_> = signatures.into_iter().map(Cursor::new).collect();
        expect(
            verify_range(
                &public,
                Cursor::new(file),
                &mut readers,
                threshold,
                start as u64,
                Some((end - start) as u64),
                &mut out,
            ),
            &matched,
        );
        assert!(out == file[start..stop]);
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap()
        .install(|| {
            for (order, threshold) in [
                (&[2, 0, 3, 1][..], 2),
                (&[0, 2, 1, 3], 2),
                (&[0, 0, 2, 2], 2),
                (&[5, 1, 4], 2),
                (&[5, 1, 0, 6], 2),
                (&[7, 0], 1),
                (&[8, 0, 9, 1], 3),
                (&[8, 0, 9, 0], 3),
                (&[0, 1, 8], 0),
                (&[0, 1, 8, 0], 4),
            ] {
                check(order, threshold, SEGMENT - 1, file.len());
            }
            check(&[5, 6, 1], 3, 1, 2 * SEGMENT);
            check(&[4, 1], 2, SEGMENT, SEGMENT);
            let edges = [
                0,
                1,
                SEGMENT - 1,
                SEGMENT,
                SEGMENT + 1,
                2 * SEGMENT,
                file.len(),
            ];
            let inputs = (
                produce_with::<Vec<usize>>()
                    .len(2..=8)
                    .values(0..fixtures.len()),
                1..=3,
                one_value_of(edges),
                one_value_of(edges),
            );
            property!(inputs)
                .for_each(|(order, threshold, a, b)| check(&order, threshold, a.min(b), a.max(b)));
        });
}
