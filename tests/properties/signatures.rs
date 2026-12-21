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
