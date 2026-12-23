use super::*;
use actual_trash::{verify_range, verify_reader, verify_stream};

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
fn damaged_signatures_release_only_verified_leaves() {
    let keys = [1, 2].map(|n| SecretKey::from_seed(&[n; 64]).unwrap());
    let public = keys.each_ref().map(SecretKey::public_key);
    let bytes = payload(23, 9 * SEGMENT + 1);
    let mut lengths = vec![0];
    for n in [1, 2, 3, 7, 8, 9] {
        lengths.extend(n * SEGMENT - 1..=n * SEGMENT + 1);
    }
    let check = |len: usize, cut: bool, at: usize| {
        let file = &bytes[..len];
        let leaves = len.div_ceil(SEGMENT);
        let size = indexed_len(len);
        let mut sig = indexed(&keys[0], file);
        assert_eq!(sig.len(), size);
        assert_eq!(&sig[FLAT..INDEX_ROOT], &(len as u64).to_be_bytes());
        if cut {
            sig.truncate(at);
        } else if at == size {
            sig.push(1);
        } else {
            sig[at] ^= 1;
        }
        let intact = cut && at == size;
        let flat = cut && at == FLAT;

        let mut out = Vec::new();
        let reader_res = verify_reader(&public, file, sig.as_slice(), &mut out);
        if intact || flat {
            assert!(std::ptr::eq(reader_res.unwrap(), &public[0]));
            assert!(out == file);
            assert!(std::ptr::eq(
                verify(&public, file, sig.as_slice()).unwrap(),
                &public[0]
            ));
        } else {
            assert!(matches!(reader_res, Err(Error::InvalidSignature)));
            assert!(file.starts_with(&out));
            assert!(matches!(
                verify(&public, file, sig.as_slice()),
                Err(Error::InvalidSignature)
            ));
        }

        // Only intact indexed signatures pass verify_stream and verify_range.
        // A malformed pair stops streaming release at its first leaf; a
        // trailing byte is detected after streaming the whole file.
        let prefix = if at == size {
            len
        } else if at >= OUTBOARD {
            first_leaf(leaves, (at - OUTBOARD) / NODE) * SEGMENT
        } else {
            0
        };
        out.clear();
        let stream_res = verify_stream(&public, file, sig.as_slice(), &mut out);
        if intact {
            assert!(std::ptr::eq(stream_res.unwrap(), &public[0]));
        } else {
            assert!(matches!(stream_res, Err(Error::InvalidSignature)));
        }
        assert!(out == file[..prefix]);

        out.clear();
        let range_res = verify_range(
            &public,
            Cursor::new(file),
            Cursor::new(sig.as_slice()),
            0,
            None,
            &mut out,
        );
        if intact {
            assert!(std::ptr::eq(range_res.unwrap(), &public[0]));
        } else {
            assert!(matches!(range_res, Err(Error::InvalidSignature)));
        }
        // Seekable indexes have their exact size checked before output.
        let range_prefix = if sig.len() != size { 0 } else { prefix };
        assert!(out == file[..range_prefix]);
    };
    for &len in &lengths {
        let size = indexed_len(len);
        check(len, true, size);
    }
    let len = 8 * SEGMENT + 1;
    let size = indexed_len(len);
    for at in [
        0,
        PKH,
        PKH + SALT,
        FLAT - 1,
        FLAT,
        INDEX_ROOT,
        OUTBOARD - 1,
        OUTBOARD,
        size - 1,
        size,
    ] {
        check(len, true, at);
        check(len, false, at);
    }
    check(0, true, FLAT);
    check(0, false, OUTBOARD);
    let inputs = (
        one_value_of(lengths.as_slice()),
        produce::<bool>(),
        0usize..7,
        produce::<usize>(),
    );
    property!(inputs).for_each(|(len, cut, region, position)| {
        let size = indexed_len(len);
        let fields = [
            0,
            PKH,
            PKH + SALT,
            FLAT,
            INDEX_ROOT,
            OUTBOARD,
            size,
            size + 1,
        ];
        let start = fields[region];
        let at = start + index(position, fields[region + 1] - start);
        check(len, cut, at);
    });
}
