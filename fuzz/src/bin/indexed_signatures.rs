#![forbid(unsafe_code)]

use std::{borrow::Cow, io::Cursor};

use actual_trash::{
    Error, FLAT_SIGNATURE_SIZE, PublicKey, SecretKey, index_signature, strip_index, verify,
    verify_range, verify_readers, verify_stream,
};
use actual_trash_fuzz::{FailReadAfter, Scheduled, run};

const S: usize = 1 << 20;
const FIRST: &str = include_str!("../../../vectors/sign-2097153.txt");
const SECOND: &str = include_str!("../../../vectors/sign-4194305.txt");

struct Fixture {
    file: Vec<u8>,
    index: Vec<u8>,
    other: Vec<u8>,
    other_wrong_last: Vec<u8>,
}

fn vector_index(vector: &str) -> Vec<u8> {
    let hex = vector
        .lines()
        .find_map(|line| line.strip_prefix("indexed = "))
        .unwrap();
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn signed_index(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut index = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut index)
        .unwrap();
    index
}

fn fixture(length: usize, vector: Option<&str>, other: &SecretKey, signer: &SecretKey) -> Fixture {
    // The independent vectors cover three and five leaves. Seven leaves also
    // exercise the outboard offset of an internal right subtree.
    let file: Vec<_> = (0u8..=250).cycle().take(length).collect();
    let index = vector
        .map(vector_index)
        .unwrap_or_else(|| signed_index(signer, &file));
    assert!(verify(&[signer.public_key()], file.as_slice(), &index).is_ok());
    let other_index = signed_index(other, &file);
    let mut wrong_last = file.clone();
    *wrong_last.last_mut().unwrap() ^= 1;
    Fixture {
        file,
        index,
        other: other_index,
        other_wrong_last: signed_index(other, &wrong_last),
    }
}

#[derive(Clone, Copy)]
enum Expected {
    One,
    Two,
    InvalidSignature,
    InvalidLength,
    Io,
}

fn check_keys(result: Result<Vec<&PublicKey>, Error>, expected: Expected, keys: &[PublicKey; 2]) {
    match expected {
        Expected::One | Expected::Two => {
            let matched = result.unwrap();
            assert_eq!(
                matched.len(),
                if matches!(expected, Expected::One) {
                    1
                } else {
                    2
                }
            );
            for (actual, key) in matched.into_iter().zip(keys) {
                assert!(std::ptr::eq(actual, key));
            }
        }
        Expected::InvalidSignature => assert!(matches!(result, Err(Error::InvalidSignature))),
        Expected::InvalidLength => assert!(matches!(result, Err(Error::InvalidLength))),
        Expected::Io => assert!(matches!(result, Err(Error::Io(_)))),
    }
}

fn signature_readers<'a>(
    first: &'a [u8],
    second: Option<&'a [u8]>,
    fail_at: usize,
    steps: &'a [usize],
) -> Vec<Scheduled<'a, FailReadAfter<'a>>> {
    let reader = |sig, limit| Scheduled::new(FailReadAfter(Cursor::new(sig), limit), steps);
    let first = reader(first, fail_at);
    match second {
        Some(sig) => vec![first, reader(sig, usize::MAX)],
        None => vec![first],
    }
}

fn sequential(
    f: &Fixture,
    other_length: &Fixture,
    keys: &[PublicKey; 2],
    case: u8,
    steps: &[usize],
    streaming: bool,
) {
    let mut file = Cow::Borrowed(f.file.as_slice());
    let mut first = Cow::Borrowed(f.index.as_slice());
    let mut fail_at = usize::MAX;
    let last_start = (f.file.len() - 1) / S * S;
    let (second, expected, released) = match case % 12 {
        0 => (None, Expected::One, f.file.len()),
        1 => (Some(f.other.as_slice()), Expected::Two, f.file.len()),
        // The stream case repeats a key. The staged case mixes encodings.
        2 if streaming => (Some(f.index.as_slice()), Expected::InvalidSignature, 0),
        2 => (
            Some(&f.other[..FLAT_SIGNATURE_SIZE]),
            Expected::Two,
            f.file.len(),
        ),
        3 => {
            file.to_mut()[0] ^= 1;
            (None, Expected::InvalidSignature, 0)
        }
        4 => {
            *file.to_mut().last_mut().unwrap() ^= 1;
            (None, Expected::InvalidSignature, last_start)
        }
        5 => {
            first.to_mut()[4731] ^= 1;
            (None, Expected::InvalidSignature, 0)
        }
        6 => {
            first.to_mut().truncate(4731);
            (None, Expected::InvalidSignature, 0)
        }
        7 => {
            first.to_mut().push(0);
            (None, Expected::InvalidSignature, f.file.len())
        }
        8 => {
            file.to_mut().push(0);
            (None, Expected::InvalidSignature, f.file.len())
        }
        9 => (
            Some(f.other_wrong_last.as_slice()),
            Expected::InvalidSignature,
            last_start,
        ),
        10 => (
            Some(other_length.other.as_slice()),
            Expected::InvalidSignature,
            0,
        ),
        _ => {
            fail_at = S;
            (None, Expected::Io, S)
        }
    };
    let mut readers = signature_readers(&first, second, usize::MAX, steps);
    let threshold = readers.len();
    let input = Scheduled::new(FailReadAfter(Cursor::new(file.as_ref()), fail_at), steps);
    let mut output = Vec::new();
    if streaming {
        let result = verify_stream(keys, input, &mut readers, threshold, &mut output);
        check_keys(result, expected, keys);
        assert_eq!(output, f.file[..released]);
    } else {
        let result = verify_readers(keys, input, &mut readers, threshold, &mut output);
        check_keys(result, expected, keys);
        if matches!(expected, Expected::One | Expected::Two) {
            assert_eq!(output, f.file);
        }
    }
}

fn range(f: &Fixture, keys: &[PublicKey; 2], case: u8, position: u8, steps: &[usize]) {
    let case = case % 13;
    let mut file = Cow::Borrowed(f.file.as_slice());
    let mut first = Cow::Borrowed(f.index.as_slice());
    let last_start = (f.file.len() - 1) / S * S;
    let size = f.file.len() as u64;
    let mut sig_fail_at = usize::MAX;
    let empty: &[u8] = &[];
    let invalid = (
        last_start as u64,
        Some(1),
        1,
        Expected::InvalidSignature,
        empty,
    );
    let (offset, length, threshold, expected, released) = match case {
        0 | 1 => {
            let (offset, length) = match position % 8 {
                0 => (0, Some(1)),
                1 => ((S - 1) as u64, Some(2)),
                2 => ((2 * S - 1) as u64, Some(2)),
                3 => (last_start as u64, Some(1)),
                4 => (size - 1, Some(1)),
                5 => (size, Some(0)),
                6 => (size + 1, Some(0)),
                _ => (S as u64, None),
            };
            let (threshold, expected) = if case == 0 {
                (1, Expected::One)
            } else {
                (2, Expected::Two)
            };
            if offset > size {
                (offset, length, threshold, Expected::InvalidLength, empty)
            } else {
                let end = offset + length.unwrap_or(size - offset);
                (
                    offset,
                    length,
                    threshold,
                    expected,
                    &f.file[offset as usize..end as usize],
                )
            }
        }
        2 | 9 => (
            last_start as u64,
            Some(1),
            2,
            Expected::InvalidSignature,
            empty,
        ),
        3 => {
            *file.to_mut().last_mut().unwrap() ^= 1;
            invalid
        }
        4 => {
            first.to_mut()[4731] ^= 1;
            invalid
        }
        5 => {
            first.to_mut()[4731 + 128] ^= 1;
            (
                last_start as u64,
                Some(1),
                1,
                Expected::One,
                &f.file[last_start..=last_start],
            )
        }
        6 => {
            first.to_mut().truncate(4731);
            invalid
        }
        7 => {
            first.to_mut().push(0);
            invalid
        }
        8 => {
            file.to_mut().push(0);
            invalid
        }
        10 => (
            last_start as u64 - 1,
            Some(2),
            2,
            Expected::InvalidSignature,
            &f.file[last_start - 1..last_start],
        ),
        11 => {
            first.to_mut()[4731 + 128] ^= 1;
            (size, Some(0), 1, Expected::One, empty)
        }
        _ => {
            sig_fail_at = 4731;
            (last_start as u64, Some(1), 1, Expected::Io, empty)
        }
    };
    let second = match case {
        1 => Some(f.other.as_slice()),
        2 => Some(first.as_ref()),
        9 | 10 => Some(f.other_wrong_last.as_slice()),
        _ => None,
    };
    let mut readers = signature_readers(&first, second, sig_fail_at, steps);
    let mut output = Vec::new();
    let result = verify_range(
        keys,
        Scheduled::new(Cursor::new(file.as_ref()), steps),
        &mut readers,
        threshold,
        offset,
        length,
        &mut output,
    );
    check_keys(result, expected, keys);
    assert_eq!(output, released);
}

fn build(f: &Fixture, keys: &[PublicKey; 2], case: u8, position: u8, steps: &[usize]) {
    if case & 1 == 0 {
        let flat: [u8; FLAT_SIGNATURE_SIZE] = f.index[..FLAT_SIGNATURE_SIZE].try_into().unwrap();
        let mut index = Vec::new();
        index_signature(
            &flat,
            Scheduled::new(f.file.as_slice(), steps),
            Scheduled::new(Cursor::new(Vec::new()), steps),
            Scheduled::new(&mut index, steps),
        )
        .unwrap();
        assert_eq!(index, f.index);
    } else {
        let length = match position % 3 {
            0 => 0,
            1 => 13,
            _ => S + 1,
        };
        let file = &f.file[..length];
        let signer = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
        let mut index = Vec::new();
        signer
            .sign_indexed(
                Scheduled::new(file, steps),
                Scheduled::new(Cursor::new(Vec::new()), steps),
                Scheduled::new(&mut index, steps),
            )
            .unwrap();
        assert!(std::ptr::eq(
            verify(&keys[..1], file, &index).unwrap(),
            &keys[0]
        ));
        let flat = strip_index(index.as_slice()).unwrap();
        let mut rebuilt = Vec::new();
        index_signature(&flat, file, Cursor::new(Vec::new()), &mut rebuilt).unwrap();
        assert_eq!(index, rebuilt);
    }
}

fn target() -> impl Fn(&[u8]) {
    let signer = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let other = SecretKey::from_seed(&[7; 32]).unwrap();
    let keys = [signer.public_key(), other.public_key()];
    let fixtures = [
        fixture(2 * S + 1, Some(FIRST), &other, &signer),
        fixture(4 * S + 1, Some(SECOND), &other, &signer),
        fixture(6 * S + 1, None, &other, &signer),
    ];
    move |input| {
        let [mode, choice, case, position, schedule] = input else {
            return;
        };
        let selected = *choice as usize % fixtures.len();
        let steps = [0, 1 + (*schedule as usize % 16), 64 * 1024];
        match mode % 4 {
            1 => range(&fixtures[selected], &keys, *case, *position, &steps),
            2 => build(&fixtures[selected], &keys, *case, *position, &steps),
            mode => sequential(
                &fixtures[selected],
                &fixtures[(selected + 1) % fixtures.len()],
                &keys,
                *case,
                &steps,
                mode == 0,
            ),
        }
    }
}

fn main() {
    run(target, &[0, 0, 0, 0, 0]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}

#[test]
fn control_cases_have_consistent_oracles() {
    let check = target();
    for choice in 0..3 {
        for case in 0..12 {
            check(&[0, choice, case, 0, 0]);
            check(&[3, choice, case, 0, 0]);
        }
        // Only the two unmodified range cases use the position byte.
        for case in 0..13 {
            let positions = if case < 2 { 8 } else { 1 };
            for position in 0..positions {
                check(&[1, choice, case, position, 0]);
            }
        }
        // Rebuilding always uses the entire fixture. Signing varies the length.
        check(&[2, choice, 0, 0, 0]);
        for position in 0..3 {
            check(&[2, choice, 1, position, 0]);
        }
    }
}
