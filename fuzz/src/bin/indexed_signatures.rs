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
    hex.as_bytes()
        .chunks_exact(2)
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

fn stream(f: &Fixture, other_length: &Fixture, keys: &[PublicKey; 2], case: u8, steps: &[usize]) {
    let case = case % 12;
    let mut file = Cow::Borrowed(f.file.as_slice());
    let mut first = Cow::Borrowed(f.index.as_slice());
    let mut second = Cow::Borrowed(f.other.as_slice());
    let mut fail_at = usize::MAX;
    let last_start = (f.file.len() - 1) / S * S;
    let (threshold, expected, released) = match case {
        0 => (1, Expected::One, f.file.len()),
        1 => (2, Expected::Two, f.file.len()),
        2 => (2, Expected::InvalidSignature, 0),
        3 => {
            file.to_mut()[0] ^= 1;
            (1, Expected::InvalidSignature, 0)
        }
        4 => {
            *file.to_mut().last_mut().unwrap() ^= 1;
            (1, Expected::InvalidSignature, last_start)
        }
        5 => {
            first.to_mut()[4731] ^= 1;
            (1, Expected::InvalidSignature, 0)
        }
        6 => {
            first.to_mut().truncate(4731);
            (1, Expected::InvalidSignature, 0)
        }
        7 => {
            first.to_mut().push(0);
            (1, Expected::InvalidSignature, f.file.len())
        }
        8 => {
            file.to_mut().push(0);
            (1, Expected::InvalidSignature, f.file.len())
        }
        9 => {
            second = Cow::Borrowed(&f.other_wrong_last);
            (2, Expected::InvalidSignature, last_start)
        }
        10 => {
            second = Cow::Borrowed(&other_length.other);
            (2, Expected::InvalidSignature, 0)
        }
        _ => {
            fail_at = S;
            (1, Expected::Io, S)
        }
    };
    let signatures = if case == 2 {
        vec![first.as_ref(), first.as_ref()]
    } else if matches!(case, 1 | 9 | 10) {
        vec![first.as_ref(), second.as_ref()]
    } else {
        vec![first.as_ref()]
    };
    let mut readers: Vec<_> = signatures
        .iter()
        .map(|sig| Scheduled::new(FailReadAfter(Cursor::new(*sig), usize::MAX), steps))
        .collect();
    let mut output = Vec::new();
    let result = verify_stream(
        keys,
        Scheduled::new(FailReadAfter(Cursor::new(file.as_ref()), fail_at), steps),
        &mut readers,
        threshold,
        &mut output,
    );
    check_keys(result, expected, keys);
    assert_eq!(output, f.file[..released]);
}

fn full(f: &Fixture, other_length: &Fixture, keys: &[PublicKey; 2], case: u8, steps: &[usize]) {
    let case = case % 12;
    let mut file = Cow::Borrowed(f.file.as_slice());
    let mut first = Cow::Borrowed(f.index.as_slice());
    let mut second = Cow::Borrowed(f.other.as_slice());
    let mut fail_at = usize::MAX;
    let (threshold, expected) = match case {
        0 => (1, Expected::One),
        1 => (2, Expected::Two),
        2 => {
            second = Cow::Borrowed(&f.other[..FLAT_SIGNATURE_SIZE]);
            (2, Expected::Two)
        }
        3 => {
            file.to_mut()[0] ^= 1;
            (1, Expected::InvalidSignature)
        }
        4 => {
            *file.to_mut().last_mut().unwrap() ^= 1;
            (1, Expected::InvalidSignature)
        }
        5 => {
            first.to_mut()[4731] ^= 1;
            (1, Expected::InvalidSignature)
        }
        6 => {
            first.to_mut().truncate(4731);
            (1, Expected::InvalidSignature)
        }
        7 => {
            first.to_mut().push(0);
            (1, Expected::InvalidSignature)
        }
        8 => {
            file.to_mut().push(0);
            (1, Expected::InvalidSignature)
        }
        9 => {
            second = Cow::Borrowed(&f.other_wrong_last);
            (2, Expected::InvalidSignature)
        }
        10 => {
            second = Cow::Borrowed(&other_length.other);
            (2, Expected::InvalidSignature)
        }
        _ => {
            fail_at = S;
            (1, Expected::Io)
        }
    };
    let signatures = if matches!(case, 1 | 2 | 9 | 10) {
        vec![first.as_ref(), second.as_ref()]
    } else {
        vec![first.as_ref()]
    };
    let mut readers: Vec<_> = signatures
        .iter()
        .map(|sig| Scheduled::new(FailReadAfter(Cursor::new(*sig), usize::MAX), steps))
        .collect();
    let mut staged = Vec::new();
    let result = verify_readers(
        keys,
        Scheduled::new(FailReadAfter(Cursor::new(file.as_ref()), fail_at), steps),
        &mut readers,
        threshold,
        &mut staged,
    );
    check_keys(result, expected, keys);
    if matches!(expected, Expected::One | Expected::Two) {
        assert_eq!(staged, f.file);
    }
}

fn range(f: &Fixture, keys: &[PublicKey; 2], case: u8, position: u8, steps: &[usize]) {
    let case = case % 13;
    let mut file = Cow::Borrowed(f.file.as_slice());
    let mut first = Cow::Borrowed(f.index.as_slice());
    let mut second = Cow::Borrowed(f.other.as_slice());
    let last_start = (f.file.len() - 1) / S * S;
    let size = f.file.len() as u64;
    let mut sig_fail_at = usize::MAX;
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
    let (offset, length, threshold, expected, released) = match case {
        0 => {
            if offset > size {
                (offset, length, 1, Expected::InvalidLength, Vec::new())
            } else {
                let end = offset + length.unwrap_or(size - offset);
                (
                    offset,
                    length,
                    1,
                    Expected::One,
                    f.file[offset as usize..end as usize].to_vec(),
                )
            }
        }
        1 => {
            if offset > size {
                (offset, length, 2, Expected::InvalidLength, Vec::new())
            } else {
                let end = offset + length.unwrap_or(size - offset);
                (
                    offset,
                    length,
                    2,
                    Expected::Two,
                    f.file[offset as usize..end as usize].to_vec(),
                )
            }
        }
        2 => (
            last_start as u64,
            Some(1),
            2,
            Expected::InvalidSignature,
            Vec::new(),
        ),
        3 => {
            *file.to_mut().last_mut().unwrap() ^= 1;
            (
                last_start as u64,
                Some(1),
                1,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        4 => {
            first.to_mut()[4731] ^= 1;
            (
                last_start as u64,
                Some(1),
                1,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        5 => {
            first.to_mut()[4731 + 128] ^= 1;
            (
                last_start as u64,
                Some(1),
                1,
                Expected::One,
                vec![f.file[last_start]],
            )
        }
        6 => {
            first.to_mut().truncate(4731);
            (
                last_start as u64,
                Some(1),
                1,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        7 => {
            first.to_mut().push(0);
            (
                last_start as u64,
                Some(1),
                1,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        8 => {
            file.to_mut().push(0);
            (
                last_start as u64,
                Some(1),
                1,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        9 => {
            second = Cow::Borrowed(&f.other_wrong_last);
            (
                last_start as u64,
                Some(1),
                2,
                Expected::InvalidSignature,
                Vec::new(),
            )
        }
        10 => {
            second = Cow::Borrowed(&f.other_wrong_last);
            (
                last_start as u64 - 1,
                Some(2),
                2,
                Expected::InvalidSignature,
                vec![f.file[last_start - 1]],
            )
        }
        11 => {
            first.to_mut()[4731 + 128] ^= 1;
            (size, Some(0), 1, Expected::One, Vec::new())
        }
        _ => {
            sig_fail_at = 4731;
            (last_start as u64, Some(1), 1, Expected::Io, Vec::new())
        }
    };
    let signatures = if case == 2 {
        vec![first.as_ref(), first.as_ref()]
    } else if matches!(case, 1 | 9 | 10) {
        vec![first.as_ref(), second.as_ref()]
    } else {
        vec![first.as_ref()]
    };
    let mut readers: Vec<_> = signatures
        .iter()
        .enumerate()
        .map(|(i, sig)| {
            let fail_at = if i == 0 { sig_fail_at } else { usize::MAX };
            Scheduled::new(FailReadAfter(Cursor::new(*sig), fail_at), steps)
        })
        .collect();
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
            0 => stream(
                &fixtures[selected],
                &fixtures[(selected + 1) % fixtures.len()],
                &keys,
                *case,
                &steps,
            ),
            1 => range(&fixtures[selected], &keys, *case, *position, &steps),
            2 => build(&fixtures[selected], &keys, *case, *position, &steps),
            _ => full(
                &fixtures[selected],
                &fixtures[(selected + 1) % fixtures.len()],
                &keys,
                *case,
                &steps,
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
        }
        for case in 0..13 {
            for position in 0..8 {
                check(&[1, choice, case, position, 0]);
            }
        }
        for case in 0..2 {
            for position in 0..3 {
                check(&[2, choice, case, position, 0]);
            }
        }
        for case in 0..12 {
            check(&[3, choice, case, 0, 0]);
        }
    }
}
