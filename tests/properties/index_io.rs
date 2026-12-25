use super::*;
use actual_trash::{
    MAX_MESSAGE_LEN, index_signature, strip_index, verify_range, verify_reader, verify_stream,
};
use io::ErrorKind::{Other, UnexpectedEof};

const INDEXED_FILE_LEN: usize = SEGMENT + 7;
const INDEXED_FILE_EDGES: [usize; 6] = [0, 1, SEGMENT - 1, SEGMENT, SEGMENT + 1, INDEXED_FILE_LEN];
const INDEXED_SIG_EDGES: [usize; 7] = [
    0,
    TAG + VK,
    TAG + VK + SALT,
    FLAT,
    INDEX_ROOT,
    OUTBOARD,
    OUTBOARD + NODE,
];

fn indexed_io_fixture() -> (&'static [u8], &'static [u8]) {
    static FIXTURE: std::sync::LazyLock<(Vec<u8>, Vec<u8>)> = std::sync::LazyLock::new(|| {
        let (keys, ..) = keys();
        let body = payload(42, INDEXED_FILE_LEN);
        let signature = indexed(&keys[0], &body);
        (body, signature)
    });
    let (body, sig) = &*FIXTURE;
    (body.as_slice(), sig.as_slice())
}

fn check_indexed_io(at: usize, field: usize) {
    let (keys, senders, _) = keys();
    let (file, sig) = indexed_io_fixture();
    let input = || FailReadAfter::new(file, at);
    let scratch = || Cursor::new(Vec::new());
    assert_io_error(keys[0].sign_indexed(input(), scratch(), io::sink()));
    let mut out = Vec::new();
    assert_io_error(verify_stream(senders, input(), sig, &mut out));
    let released = if at == file.len() {
        at
    } else {
        at / SEGMENT * SEGMENT
    };
    assert!(out == file[..released]);
    let reader = FailReadAfter::new(sig, field);
    assert_io_error(verify_stream(senders, file, reader, io::sink()));
    if field < sig.len() {
        let mut output = Fail::new(scratch(), Fault::Write(field));
        assert_io_error(keys[0].sign_indexed(file, scratch(), &mut output));
        assert_eq!(output.inner.get_ref().len(), field);
    }
    if at < file.len() {
        let mut output = Fail::new(scratch(), Fault::Write(at));
        assert_io_error(verify_range(
            senders,
            Cursor::new(file),
            Cursor::new(sig),
            0,
            None,
            &mut output,
        ));
        assert!(output.inner.get_ref() == &file[..at]);
    }
}

fn indexed_io_inputs() -> impl ValueGenerator<Output = (usize, usize)> {
    let (_, sig) = indexed_io_fixture();
    (
        boundary_offset(INDEXED_FILE_LEN, &INDEXED_FILE_EDGES),
        boundary_offset(sig.len(), &INDEXED_SIG_EDGES),
    )
}

#[test]
fn short_inputs_cover_indexed_io_boundaries() {
    let (_, sig) = indexed_io_fixture();
    let cases = short_cases::<4, _>(indexed_io_inputs());
    for at in [0, SEGMENT, INDEXED_FILE_LEN] {
        assert!(
            cases.iter().any(|&(a, _)| a == at),
            "missing file offset {at}"
        );
    }
    for field in [0, FLAT, OUTBOARD, sig.len()] {
        assert!(
            cases.iter().any(|&(_, f)| f == field),
            "missing sig offset {field}"
        );
    }
}

#[test]
fn indexed_io_failure_boundaries() {
    let (file, sig) = indexed_io_fixture();
    for (at, field) in [
        (0, 0),
        (1, TAG),
        (1, TAG + VK),
        (1, TAG + VK + SALT),
        (SEGMENT - 1, FLAT),
        (SEGMENT, INDEX_ROOT),
        (SEGMENT + 1, OUTBOARD),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        check_indexed_io(at, field);
    }
}

#[test]
fn indexed_io_failures_preserve_the_error_and_written_prefix() {
    signing_property!(indexed_io_inputs()).for_each(|(at, field)| check_indexed_io(at, field));
}

#[test]
fn indexed_scratch_seeks_and_flushes_propagate_errors() {
    let (keys, senders, _) = keys();
    let body = payload(7, SEGMENT + 1);
    let file = body.as_slice();
    let sig = indexed(&keys[0], file);
    let scratch = || Cursor::new(Vec::new());
    for fault in [
        Fault::Read(Other),
        Fault::Write(0),
        Fault::Seek(0),
        Fault::Seek(1),
        Fault::Flush,
    ] {
        assert_io_error(keys[0].sign_indexed(file, Fail::new(scratch(), fault), io::sink()));
    }
    let output = || Fail::new(io::sink(), Fault::Flush);
    assert_io_error(keys[0].sign_indexed(file, scratch(), output()));
    assert_io_error(verify_stream(senders, file, sig.as_slice(), output()));
    assert_io_error(verify_range(
        senders,
        Cursor::new(file),
        Cursor::new(&sig),
        0,
        None,
        output(),
    ));
    // Query the current position, measure the input, then seek to the requested leaf or pair.
    for skip in 0..=2 {
        assert_io_error(verify_range(
            senders,
            Fail::new(Cursor::new(file), Fault::Seek(skip)),
            Cursor::new(&sig),
            SEGMENT as u64,
            None,
            io::sink(),
        ));
        assert_io_error(verify_range(
            senders,
            Cursor::new(file),
            Fail::new(Cursor::new(&sig), Fault::Seek(skip)),
            SEGMENT as u64,
            None,
            io::sink(),
        ));
    }
}

const STAGING_FILE_LEN: usize = 3 * SEGMENT + 7;
const STAGING_FILE_EDGES: [usize; 10] = [
    0,
    1,
    SEGMENT - 1,
    SEGMENT,
    SEGMENT + 1,
    2 * SEGMENT,
    3 * SEGMENT - 1,
    3 * SEGMENT,
    STAGING_FILE_LEN - 1,
    STAGING_FILE_LEN,
];
const STAGING_SIG_EDGES: [usize; 11] = [
    0,
    TAG,
    TAG + VK,
    TAG + VK + SALT,
    FLAT,
    INDEX_ROOT,
    OUTBOARD,
    OUTBOARD + NODE,
    OUTBOARD + 2 * NODE,
    OUTBOARD + 3 * NODE - 1,
    OUTBOARD + 3 * NODE,
];

fn staging_fixture() -> (&'static [u8], &'static [u8]) {
    static FIXTURE: std::sync::LazyLock<(Vec<u8>, Vec<u8>)> = std::sync::LazyLock::new(|| {
        let (keys, ..) = keys();
        let body = payload(53, STAGING_FILE_LEN);
        let signature = indexed(&keys[0], &body);
        (body, signature)
    });
    let (body, sig) = &*FIXTURE;
    (body.as_slice(), sig.as_slice())
}

fn check_conversion_and_staging(at: usize, field: usize, kind: io::ErrorKind, parallel: bool) {
    let (_, senders, _) = keys();
    let (file, sig) = staging_fixture();
    let flat = strip_index(sig).unwrap();
    let scratch = || Cursor::new(Vec::new());
    let pool = if parallel { &pools().1 } else { &pools().0 };

    pool.install(|| {
        let failure = || Fail::new(io::empty(), Fault::Read(kind));
        let input = || file[..at].chain(failure());
        let reader = || sig[..field].chain(failure());
        let mut out = Vec::new();
        assert_io_kind(index_signature(&flat, input(), scratch(), &mut out), kind);
        assert!(out.is_empty());
        assert_io_kind(verify_reader(senders, input(), sig, &mut out), kind);
        if !parallel {
            // With one worker a complete leaf is staged before the next read.
            assert!(out == file[..at / SEGMENT * SEGMENT]);
        } else {
            // With multiple workers, only a valid prefix of complete leaves up to `at` may be staged.
            assert!(file.starts_with(&out));
            assert!(out.len() <= at);
        }

        if field < FLAT {
            assert_io_kind(strip_index(reader()), kind);
            assert!(matches!(
                strip_index(&sig[..field]),
                Err(Error::InvalidSignature)
            ));
        } else {
            // A failure immediately after the flat prefix must stay unobserved.
            assert_eq!(strip_index(reader()).unwrap(), flat);
        }
        out.clear();
        assert_io_kind(verify_reader(senders, file, reader(), &mut out), kind);
        if !parallel {
            // The first leaf needs the root and left pair. The right pair
            // is needed at leaf three. The EOF probe follows the entire file.
            let staged = if field == sig.len() {
                file.len()
            } else if field >= OUTBOARD + 2 * NODE {
                2 * SEGMENT
            } else {
                0
            };
            assert!(out == file[..staged]);
        } else {
            assert!(file.starts_with(&out));
        }

        if field < sig.len() {
            let mut output = Fail::new(scratch(), Fault::Write(field));
            assert_io_error(index_signature(&flat, file, scratch(), &mut output));
            assert_eq!(output.inner.get_ref(), &sig[..field]);
        }
        if at < file.len() {
            let mut output = Fail::new(scratch(), Fault::Write(at));
            assert_io_error(verify_reader(senders, file, sig, &mut output));
            assert!(output.inner.get_ref() == &file[..at]);
        }
    });
}

fn staging_inputs() -> impl ValueGenerator<Output = (io::ErrorKind, bool, usize, usize)> {
    let (_, sig) = staging_fixture();
    (
        one_value_of([Other, UnexpectedEof]),
        produce::<bool>(),
        boundary_offset(STAGING_FILE_LEN, &STAGING_FILE_EDGES),
        boundary_offset(sig.len(), &STAGING_SIG_EDGES),
    )
}

#[test]
fn short_inputs_cover_conversion_and_staging_boundaries() {
    let cases = short_cases::<5, _>(staging_inputs());
    for kind in [Other, UnexpectedEof] {
        assert!(cases.iter().any(|&(k, ..)| k == kind));
    }
    for parallel in [false, true] {
        assert!(cases.iter().any(|&(_, p, ..)| p == parallel));
    }
    for at in [0, SEGMENT, STAGING_FILE_LEN] {
        assert!(cases.iter().any(|&(_, _, a, _)| a == at));
    }
}

#[test]
fn conversion_and_staging_boundaries() {
    let (file, sig) = staging_fixture();
    for (at, field) in [
        (0, 0),
        (1, TAG),
        (1, TAG + VK),
        (1, TAG + VK + SALT),
        (SEGMENT - 1, FLAT - 1),
        (SEGMENT, FLAT),
        (SEGMENT + 1, INDEX_ROOT),
        (2 * SEGMENT - 1, OUTBOARD - 1),
        (2 * SEGMENT, OUTBOARD),
        (2 * SEGMENT + 1, OUTBOARD + NODE),
        (3 * SEGMENT - 1, OUTBOARD + 2 * NODE - 1),
        (3 * SEGMENT, OUTBOARD + 2 * NODE),
        (3 * SEGMENT + 1, OUTBOARD + 2 * NODE + 1),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        for kind in [Other, UnexpectedEof] {
            check_conversion_and_staging(at, field, kind, false);
        }
    }
    check_conversion_and_staging(SEGMENT + 1, OUTBOARD + 2 * NODE, Other, true);
    check_conversion_and_staging(file.len(), sig.len(), UnexpectedEof, true);
}

#[test]
fn conversion_and_staging_preserve_io_errors_and_exact_prefixes() {
    property!(staging_inputs()).for_each(|(kind, parallel, at, field)| {
        check_conversion_and_staging(at, field, kind, parallel)
    });
}

#[test]
fn conversion_scratch_and_final_flush_failures_preserve_output() {
    let (keys, senders, _) = keys();
    let body = payload(59, 2 * SEGMENT + 7);
    let file = body.as_slice();
    let sig = indexed(&keys[0], file);
    let flat = strip_index(sig.as_slice()).unwrap();
    let scratch = || Cursor::new(Vec::new());
    // Rewind, build and flush scratch, then seek to each pair in preorder.
    for (fault, written) in [
        (Fault::Seek(0), 0),
        (Fault::Write(0), 0),
        (Fault::Flush, 0),
        (Fault::Seek(1), OUTBOARD),
        (Fault::Read(Other), OUTBOARD),
        (Fault::Read(UnexpectedEof), OUTBOARD),
        (Fault::Seek(2), OUTBOARD + NODE),
    ] {
        let kind = if let Fault::Read(k) = fault { k } else { Other };
        let mut out = Vec::new();
        let result = index_signature(&flat, file, Fail::new(scratch(), fault), &mut out);
        assert_io_kind(result, kind);
        assert_eq!(out, sig[..written]);
    }
    let mut output = Fail::new(Vec::new(), Fault::Flush);
    assert_io_error(index_signature(&flat, file, scratch(), &mut output));
    assert_eq!(output.inner, sig);
    output.inner.clear();
    assert_io_error(verify_reader(senders, file, sig.as_slice(), &mut output));
    assert!(output.inner == file);
}

#[test]
fn message_size_limits_do_not_require_large_outputs() {
    let (keys, _, recipients) = keys();
    let max_pad = MAX_MESSAGE_LEN - header_len(1) as u64;
    for pad in (max_pad - 32..=max_pad + 32).chain([MAX_MESSAGE_LEN, u64::MAX]) {
        // Allow the header to be written, then fail the first padding write.
        let output = Fail::new(Vec::new(), Fault::Write(header_len(1)));
        let result = encrypt(
            &keys[0],
            recipients,
            Padding {
                recipients: PaddingPolicy::None,
                message: PaddingPolicy::Extra(pad),
            },
            io::empty(),
            output,
        );
        if pad <= max_pad {
            assert_io_error(result);
        } else {
            assert!(matches!(result, Err(Error::InvalidLength)));
        }
    }
}
