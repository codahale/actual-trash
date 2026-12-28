use super::*;
use actual_trash::{
    index_signature, sign_indexed, strip_index, verify_range, verify_reader, verify_stream,
};
use io::ErrorKind::{Other, UnexpectedEof};

const INDEXED_FILE_LEN: usize = CHUNK + 7;
const INDEXED_FILE_EDGES: [usize; 6] = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, INDEXED_FILE_LEN];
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
        let (sk, ..) = keys();
        let body = payload(42, INDEXED_FILE_LEN);
        let signature = indexed(sk, &body);
        (body, signature)
    });
    let (body, sig) = &*FIXTURE;
    (body.as_slice(), sig.as_slice())
}

fn check_indexed_io(at: usize, field: usize) {
    let (sk, _, senders, _) = keys();
    let (file, sig) = indexed_io_fixture();
    let input = || FailReadAfter::new(file, at);
    let scratch = || Cursor::new(Vec::new());
    assert_io_error(sign_indexed(sk, input(), scratch(), io::sink()));
    let mut out = Vec::new();
    assert_io_error(verify_stream(senders, input(), sig, &mut out));
    let released = if at == file.len() {
        at
    } else {
        at / CHUNK * CHUNK
    };
    assert!(out == file[..released]);
    let reader = FailReadAfter::new(sig, field);
    assert_io_error(verify_stream(senders, file, reader, io::sink()));
    if field < sig.len() {
        let mut output = Fail::new(scratch(), Fault::Write(field));
        assert_io_error(sign_indexed(sk, file, scratch(), &mut output));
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

fn indexed_io_inputs() -> impl Strategy<Value = (usize, usize)> {
    let (_, sig) = indexed_io_fixture();
    (
        boundary_offset(INDEXED_FILE_LEN, &INDEXED_FILE_EDGES),
        boundary_offset(sig.len(), &INDEXED_SIG_EDGES),
    )
}

#[test]
fn indexed_io_failure_boundaries() {
    let (file, sig) = indexed_io_fixture();
    for (at, field) in [
        (0, 0),
        (1, TAG),
        (1, TAG + VK),
        (1, TAG + VK + SALT),
        (CHUNK - 1, FLAT),
        (CHUNK, INDEX_ROOT),
        (CHUNK + 1, OUTBOARD),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        check_indexed_io(at, field);
    }
}

#[test]
fn indexed_io_failures_preserve_the_error_and_written_prefix() {
    proptest!(proptest_config(16, file!()), |((at, field) in indexed_io_inputs())| {
        check_indexed_io(at, field);
    });
}

#[test]
fn indexed_scratch_seeks_and_flushes_propagate_errors() {
    let (sk, _, senders, _) = keys();
    let body = payload(7, CHUNK + 1);
    let file = body.as_slice();
    let sig = indexed(sk, file);
    let scratch = || Cursor::new(Vec::new());
    for fault in [
        Fault::Read(Other),
        Fault::Write(0),
        Fault::Seek(0),
        Fault::Seek(1),
        Fault::Flush,
    ] {
        assert_io_error(sign_indexed(
            sk,
            file,
            Fail::new(scratch(), fault),
            io::sink(),
        ));
    }
    let output = || Fail::new(io::sink(), Fault::Flush);
    assert_io_error(sign_indexed(sk, file, scratch(), output()));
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
            CHUNK as u64,
            None,
            io::sink(),
        ));
        assert_io_error(verify_range(
            senders,
            Cursor::new(file),
            Fail::new(Cursor::new(&sig), Fault::Seek(skip)),
            CHUNK as u64,
            None,
            io::sink(),
        ));
    }
}

const STAGING_FILE_LEN: usize = 3 * CHUNK + 7;
const STAGING_FILE_EDGES: [usize; 10] = [
    0,
    1,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    3 * CHUNK - 1,
    3 * CHUNK,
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
        let (sk, ..) = keys();
        let body = payload(53, STAGING_FILE_LEN);
        let signature = indexed(sk, &body);
        (body, signature)
    });
    let (body, sig) = &*FIXTURE;
    (body.as_slice(), sig.as_slice())
}

fn check_conversion_and_staging(at: usize, field: usize, kind: io::ErrorKind, parallel: bool) {
    let (_, _, senders, _) = keys();
    let (file, sig) = staging_fixture();
    let flat = strip_index(sig).unwrap();
    let scratch = || Cursor::new(Vec::new());
    let pool = if parallel { &pools().1 } else { &pools().0 };

    pool.install(|| {
        let failure = || Fail::new(io::empty(), Fault::Read(kind));
        let input = || file[..at].chain(failure());
        let reader = || sig[..field].chain(failure());
        let mut out = Vec::new();
        assert_io_kind(
            index_signature(flat.as_slice(), input(), scratch(), &mut out),
            kind,
        );
        assert!(out.is_empty());
        assert_io_kind(index_signature(reader(), file, scratch(), &mut out), kind);
        assert!(out.is_empty());
        assert_io_kind(verify_reader(senders, input(), sig, &mut out), kind);
        if !parallel {
            // With one worker a complete leaf is staged before the next read.
            assert!(out == file[..at / CHUNK * CHUNK]);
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
                2 * CHUNK
            } else {
                0
            };
            assert!(out == file[..staged]);
        } else {
            assert!(file.starts_with(&out));
        }

        if field < sig.len() {
            let mut output = Fail::new(scratch(), Fault::Write(field));
            assert_io_error(index_signature(
                flat.as_slice(),
                file,
                scratch(),
                &mut output,
            ));
            assert_eq!(output.inner.get_ref(), &sig[..field]);
        }
        if at < file.len() {
            let mut output = Fail::new(scratch(), Fault::Write(at));
            assert_io_error(verify_reader(senders, file, sig, &mut output));
            assert!(output.inner.get_ref() == &file[..at]);
        }
    });
}

fn staging_inputs() -> impl Strategy<Value = (io::ErrorKind, bool, usize, usize)> {
    let (_, sig) = staging_fixture();
    (
        prop::sample::select(&[Other, UnexpectedEof][..]),
        any::<bool>(),
        boundary_offset(STAGING_FILE_LEN, &STAGING_FILE_EDGES),
        boundary_offset(sig.len(), &STAGING_SIG_EDGES),
    )
}

#[test]
fn conversion_and_staging_boundaries() {
    let (file, sig) = staging_fixture();
    for (at, field) in [
        (0, 0),
        (1, TAG),
        (1, TAG + VK),
        (1, TAG + VK + SALT),
        (CHUNK - 1, FLAT - 1),
        (CHUNK, FLAT),
        (CHUNK + 1, INDEX_ROOT),
        (2 * CHUNK - 1, OUTBOARD - 1),
        (2 * CHUNK, OUTBOARD),
        (2 * CHUNK + 1, OUTBOARD + NODE),
        (3 * CHUNK - 1, OUTBOARD + 2 * NODE - 1),
        (3 * CHUNK, OUTBOARD + 2 * NODE),
        (3 * CHUNK + 1, OUTBOARD + 2 * NODE + 1),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        for kind in [Other, UnexpectedEof] {
            check_conversion_and_staging(at, field, kind, false);
        }
    }
    check_conversion_and_staging(CHUNK + 1, OUTBOARD + 2 * NODE, Other, true);
    check_conversion_and_staging(file.len(), sig.len(), UnexpectedEof, true);
}

#[test]
fn conversion_and_staging_preserve_io_errors_and_exact_prefixes() {
    proptest!(
        proptest_config(64, file!()),
        |((kind, parallel, at, field) in staging_inputs())| {
            check_conversion_and_staging(at, field, kind, parallel);
        }
    );
}

#[test]
fn indexed_rebuild_stops_at_the_first_extra_byte() {
    let (sk, ..) = keys();
    for file in [b"".as_slice(), b"abc"] {
        let sig = indexed(sk, file);
        let bytes = [file, b"extra"].concat();
        let mut output = Vec::new();
        let rebuild = |limit, out: &mut Vec<u8>| {
            index_signature(
                sig.as_slice(),
                FailReadAfter::new(&bytes, limit),
                Cursor::new(Vec::new()),
                out,
            )
        };
        assert_io_error(rebuild(file.len(), &mut output));
        assert!(matches!(
            rebuild(file.len() + 1, &mut output),
            Err(Error::InvalidSignature)
        ));
        assert!(output.is_empty());
    }
}

#[test]
fn conversion_scratch_and_final_flush_failures_preserve_output() {
    let (sk, _, senders, _) = keys();
    let body = payload(59, 2 * CHUNK + 7);
    let file = body.as_slice();
    let sig = indexed(sk, file);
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
        let result = index_signature(flat.as_slice(), file, Fail::new(scratch(), fault), &mut out);
        assert_io_kind(result, kind);
        assert_eq!(out, sig[..written]);
    }
    let mut output = Fail::new(Vec::new(), Fault::Flush);
    assert_io_error(index_signature(
        flat.as_slice(),
        file,
        scratch(),
        &mut output,
    ));
    assert_eq!(output.inner, sig);
    output.inner.clear();
    assert_io_error(verify_reader(senders, file, sig.as_slice(), &mut output));
    assert!(output.inner == file);
}

#[test]
fn padding_write_failures_propagate_io_errors() {
    let (sk, _, _, recipients) = keys();
    // Allow the header to be written, then fail the first Padmé padding write.
    let output = Fail::new(Vec::new(), Fault::Write(header_len(MIN_PADDED_RECIPIENTS)));
    assert_io_error(encrypt(sk, recipients, io::empty(), output));
}
