use super::*;
use actual_trash::{
    MAX_MESSAGE_LEN, index_signature, strip_index, verify_range, verify_readers, verify_stream,
};
use io::ErrorKind::{Other, UnexpectedEof};

#[test]
fn indexed_io_failures_preserve_the_error_and_written_prefix() {
    let (keys, public) = keys();
    let body = payload(42, SEGMENT + 7);
    let file = body.as_slice();
    let signature = indexed(&keys[0], file);
    let sig = signature.as_slice();
    let check = |at: usize, field: usize| {
        let input = || FailReadAfter::new(file, at);
        let scratch = || Cursor::new(Vec::new());
        assert_io_error(keys[0].sign_indexed(input(), scratch(), io::sink()));
        let mut out = Vec::new();
        assert_io_error(verify_stream(&public, input(), &mut [sig], 1, &mut out));
        let released = if at == file.len() {
            at
        } else {
            at / SEGMENT * SEGMENT
        };
        assert!(out == file[..released]);
        let reader = FailReadAfter::new(sig, field);
        assert_io_error(verify_stream(&public, file, &mut [reader], 1, io::sink()));
        if field < sig.len() {
            let mut output = Fail::new(scratch(), Fault::Write(field));
            assert_io_error(keys[0].sign_indexed(file, scratch(), &mut output));
            assert_eq!(output.inner.get_ref().len(), field);
        }
        if at < file.len() {
            let mut output = Fail::new(scratch(), Fault::Write(at));
            assert_io_error(verify_range(
                &public,
                Cursor::new(file),
                &mut [Cursor::new(sig)],
                1,
                0,
                None,
                &mut output,
            ));
            assert!(output.inner.get_ref() == &file[..at]);
        }
    };
    for (at, field) in [
        (0, 0),
        (1, SALT),
        (SEGMENT - 1, FLAT),
        (SEGMENT, INDEX_ROOT),
        (SEGMENT + 1, OUTBOARD),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        check(at, field);
    }
    property!((0..=file.len(), 0..=sig.len())).for_each(|(at, field)| check(at, field));
}

#[test]
fn indexed_scratch_seeks_and_flushes_propagate_errors() {
    let (keys, public) = keys();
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
    assert_io_error(verify_stream(
        &public,
        file,
        &mut [sig.as_slice()],
        1,
        output(),
    ));
    assert_io_error(verify_range(
        &public,
        Cursor::new(file),
        &mut [Cursor::new(&sig)],
        1,
        0,
        None,
        output(),
    ));
    // Query the current position, measure the input, then seek to the requested leaf or pair.
    for skip in 0..=2 {
        assert_io_error(verify_range(
            &public,
            Fail::new(Cursor::new(file), Fault::Seek(skip)),
            &mut [Cursor::new(&sig)],
            1,
            SEGMENT as u64,
            None,
            io::sink(),
        ));
        assert_io_error(verify_range(
            &public,
            Cursor::new(file),
            &mut [Fail::new(Cursor::new(&sig), Fault::Seek(skip))],
            1,
            SEGMENT as u64,
            None,
            io::sink(),
        ));
    }
}

#[test]
fn conversion_and_staging_preserve_io_errors_and_exact_prefixes() {
    let (keys, public) = keys();
    let body = payload(53, 3 * SEGMENT + 7);
    let file = body.as_slice();
    let signature = indexed(&keys[0], file);
    let sig = signature.as_slice();
    let flat = sig.first_chunk::<FLAT>().unwrap();
    let scratch = || Cursor::new(Vec::new());
    let check = |at: usize, field: usize, kind: io::ErrorKind| {
        let failure = || Fail::new(io::empty(), Fault::Read(kind));
        let input = || file[..at].chain(failure());
        let reader = || sig[..field].chain(failure());
        let mut out = Vec::new();
        assert_io_kind(index_signature(flat, input(), scratch(), &mut out), kind);
        assert!(out.is_empty());
        assert_io_kind(
            verify_many_with_staging(&public, input(), &[sig], 1, &mut out),
            kind,
        );
        // With one worker a complete segment is staged before the next read.
        assert!(out == file[..at / SEGMENT * SEGMENT]);

        if field < FLAT {
            assert_io_kind(strip_index(reader()), kind);
            assert!(matches!(
                strip_index(&sig[..field]),
                Err(Error::InvalidSignature)
            ));
        } else {
            // A failure immediately after the flat prefix must stay unobserved.
            assert_eq!(&strip_index(reader()).unwrap(), flat);
        }
        out.clear();
        assert_io_kind(
            verify_readers(&public, file, &mut [reader()], 1, &mut out),
            kind,
        );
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

        if field < sig.len() {
            let mut output = Fail::new(scratch(), Fault::Write(field));
            assert_io_error(index_signature(flat, file, scratch(), &mut output));
            assert_eq!(output.inner.get_ref(), &sig[..field]);
        }
        if at < file.len() {
            let mut output = Fail::new(scratch(), Fault::Write(at));
            assert_io_error(verify_many_with_staging(
                &public,
                file,
                &[sig],
                1,
                &mut output,
            ));
            assert!(output.inner.get_ref() == &file[..at]);
        }
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            for (at, field) in [
                (0, 0),
                (1, SALT),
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
                    check(at, field, kind);
                }
            }
            let inputs = (
                0..=file.len(),
                0..=sig.len(),
                one_value_of([Other, UnexpectedEof]),
            );
            property!(inputs).for_each(|(at, field, kind)| check(at, field, kind));
        });
}

#[test]
fn conversion_scratch_and_final_flush_failures_preserve_output() {
    let (keys, public) = keys();
    let body = payload(59, 2 * SEGMENT + 7);
    let file = body.as_slice();
    let sig = indexed(&keys[0], file);
    let flat = sig.first_chunk::<FLAT>().unwrap();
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
        let result = index_signature(flat, file, Fail::new(scratch(), fault), &mut out);
        assert_io_kind(result, kind);
        assert_eq!(out, sig[..written]);
    }
    let mut output = Fail::new(Vec::new(), Fault::Flush);
    assert_io_error(index_signature(flat, file, scratch(), &mut output));
    assert_eq!(output.inner, sig);
    output.inner.clear();
    assert_io_error(verify_many_with_staging(
        &public,
        file,
        &[sig],
        1,
        &mut output,
    ));
    assert!(output.inner == file);
}

#[test]
fn message_size_limits_do_not_require_large_outputs() {
    let (keys, public) = keys();
    for total in (MAX_MESSAGE_LEN - 32..=MAX_MESSAGE_LEN + 32).chain([u64::MAX]) {
        // Allow the commitment and one slot, then fail the first padding write.
        let output = Fail::new(Cursor::new(Vec::new()), Fault::Write(COMMITMENT + ENTRY));
        let result = encrypt_with_padding(&keys[0], &public, 1, |_| total, io::empty(), output);
        if total <= MAX_MESSAGE_LEN {
            assert_io_error(result);
        } else {
            assert!(matches!(result, Err(Error::InvalidLength)));
        }
    }

    let mut output = Cursor::new([0u8; 1]);
    output.set_position(u64::MAX - (header_len(1) - 1) as u64);
    assert!(matches!(
        encrypt(&keys[0], &public, io::empty(), output),
        Err(Error::InvalidLength)
    ));
}
