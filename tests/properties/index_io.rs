use super::*;
use actual_trash::{
    MAX_MESSAGE_LEN, index_signature, strip_index, verify_range, verify_readers, verify_stream,
};
use io::ErrorKind::{Other, UnexpectedEof};

const HEADER: usize = FLAT_SIGNATURE_SIZE + 8 + 64;

#[test]
fn indexed_io_failures_preserve_the_error_and_written_prefix() {
    let (keys, public) = keys();
    let body = payload(42, SEGMENT + 7);
    let file = body.as_slice();
    let signature = indexed(&keys[0], file);
    let sig = signature.as_slice();
    let check = |at: usize, field: usize| {
        let input = || FailReadAfter(Cursor::new(file), at);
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
        let reader = FailReadAfter(Cursor::new(sig), field);
        assert_io_error(verify_stream(&public, file, &mut [reader], 1, io::sink()));
        if field < sig.len() {
            let mut output = FailAfter(field, scratch());
            assert_io_error(keys[0].sign_indexed(file, scratch(), &mut output));
            assert_eq!(output.1.get_ref().len(), field);
        }
        if at < file.len() {
            let mut output = FailAfter(at, scratch());
            assert_io_error(verify_range(
                &public,
                Cursor::new(file),
                &mut [Cursor::new(sig)],
                1,
                0,
                None,
                &mut output,
            ));
            assert!(output.1.get_ref() == &file[..at]);
        }
    };
    for (at, field) in [
        (0, 0),
        (1, 32),
        (SEGMENT - 1, FLAT_SIGNATURE_SIZE),
        (SEGMENT, FLAT_SIGNATURE_SIZE + 8),
        (SEGMENT + 1, FLAT_SIGNATURE_SIZE + 72),
        (file.len() - 1, sig.len() - 1),
        (file.len(), sig.len()),
    ] {
        check(at, field);
    }
    property!((0..=file.len(), 0..=sig.len())).for_each(|(at, field)| check(at, field));
}

enum Fault {
    Read(io::ErrorKind),
    Write,
    Seek(usize),
    Flush,
}

struct Fail<T>(T, Fault);

impl<T: Read> Read for Fail<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Fault::Read(kind) = self.1 {
            return Err(io::Error::from(kind));
        }
        self.0.read(bytes)
    }
}

impl<T: Write> Write for Fail<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if matches!(self.1, Fault::Write) {
            return Err(io::Error::other("write failed"));
        }
        self.0.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        if matches!(self.1, Fault::Flush) {
            return Err(io::Error::other("flush failed"));
        }
        self.0.flush()
    }
}

impl<T: Seek> Seek for Fail<T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if let Fault::Seek(skip) = &mut self.1 {
            if *skip == 0 {
                return Err(io::Error::other("seek failed"));
            }
            *skip -= 1;
        }
        self.0.seek(pos)
    }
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
        Fault::Write,
        Fault::Seek(0),
        Fault::Seek(1),
        Fault::Flush,
    ] {
        assert_io_error(keys[0].sign_indexed(file, Fail(scratch(), fault), io::sink()));
    }
    let output = || Fail(io::sink(), Fault::Flush);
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
            Fail(Cursor::new(file), Fault::Seek(skip)),
            &mut [Cursor::new(&sig)],
            1,
            SEGMENT as u64,
            None,
            io::sink(),
        ));
        assert_io_error(verify_range(
            &public,
            Cursor::new(file),
            &mut [Fail(Cursor::new(&sig), Fault::Seek(skip))],
            1,
            SEGMENT as u64,
            None,
            io::sink(),
        ));
    }
}

#[track_caller]
fn assert_io_kind<T>(result: Result<T, Error>, kind: io::ErrorKind) {
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == kind));
}

#[test]
fn conversion_and_staging_preserve_io_errors_and_exact_prefixes() {
    let (keys, public) = keys();
    let body = payload(53, 3 * SEGMENT + 7);
    let file = body.as_slice();
    let signature = indexed(&keys[0], file);
    let sig = signature.as_slice();
    let flat = sig.first_chunk::<FLAT_SIGNATURE_SIZE>().unwrap();
    let scratch = || Cursor::new(Vec::new());
    let check = |at: usize, field: usize, kind: io::ErrorKind| {
        let failure = || Fail(io::empty(), Fault::Read(kind));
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

        if field < FLAT_SIGNATURE_SIZE {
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
        } else if field >= HEADER + 2 * 128 {
            2 * SEGMENT
        } else {
            0
        };
        assert!(out == file[..staged]);

        if field < sig.len() {
            let mut output = FailAfter(field, scratch());
            assert_io_error(index_signature(flat, file, scratch(), &mut output));
            assert_eq!(output.1.get_ref(), &sig[..field]);
        }
        if at < file.len() {
            let mut output = FailAfter(at, scratch());
            assert_io_error(verify_many_with_staging(
                &public,
                file,
                &[sig],
                1,
                &mut output,
            ));
            assert!(output.1.get_ref() == &file[..at]);
        }
    };
    rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap()
        .install(|| {
            for (at, field) in [
                (0, 0),
                (1, 32),
                (SEGMENT - 1, FLAT_SIGNATURE_SIZE - 1),
                (SEGMENT, FLAT_SIGNATURE_SIZE),
                (SEGMENT + 1, FLAT_SIGNATURE_SIZE + 8),
                (2 * SEGMENT - 1, HEADER - 1),
                (2 * SEGMENT, HEADER),
                (2 * SEGMENT + 1, HEADER + 128),
                (3 * SEGMENT - 1, HEADER + 255),
                (3 * SEGMENT, HEADER + 256),
                (3 * SEGMENT + 1, HEADER + 257),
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
    let flat = sig.first_chunk::<FLAT_SIGNATURE_SIZE>().unwrap();
    let scratch = || Cursor::new(Vec::new());
    // Rewind, build and flush scratch, then seek to each pair in preorder.
    for (fault, written) in [
        (Fault::Seek(0), 0),
        (Fault::Write, 0),
        (Fault::Flush, 0),
        (Fault::Seek(1), HEADER),
        (Fault::Read(Other), HEADER),
        (Fault::Read(UnexpectedEof), HEADER),
        (Fault::Seek(2), HEADER + 128),
    ] {
        let kind = if let Fault::Read(k) = fault { k } else { Other };
        let mut out = Vec::new();
        let result = index_signature(flat, file, Fail(scratch(), fault), &mut out);
        assert_io_kind(result, kind);
        assert_eq!(out, sig[..written]);
    }
    let mut output = Fail(Vec::new(), Fault::Flush);
    assert_io_error(index_signature(flat, file, scratch(), &mut output));
    assert_eq!(output.0, sig);
    output.0.clear();
    assert_io_error(verify_many_with_staging(
        &public,
        file,
        &[sig],
        1,
        &mut output,
    ));
    assert!(output.0 == file);
}

#[test]
fn message_size_limits_do_not_require_large_outputs() {
    let (keys, public) = keys();
    let check = |total| {
        // Allow the commitment and one slot, then fail the first padding write.
        let output = FailAfter(64 + 2032, Cursor::new(Vec::new()));
        let result = encrypt_with_padding(&keys[0], &public, 1, |_| total, io::empty(), output);
        if total <= MAX_MESSAGE_LEN {
            assert_io_error(result);
        } else {
            assert!(matches!(result, Err(Error::InvalidLength)));
        }
    };
    for total in [
        MAX_MESSAGE_LEN - 1,
        MAX_MESSAGE_LEN,
        MAX_MESSAGE_LEN + 1,
        u64::MAX,
    ] {
        check(total);
    }
    property!(MAX_MESSAGE_LEN - 32..=MAX_MESSAGE_LEN + 32).for_each(check);
    let mut output = Cursor::new([0u8; 1]);
    output.set_position(u64::MAX - 6756);
    assert!(matches!(
        encrypt(&keys[0], &public, io::empty(), output),
        Err(Error::InvalidLength)
    ));
}
