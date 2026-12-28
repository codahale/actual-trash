use std::io::{self, Read};

use super::has_trailing_byte;
use proptest::prelude::*;

/// Reader over deterministic bytes that tracks exact inner bytes read and simulates
/// short reads and `Interrupted` errors.
struct TrackedReader {
    data: Vec<u8>,
    pos: usize,
    step: usize,
    interrupt_every: usize,
    calls: usize,
}

impl TrackedReader {
    fn new(len: usize, step: usize, interrupt_every: usize) -> Self {
        let data = (0..len)
            .map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8)
            .collect();
        Self {
            data,
            pos: 0,
            step: step.max(1),
            interrupt_every,
            calls: 0,
        }
    }
}

impl Read for TrackedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let avail = self.data.len().saturating_sub(self.pos);
        let n = buf.len().min(avail).min(self.step);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn check_frame_reader(
    max_frame: usize,
    data_len: usize,
    first_read: usize,
    retain_len: usize,
    step: usize,
    interrupt_every: usize,
) {
    let mut inner = TrackedReader::new(data_len, step, interrupt_every);
    let mut reader = (&mut inner).take(max_frame as u64);

    // Header discovery and the body share the same limit.
    let mut got = Vec::new();
    reader
        .by_ref()
        .take(first_read as u64)
        .read_to_end(&mut got)
        .unwrap();
    assert_eq!(got.len(), first_read.min(data_len).min(max_frame));
    assert_eq!(got, reader.get_ref().data[..got.len()]);

    let retained = got.split_off(got.len() - retain_len.min(got.len()));
    let mut stream = retained.as_slice().chain(reader);
    stream.read_to_end(&mut got).unwrap();
    let expected_len = data_len.min(max_frame);
    assert_eq!(
        stream.get_ref().1.limit(),
        (max_frame - expected_len) as u64
    );
    assert_eq!(has_trailing_byte(stream).unwrap(), data_len > max_frame);
    assert_eq!(got, inner.data[..expected_len]);
    assert_eq!(inner.pos, data_len.min(max_frame + 1));
}

#[test]
fn trailing_lookahead_does_not_probe_the_input() {
    let mut input = TrackedReader::new(1, 1, 0);
    let mut stream = b"xy".as_slice().chain((&mut input).take(0));
    stream.read_exact(&mut [0]).unwrap();
    assert!(has_trailing_byte(stream).unwrap());
    assert_eq!(input.calls, 0);
}

fn frame_reader_inputs() -> impl Strategy<Value = (usize, usize, usize, usize, usize, usize)> {
    let max_frame = prop_oneof![
        prop::sample::select(&[0usize, 1, 2, 16, 64, 256][..]),
        0usize..=512,
    ];
    let delta = prop_oneof![
        prop::sample::select(&[-2isize, -1, 0, 1, 2, 17, 128][..]),
        -64isize..=128,
    ];
    let step = prop::sample::select(&[1usize, 2, 3, 7, 16, 64][..]);
    let interrupt = prop::sample::select(&[0usize, 2, 3, 5][..]);
    (max_frame, delta, step, interrupt).prop_flat_map(|(max_f, delta, step, interrupt)| {
        let data_len = max_f.saturating_add_signed(delta);
        (0..=(max_f + 15)).prop_flat_map(move |first_read| {
            (0..=first_read).prop_map(move |retain_len| {
                (max_f, data_len, first_read, retain_len, step, interrupt)
            })
        })
    })
}

#[test]
fn frame_reader_boundaries() {
    for max_frame in [0usize, 1, 16, 64] {
        for delta in -2..=2isize {
            let data_len = max_frame.saturating_add_signed(delta);
            for retain in [0, 1, max_frame] {
                check_frame_reader(max_frame, data_len, max_frame + 2, retain, 3, 2);
                check_frame_reader(max_frame, data_len, 0, 0, 1, 0);
            }
        }
    }
}

#[test]
fn frame_reader_bounds() {
    proptest!(
        crate::proptest_config(64, file!()),
        |((max_frame, data_len, first_read, retain_len, step, interrupt) in frame_reader_inputs())| {
            check_frame_reader(max_frame, data_len, first_read, retain_len, step, interrupt);
        }
    );
}
