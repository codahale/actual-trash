use std::io::{self, Read};

use super::FrameReader;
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
    let expected_data = inner.data.clone();
    let max_u64 = max_frame as u64;
    let mut reader = FrameReader::new(&mut inner, max_u64);

    // Phase 1: read up to `first_read` bytes in `step`-sized requests.
    let mut got = Vec::new();
    let mut buf = vec![0u8; step.clamp(1, 64)];
    while got.len() < first_read {
        let want = (first_read - got.len()).min(buf.len());
        let n = reader.read(&mut buf[..want]).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert!(got.len() <= data_len.min(max_frame));
    assert_eq!(got, expected_data[..got.len()]);

    // Phase 2: split off `retained` tail and wrap with `with_retained`.
    let retained_count = retain_len.min(got.len());
    let retained = got.split_off(got.len() - retained_count);
    let mut stream = reader.with_retained(retained);

    // Phase 3: read the rest of the frame up to `max_frame`.
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    let expected_len = data_len.min(max_frame);
    assert_eq!(got, expected_data[..expected_len]);
    assert_eq!(stream.has_trailing_byte().unwrap(), data_len > max_frame);
    drop(stream);
    assert!(inner.pos <= data_len.min(max_frame + 1));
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
