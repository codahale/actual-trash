use std::io::{self, Read};

use super::FrameReader;
use bolero::{ValueGenerator, one_of, one_value_of, produce};

use crate::short_cases::short_cases;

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
    drain: bool,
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

    if drain {
        stream.drain_on_reject().unwrap();
        drop(stream);
        let expected_consumed = data_len.min(max_frame + 1);
        assert_eq!(
            inner.pos, expected_consumed,
            "drain mismatch: max_frame={max_frame}, data_len={data_len}, first_read={first_read}, retain={retain_len}"
        );
        return;
    }

    // Phase 3: read the rest of the frame up to `max_frame`.
    loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    let expected_len = data_len.min(max_frame);
    // Note: if phase 1 already exceeded `max_frame` while returning `retained`, `stream.exceeded`
    // is already true so `read` stops early and `has_trailing_byte()` reports `true`.
    if data_len <= max_frame {
        assert_eq!(got, expected_data[..expected_len]);
        assert!(!stream.has_trailing_byte().unwrap());
    } else {
        assert!(got.len() <= expected_len);
        assert_eq!(got, expected_data[..got.len()]);
        assert!(stream.has_trailing_byte().unwrap());
    }

    // Draining after trailing check must never read past `max_frame + 1`.
    stream.drain_on_reject().unwrap();
    drop(stream);
    assert_eq!(inner.pos, data_len.min(max_frame + 1));
}

fn frame_reader_inputs()
-> impl ValueGenerator<Output = (usize, usize, usize, usize, usize, usize, bool)> {
    let max_frame = one_of((one_value_of([0u16, 1, 2, 16, 64, 256]), 0u16..=512));
    let delta = one_of((one_value_of([-2i16, -1, 0, 1, 2, 17, 128]), -64i16..=128));
    let step = one_value_of([1u8, 2, 3, 7, 16, 64]);
    let interrupt = one_value_of([0u8, 2, 3, 5]);
    (
        produce::<bool>(),
        max_frame,
        delta,
        step,
        interrupt,
        produce::<u16>(),
        produce::<u16>(),
    )
        .map_gen(
            |(drain, max_f, delta, step, interrupt, first_raw, retain_raw)| {
                let max_f = usize::from(max_f);
                let data_len = max_f.saturating_add_signed(isize::from(delta));
                let first_read = usize::from(first_raw) % (max_f + 16);
                let retain_len = usize::from(retain_raw) % (first_read + 1);
                (
                    max_f,
                    data_len,
                    first_read,
                    retain_len,
                    usize::from(step),
                    usize::from(interrupt),
                    drain,
                )
            },
        )
}

#[test]
fn short_inputs_cover_frame_reader_bounds() {
    let cases = short_cases::<6, _>(frame_reader_inputs());
    assert!(cases.iter().any(|&(.., drain)| !drain));
    assert!(cases.iter().any(|&(.., drain)| drain));
    assert!(cases.iter().any(|&(m, d, ..)| d < m));
    assert!(cases.iter().any(|&(m, d, ..)| d == m));
    assert!(cases.iter().any(|&(m, d, ..)| d > m));
}

#[test]
fn frame_reader_boundaries() {
    for max_frame in [0usize, 1, 16, 64] {
        for delta in -2..=2isize {
            let data_len = max_frame.saturating_add_signed(delta);
            for drain in [false, true] {
                for retain in [0, 1, max_frame] {
                    check_frame_reader(max_frame, data_len, max_frame + 2, retain, 3, 2, drain);
                    check_frame_reader(max_frame, data_len, 0, 0, 1, 0, drain);
                }
            }
        }
    }
}

#[test]
fn frame_reader_bounds_and_draining() {
    bolero::check!()
        .with_iterations(64)
        .with_generator(frame_reader_inputs())
        .cloned()
        .for_each(
            |(max_frame, data_len, first_read, retain_len, step, interrupt, drain)| {
                check_frame_reader(
                    max_frame, data_len, first_read, retain_len, step, interrupt, drain,
                );
            },
        );
}
