use std::io::{self, Read};

use super::batch;
use crate::{Error, SEGMENT_SIZE};
use bolero::{ValueGenerator, one_value_of};

use crate::short_cases::short_cases;

struct FaultyScheduled {
    len: usize,
    pos: usize,
    fail_at: Option<usize>,
    step: usize,
    interrupt_every: usize,
    calls: usize,
}

impl FaultyScheduled {
    fn byte_at(i: usize) -> u8 {
        ((i.wrapping_mul(131)) ^ (i >> 8) ^ 0x5a) as u8
    }
}

impl Read for FaultyScheduled {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(at) = self.fail_at
            && self.pos == at
            && !buf.is_empty()
        {
            return Err(io::Error::other("injected batch read error"));
        }
        let limit = self.fail_at.map_or(self.len, |at| at.min(self.len));
        let avail = limit.saturating_sub(self.pos);
        let n = buf.len().min(avail).min(self.step.max(1));
        for (dst, idx) in buf[..n].iter_mut().zip(self.pos..self.pos + n) {
            *dst = Self::byte_at(idx);
        }
        self.pos += n;
        Ok(n)
    }
}

fn check_batches(
    len: usize,
    workers: usize,
    step: usize,
    interrupt_every: usize,
    fail_at: Option<usize>,
) {
    let capacity = workers * SEGMENT_SIZE;
    let mut capacity_queried = false;
    let mut received = 0usize;
    let mut batch_sizes = Vec::new();
    let input = FaultyScheduled {
        len,
        pos: 0,
        fail_at,
        step,
        interrupt_every,
        calls: 0,
    };

    let result = batch::batches(
        || {
            capacity_queried = true;
            capacity
        },
        input,
        |bytes| {
            // Verify every delivered byte matches the deterministic source stream.
            assert!(!bytes.is_empty());
            assert!(bytes.len() <= capacity);
            assert_eq!(bytes[0], FaultyScheduled::byte_at(received));
            assert_eq!(
                bytes[bytes.len() - 1],
                FaultyScheduled::byte_at(received + bytes.len() - 1)
            );
            received += bytes.len();
            batch_sizes.push(bytes.len());
            Ok(())
        },
    );

    if let Some(at) = fail_at.filter(|&at| at <= len) {
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
        assert!(received <= at);
        if workers == 1 && at == SEGMENT_SIZE && len >= SEGMENT_SIZE {
            // With one worker, probing byte SEGMENT_SIZE + 1 delivers the complete
            // first leaf before reporting the probe error.
            assert_eq!(received, SEGMENT_SIZE);
        }
    } else {
        let total = result.unwrap();
        assert_eq!(total, len as u64);
        assert_eq!(received, len);
        if len <= SEGMENT_SIZE {
            assert!(!capacity_queried);
        } else {
            assert!(capacity_queried);
        }
        for (idx, &sz) in batch_sizes.iter().enumerate() {
            if idx + 1 < batch_sizes.len() {
                assert_eq!(sz, capacity);
            }
        }
    }
}

const LENGTHS: [usize; 12] = [
    0,
    1,
    17,
    SEGMENT_SIZE - 1,
    SEGMENT_SIZE,
    SEGMENT_SIZE + 1,
    2 * SEGMENT_SIZE - 1,
    2 * SEGMENT_SIZE,
    2 * SEGMENT_SIZE + 1,
    4 * SEGMENT_SIZE - 1,
    4 * SEGMENT_SIZE,
    4 * SEGMENT_SIZE + 1,
];

fn batch_inputs() -> impl ValueGenerator<Output = (usize, usize, usize, usize, Option<usize>)> {
    let workers = one_value_of([1u8, 2, 4, 8]);
    let step = one_value_of([7001usize, 65536, SEGMENT_SIZE / 2, SEGMENT_SIZE + 17]);
    let interrupt = one_value_of([0u8, 3, 7]);
    (0u8..LENGTHS.len() as u8, workers, 0u8..6, interrupt, step).map_gen(
        |(len_i, w, fault_mode, interrupt, step)| {
            let len = LENGTHS[usize::from(len_i)];
            let fail_at = match fault_mode {
                0 | 1 => None,
                2 => Some(0),
                3 => Some(SEGMENT_SIZE.min(len)),
                4 => Some((2 * SEGMENT_SIZE).min(len)),
                _ => Some(len),
            };
            (len, usize::from(w), step, usize::from(interrupt), fail_at)
        },
    )
}

#[test]
fn short_inputs_cover_digest_batches() {
    let cases = short_cases::<4, _>(batch_inputs());
    assert!(cases.iter().any(|&(len, ..)| len == 0));
    assert!(cases.iter().any(|&(len, ..)| len == SEGMENT_SIZE));
    assert!(cases.iter().any(|&(len, ..)| len > 2 * SEGMENT_SIZE));
    assert!(cases.iter().any(|&(_, w, ..)| w == 1));
    assert!(cases.iter().any(|&(_, w, ..)| w > 1));
    assert!(cases.iter().any(|&(.., f)| f.is_none()));
    assert!(cases.iter().any(|&(.., f)| f.is_some()));
}

#[test]
fn digest_batch_boundaries() {
    for &len in &LENGTHS {
        for workers in [1, 2, 4] {
            check_batches(len, workers, 65536, 5, None);
            check_batches(len, workers, 65536, 0, Some(SEGMENT_SIZE.min(len)));
        }
    }
    check_batches(SEGMENT_SIZE + 1, 1, 65536, 3, Some(SEGMENT_SIZE));
    check_batches(2 * SEGMENT_SIZE + 1, 4, 65536, 3, Some(2 * SEGMENT_SIZE));
}

#[test]
fn batches_preserve_bytes_and_error_boundaries() {
    bolero::check!()
        .with_iterations(64)
        .with_generator(batch_inputs())
        .cloned()
        .for_each(|(len, workers, step, interrupt, fail_at)| {
            check_batches(len, workers, step, interrupt, fail_at);
        });
}
