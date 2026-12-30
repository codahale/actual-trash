use std::sync::LazyLock;
use std::{
    assert_matches,
    io::{self, Read},
};

use super::build_detached;
use crate::{CHUNK_SIZE, Error};
use proptest::prelude::*;
use verified_garbage::hashes::sha3::Shake256;

// Distinct leaves make a duplicated or reordered chunk observable.
static SOURCE: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut bytes = vec![0; 8 * CHUNK_SIZE + 1];
    Shake256::digest(b"digest leaf fixture", &mut bytes);
    bytes
});

struct FaultyScheduled<'a> {
    bytes: &'a [u8],
    pos: usize,
    fail_at: Option<usize>,
    step: usize,
    interrupt_every: usize,
    calls: usize,
}

impl Read for FaultyScheduled<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.interrupt_every > 0 && self.calls.is_multiple_of(self.interrupt_every) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(at) = self.fail_at
            && self.pos == at
            && !buf.is_empty()
        {
            return Err(io::Error::other("injected leaf read error"));
        }
        let limit = self.fail_at.unwrap_or(usize::MAX).min(self.bytes.len());
        let n = buf.len().min(limit - self.pos).min(self.step);
        buf[..n].copy_from_slice(&self.bytes[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

static POOLS: LazyLock<[rayon::ThreadPool; 4]> = LazyLock::new(|| {
    [1, 2, 4, 8].map(|n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    })
});

fn check_leaves(
    len: usize,
    pool: &rayon::ThreadPool,
    step: usize,
    interrupt_every: usize,
    fail_at: Option<usize>,
) {
    let source = &SOURCE[..len];
    let mut input = FaultyScheduled {
        bytes: source,
        pos: 0,
        fail_at,
        step,
        interrupt_every,
        calls: 0,
    };

    let mut staged = Vec::new();
    let result =
        pool.install(|| build_detached(&[0; 32], &mut input, &mut io::sink(), &mut staged));
    if let Some(at) = fail_at.filter(|&at| at <= len) {
        assert_matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other);
        // A failed probe still stages the preceding complete leaf. No partial
        // leaf is staged, independent of how far the workers progressed.
        assert!(staged == source[..at / CHUNK_SIZE * CHUNK_SIZE]);
    } else {
        assert_eq!(result.unwrap().0, len as u64);
        assert!(staged == source);
    }
}

const LENGTHS: [usize; 15] = [
    0,
    1,
    17,
    CHUNK_SIZE - 1,
    CHUNK_SIZE,
    CHUNK_SIZE + 1,
    2 * CHUNK_SIZE - 1,
    2 * CHUNK_SIZE,
    2 * CHUNK_SIZE + 1,
    4 * CHUNK_SIZE - 1,
    4 * CHUNK_SIZE,
    4 * CHUNK_SIZE + 1,
    8 * CHUNK_SIZE - 1,
    8 * CHUNK_SIZE,
    8 * CHUNK_SIZE + 1,
];

fn leaf_inputs() -> impl Strategy<Value = (usize, usize, usize, usize, Option<usize>)> {
    let pool = 0..POOLS.len();
    let step = prop::sample::select(&[7001usize, 65536, CHUNK_SIZE / 2, CHUNK_SIZE + 17][..]);
    let interrupt = prop::sample::select(&[0usize, 3, 7][..]);
    (
        prop::sample::select(&LENGTHS[..]),
        pool,
        0u8..6,
        interrupt,
        step,
    )
        .prop_map(|(len, i, fault_mode, interrupt, step)| {
            let fail_at = match fault_mode {
                0 | 1 => None,
                2 => Some(0),
                3 => Some(CHUNK_SIZE.min(len)),
                4 => Some((2 * CHUNK_SIZE).min(len)),
                _ => Some(len),
            };
            (len, i, step, interrupt, fail_at)
        })
}

#[test]
fn detached_leaf_boundaries() {
    for &len in &LENGTHS {
        for pool in POOLS.iter() {
            check_leaves(len, pool, 65536, 5, None);
            check_leaves(len, pool, 65536, 0, Some(CHUNK_SIZE.min(len)));
        }
    }
    for pool in POOLS.iter() {
        check_leaves(2 * CHUNK_SIZE + 1, pool, 65536, 3, Some(2 * CHUNK_SIZE));
        let boundary = pool.current_num_threads() * CHUNK_SIZE;
        for at in [boundary - 1, boundary, boundary + 1] {
            check_leaves(boundary + 1, pool, 65536, 3, Some(at));
        }
    }
}

#[test]
fn staging_error_precedes_a_later_read_error() {
    for at in [CHUNK_SIZE, CHUNK_SIZE + 1] {
        let mut input = FaultyScheduled {
            bytes: &SOURCE,
            pos: 0,
            fail_at: Some(at),
            step: CHUNK_SIZE,
            interrupt_every: 0,
            calls: 0,
        };
        let mut full = &mut [][..];
        let result = build_detached(&[0; 32], &mut input, &mut io::sink(), &mut full);
        assert_matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::WriteZero);
    }
}

#[test]
fn detached_leaves_preserve_bytes_and_error_boundaries() {
    proptest!(crate::proptest_config(64, file!()), |((len, i, step, interrupt, fail_at) in leaf_inputs())| {
        check_leaves(len, &POOLS[i], step, interrupt, fail_at);
    });
}
