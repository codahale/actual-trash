#![forbid(unsafe_code)]

use std::io::{self, Cursor};

use actual_trash::Error;
use actual_trash_fuzz::{FailReadAfter, Scheduled, run};

// Compile the library's private batch loop with an explicit capacity.
#[path = "../../../src/digest/batch.rs"]
mod batch;

const SEGMENT_SIZE: usize = 1 << 20;

fn target() -> impl Fn(&[u8]) {
    let body: Vec<_> = (0..=250u8).cycle().take(9 * SEGMENT_SIZE + 1).collect();
    move |input| {
        let [width, a, b, length @ ..] = input else {
            return;
        };
        let Some((bytes, controls)) = length.split_first_chunk::<4>() else {
            return;
        };
        let segments = 1 + (width & 7) as usize;
        let capacity = segments * SEGMENT_SIZE;
        let len = u32::from_le_bytes(*bytes) as usize % (body.len() + 1);
        let body = &body[..len];
        // The high bit selects a read failure instead of a byte limit and
        // optional one-based callback failure. Include the EOF read.
        let (limit, fail_at, read_after) = match controls.split_first_chunk::<4>() {
            Some((offset, _)) if width & 0x80 != 0 => {
                (len, 0, u32::from_le_bytes(*offset) as usize % (len + 1))
            }
            Some((limit, rest)) => (
                u32::from_le_bytes(*limit) as usize,
                rest.first().copied().unwrap_or(0) as usize % 11,
                usize::MAX,
            ),
            None => (len, 0, usize::MAX),
        };
        // A partial batch needs successful EOF before it can be delivered.
        let eligible = if read_after <= len {
            read_after / capacity
        } else if limit < len {
            limit / capacity
        } else {
            len.div_ceil(capacity)
        };
        let fail = (1..=eligible).contains(&fail_at);
        let calls = if fail { fail_at } else { eligible };
        let mut expected = body.chunks(capacity).take(calls).enumerate();
        let steps = [*a as usize, *b as usize * 4096, 4096];
        let result = batch::batches(
            capacity,
            Scheduled::new(FailReadAfter(Cursor::new(body), read_after), &steps),
            limit as u64,
            |base, data| {
                let (i, chunk) = expected.next().unwrap();
                assert_eq!(base, (i * segments) as u64);
                assert!(data == chunk);
                if i + 1 == fail_at {
                    return Err(io::Error::other("callback failed"));
                }
                Ok(())
            },
        );
        assert!(expected.next().is_none());
        if fail || read_after <= len {
            assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
        } else if limit < len {
            assert!(matches!(result, Err(Error::InvalidLength)));
        } else {
            assert_eq!(result.unwrap(), len as u64);
        }
    }
}

fn main() {
    run(target, &[0, 0, 1, 17, 0, 0, 0]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
