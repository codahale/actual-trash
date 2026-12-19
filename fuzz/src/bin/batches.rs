#![forbid(unsafe_code)]

use actual_trash::Error;
use actual_trash_fuzz::{Scheduled, run};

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
        let Some(bytes) = length.first_chunk::<4>() else {
            return;
        };
        let segments = 1 + (width & 7) as usize;
        let capacity = segments * SEGMENT_SIZE;
        let len = u32::from_le_bytes(*bytes) as usize % (body.len() + 1);
        let body = &body[..len];
        let steps = [*a as usize, *b as usize * 4096, 4096];
        let mut expected = body.chunks(capacity).enumerate();
        let total = batch::batches(
            capacity,
            Scheduled::new(body, steps),
            len as u64,
            |base, data| {
                let (i, chunk) = expected.next().unwrap();
                assert_eq!(base, (i * segments) as u64);
                assert!(data == chunk);
                Ok(())
            },
        )
        .unwrap();
        assert!(expected.next().is_none());
        assert_eq!(total, len as u64);
    }
}

fn main() {
    run(target, &[0, 0, 1, 17, 0, 0, 0]);
}

#[test]
fn replay_corpus() {
    actual_trash_fuzz::replay(env!("CARGO_BIN_NAME"), target());
}
