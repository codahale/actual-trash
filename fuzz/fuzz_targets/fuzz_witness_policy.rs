#![no_main]
use actual_trash_fuzz::{Cursor, key_events::certificates::LOG};
use actual_trash_keys::{VerifyingKey87, certificate::Pins};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static KEYS: LazyLock<[VerifyingKey87; 17]> = LazyLock::new(|| {
    std::array::from_fn(|i| VerifyingKey87::from_bytes(&[i as u8; VerifyingKey87::SIZE]))
});

fuzz_target!(|bytes: &[u8]| {
    let mut input = Cursor::new(bytes);
    let n = usize::from(input.u8() % 18);
    let mut bound = || match input.u8() {
        255 => usize::MAX,
        b => usize::from(b) % (n + 2),
    };
    let k = bound();
    let f = bound();
    let mut witnesses = KEYS[..n].iter().collect::<Vec<_>>();
    let mut distinct = true;
    if n > 0 {
        let pos = usize::from(input.u8()) % n;
        witnesses.rotate_left(pos);
        match input.u8() % 4 {
            1 if n > 1 => {
                witnesses[1] = witnesses[0];
                distinct = false;
            }
            2 => {
                witnesses[pos] = &LOG;
                distinct = false;
            }
            _ => {}
        }
    }
    // Place the first quorum at the start and the second at the end.
    let valid = distinct && k > 0 && k <= n && k.saturating_sub(n - k) > f;
    let policy = Pins::new(&LOG, witnesses, k, f);
    assert_eq!(policy.is_ok(), valid);
    if let Ok(policy) = policy {
        let bytes = input.rest();
        let width = n.div_ceil(8);
        assert_eq!(policy.bitmap_len(), width);
        let set = |i: usize| bytes[i / 8] & (0x80 >> (i % 8)) != 0;
        let expected = (bytes.len() == width && !(n..width * 8).any(set))
            .then(|| (0..n).filter(|&bit| set(bit)).count());
        assert_eq!(policy.signer_count(bytes).ok(), expected);
    }
});
