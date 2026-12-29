#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::{
    Cursor, mutate_template,
    tlog::{Log, UniformLog},
};
use actual_trash_keys::tlog::{Hash, ProofPlan, verify_consistency};
use libfuzzer_sys::fuzz_target;

// Distinct leaves detect incorrect offsets. Repeated leaves let the fuzzer
// cover the entire u64 size range with eight physical tiles.
static SMALL: LazyLock<(Log, Vec<Hash>)> = LazyLock::new(|| {
    let mut log = Log::default();
    let roots = (0..=513)
        .map(|size| {
            log.grow_to(size);
            log.frontier.root()
        })
        .collect();
    (log, roots)
});
static LARGE: LazyLock<UniformLog> = LazyLock::new(UniformLog::default);

fuzz_target!(
    init: {
        LazyLock::force(&SMALL);
        LazyLock::force(&LARGE);
    },
    |data: &[u8]| {
        let mut input = Cursor::new(data);
        let large = input.bool();
        let mut size = || if large { input.u64() } else { u64::from(input.u16() % 514) };
        let a = size();
        let b = size();
        let (old, new) = (a.min(b), a.max(b));
        let op = input.u8();
        let pos = input.u32();
        let aux = input.u16();
        let raw = input.rest();
        let plan = ProofPlan::new(old, new).unwrap();
        let root = |n: u64| if large { LARGE.frontier(n).root() } else { SMALL.1[n as usize] };
        let first = root(old);
        let last = root(new);
        let lookup = |tile| if large { Some(LARGE.hash_tile(tile)) } else { SMALL.0.hash_tile(tile) };
        let proof = plan.build(lookup).unwrap();
        let verify = |candidate: &[Hash]| verify_consistency(old, new, &first, &last, candidate);
        verify(&proof).unwrap();
        if old < new {
            assert!(verify_consistency(new, old, &last, &first, &proof).is_err());
        }
        if op & 4 != 0 && !plan.tiles().is_empty() {
            let selected = plan.tiles()[usize::from(aux) % plan.tiles().len()];
            let original = lookup(selected).unwrap();
            let changed = mutate_template(original, op, pos, aux, raw);
            let result = plan.build(|tile| {
                if tile == selected { Some(&changed) } else { lookup(tile) }
            });
            assert_eq!(result.is_ok(), original.len() == changed.len());
            if let Ok(candidate) = result {
                // A mutation outside the requested subtree can leave the proof unchanged.
                assert_eq!(verify(&candidate).is_ok(), candidate == proof);
            }
        } else {
            let bytes = mutate_template(proof.as_flattened(), op, pos, aux, raw);
            let (candidate, _) = bytes.as_chunks::<64>();
            assert_eq!(verify(candidate).is_ok(), candidate == proof);
        }
    }
);
