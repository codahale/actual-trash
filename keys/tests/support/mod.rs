//! Reference histories shared with the transition fuzzer.

pub mod certificates;
pub mod extensions;
#[path = "../../../test-support/vector.rs"]
pub mod vector;

use std::sync::LazyLock;

use actual_trash_keys::{
    Error, Event, Identity, State,
    directory::{Effect, Leaf},
};
use vector::Vector;
use verified_garbage::hashes::sha512::Sha512;

pub const EVENTS: Vector = Vector(include_str!("../../../vectors/key-events.txt"));
pub const KEYS: Vector = Vector(include_str!("../../../vectors/keys.txt"));
pub const CLIENT: Vector = Vector(include_str!("../../../vectors/client.txt"));

// An independent finite model of the fixture histories. A predecessor names
// the last accepted event, not the last event attempted.
pub(crate) const NAMES: [&str; 12] = [
    "register",
    "initial",
    "enable",
    "retire",
    "rotate",
    "retire_after_rotate",
    "reuse",
    "unchanged_key",
    "unchanged_none",
    "skipped",
    "wrong_previous",
    "revoke",
];
pub const REVOKE: usize = NAMES.len() - 1;
pub static HISTORY: LazyLock<[Vec<u8>; NAMES.len()]> =
    LazyLock::new(|| NAMES.map(|name| EVENTS.bytes_vec(name)));
static HASHES: LazyLock<[[u8; 64]; NAMES.len()]> =
    LazyLock::new(|| NAMES.map(|name| EVENTS.bytes(&format!("{name}_leaf"))));

pub(crate) fn allowed(name: &str, last: Option<&str>) -> bool {
    match name {
        "register" | "initial" => last.is_none(),
        "enable" => last == Some("register"),
        "rotate" | "retire" => last == Some("initial"),
        "retire_after_rotate" | "reuse" => last == Some("rotate"),
        "revoke" => last != Some("revoke"),
        _ => false,
    }
}

pub fn check_history(ops: &[u8]) {
    let mut state = None;
    let mut last = None;
    let mut leaf = Leaf::empty(Identity::from_bytes(KEYS.bytes("id")));
    for (j, &op) in ops.iter().enumerate() {
        let index = usize::from(op) % NAMES.len();
        let name = NAMES[index];
        let event = Event::parse(&HISTORY[index]).unwrap();
        let allowed = allowed(name, last);
        assert_eq!(
            event.precheck(state.as_ref()).is_ok(),
            allowed,
            "{last:?} -> {name}"
        );
        let verified = event.verify().unwrap();
        let previous = leaf;
        let effect = leaf.apply(j as u64, &verified).unwrap();
        if allowed {
            assert_eq!(effect, Effect::Effective);
            assert_eq!(leaf.value.index(), Some(j as u64));
            assert_eq!(
                leaf.value.count().unwrap(),
                previous.value.count().unwrap() + 1
            );
        } else if name == "revoke" {
            assert_eq!(effect, Effect::RepeatedRevoke);
            assert_eq!(leaf, previous);
        } else {
            assert_eq!(effect, Effect::HistoryOnly);
            assert_eq!(leaf.value, previous.value);
        }
        if effect != Effect::RepeatedRevoke {
            assert_eq!(leaf.modified, j as u64 + 1);
            let mut step = Sha512::default();
            step.update(b"actual-trash-v1 hash:audit:step");
            step.update(&previous.head);
            step.update(&(j as u64).to_be_bytes());
            step.update(&HASHES[index]);
            assert_eq!(leaf.head, step.finalize());
        }
        let result = verified.transition(state.as_ref());
        if !allowed {
            assert_eq!(result, Err(Error::Conflict), "{last:?} -> {name}");
            continue;
        }
        let next = result.unwrap();
        match &next {
            State::Revoked => assert_eq!(name, "revoke"),
            State::Active { seq, ek, leaf_hash } => {
                let (expected_seq, key) = match name {
                    "register" => (0, None),
                    "initial" => (0, Some("ek_0")),
                    "enable" => (1, Some("ek_0")),
                    "retire" => (1, None),
                    "rotate" => (1, Some("ek_1")),
                    "retire_after_rotate" => (2, None),
                    "reuse" => (2, Some("ek_0")),
                    _ => unreachable!(),
                };
                assert_eq!(*seq, expected_seq);
                assert_eq!(
                    ek.as_ref().map(|k| *k.as_bytes()),
                    key.map(|k| KEYS.bytes(k))
                );
                assert_eq!(*leaf_hash, HASHES[index]);
            }
        }
        assert_eq!(event.identity(), Identity::from_bytes(KEYS.bytes("id")));
        state = Some(next);
        last = Some(name);
    }
}
