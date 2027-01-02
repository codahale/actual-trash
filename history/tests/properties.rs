#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use actual_trash_history::{
    DecapsulationKey1024, EncapsulationKey1024, Error, Event, History, Identity, SigningKey87,
    State, Statement, Status, verify,
};
use proptest::prelude::*;

#[path = "../../test-support/proptest.rs"]
mod config;
use config::proptest_config;

// Model a statement by its issuance inputs. None denotes revocation. A small
// shared pool makes duplicates and conflicts common, including at exhaustion.
type Fact = Option<(u64, usize)>;
const SEQUENCES: &[u64] = &[0, 1, 7, 9, 1 << 63, u64::MAX - 1, u64::MAX];
static OWNER: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[1; 32]).unwrap());
static OTHER: LazyLock<SigningKey87> = LazyLock::new(|| SigningKey87::from_seed(&[2; 32]).unwrap());
static ID: LazyLock<Identity> = LazyLock::new(|| Identity::from(OWNER.verifying_key()));
static KEYS: LazyLock<[EncapsulationKey1024; 3]> = LazyLock::new(|| {
    std::array::from_fn(|i| {
        DecapsulationKey1024::from_seed(&[i as u8; 64])
            .unwrap()
            .encapsulation_key()
            .clone()
    })
});
static EVENTS: LazyLock<BTreeMap<Fact, Event>> = LazyLock::new(|| {
    let mut events = BTreeMap::from([(None, Event::revocation(&*OWNER).unwrap())]);
    for &n in SEQUENCES {
        for (i, key) in KEYS.iter().enumerate() {
            events.insert(Some((n, i)), Event::update(&*OWNER, n, key).unwrap());
        }
    }
    events
});

fn fact() -> impl Strategy<Value = Fact> {
    prop_oneof![
        1 => Just(None),
        24 => (prop::sample::select(SEQUENCES), 0..KEYS.len()).prop_map(Some),
    ]
}

fn deliveries() -> impl Strategy<Value = Vec<Fact>> {
    prop::collection::vec(fact(), 0..=32)
}

fn decode(statement: &Statement) -> Fact {
    assert_eq!(statement.verifying_key(), OWNER.verifying_key());
    statement.update().map(|(n, key)| {
        let index = KEYS.iter().position(|k| k == key).unwrap();
        (n, index)
    })
}

fn history(input: &[Fact]) -> History {
    let mut h = History::new(*ID);
    let mut seen = BTreeSet::new();
    for f in input {
        assert_eq!(
            h.insert(EVENTS[f].statement().clone()).unwrap(),
            seen.insert(*f)
        );
    }
    h
}

// Evaluate §5.2 from the whole input, independently of Statement equality,
// hash order and the transitions in §5.3.
fn group(input: &[Fact]) -> BTreeMap<u64, BTreeSet<usize>> {
    let mut updates = BTreeMap::<_, BTreeSet<_>>::new();
    for &(n, key) in input.iter().flatten() {
        updates.entry(n).or_default().insert(key);
    }
    updates
}

fn check_status(actual: &Status, input: &[Fact]) {
    let (state, key) = if input.contains(&None) {
        (State::Revoked, None)
    } else {
        match group(input).last_key_value() {
            None => (State::Unknown, None),
            Some((&n, keys)) if keys.len() > 1 => (State::Conflicted(n), None),
            Some((&n, keys)) => (State::Active(n), Some(&KEYS[*keys.first().unwrap()])),
        }
    };
    assert_eq!(actual.identity(), *ID);
    assert_eq!(actual.state(), state);
    assert_eq!(actual.encryption_key(), key);
    assert_eq!(
        actual.accepts_verified_signature(OWNER.verifying_key()),
        matches!(state, State::Active(_) | State::Conflicted(_))
    );
    assert!(!actual.accepts_verified_signature(OTHER.verifying_key()));
}

#[test]
fn every_prefix_and_permutation_matches_the_set_model() {
    let orders = deliveries().prop_flat_map(|v| (Just(v.clone()), Just(v).prop_shuffle()));
    proptest!(proptest_config(256, file!()), |((input, shuffled) in orders)| {
        let mut status = Status::new(*ID);
        check_status(&status, &[]);
        for (i, f) in input.iter().enumerate() {
            let statement = EVENTS[f].statement();
            status.apply(statement).unwrap();
            check_status(&status, &input[..=i]);
            let before = status.clone();
            status.apply(statement).unwrap();
            assert_eq!(status, before);
        }
        let mut replay = Status::new(*ID);
        for f in shuffled {
            replay.apply(EVENTS[&f].statement()).unwrap();
        }
        assert_eq!(status, replay);
    });
}

#[test]
fn reconciliation_is_set_union() {
    proptest!(proptest_config(64, file!()), |(a in deliveries(), b in deliveries(), c in deliveries())| {
        let mut ab = history(&a);
        let mut resumed = ab.status();
        let mut ba = history(&b);
        ab.merge(&ba).unwrap();
        ba.merge(&history(&a)).unwrap();
        assert_eq!(ab, ba);
        ab.merge(&ba).unwrap();
        assert_eq!(ab, ba);
        for f in &b {
            resumed.apply(EVENTS[f].statement()).unwrap();
        }
        assert_eq!(resumed, ab.status());
        check_status(&resumed, &[a.as_slice(), &b].concat());

        let mut bc = history(&b);
        let mut a_bc = history(&a);
        let last = history(&c);
        ab.merge(&last).unwrap();
        bc.merge(&last).unwrap();
        a_bc.merge(&bc).unwrap();
        assert_eq!(ab, a_bc);
        let union = [a, b, c].concat();
        assert_eq!(ab, history(&union));
        check_status(&ab.status(), &union);
    });
}

#[test]
fn audit_reports_exact_differences_and_all_visible_conflicts() {
    proptest!(proptest_config(128, file!()), |(visible in deliveries(), expected in deliveries())| {
        let mut observed = History::new(*ID);
        for f in &visible {
            observed.verify_and_insert(EVENTS[f].as_bytes()).unwrap();
        }
        assert_eq!(observed, history(&visible));
        let intended = history(&expected);
        let audit = observed.audit(&intended).unwrap();
        check_status(&audit.observed_status, &visible);
        check_status(&audit.expected_status, &expected);
        let conflicts = group(&visible).into_iter()
            .filter_map(|(n, keys)| (keys.len() > 1).then_some(n)).collect();
        assert_eq!(audit.conflicts, conflicts);
        let visible = BTreeSet::from_iter(visible);
        let expected = BTreeSet::from_iter(expected);
        assert_eq!(audit.missing.into_iter().map(decode).collect::<BTreeSet<_>>(),
                   expected.difference(&visible).copied().collect());
        assert_eq!(audit.unexpected.into_iter().map(decode).collect::<BTreeSet<_>>(),
                   visible.difference(&expected).copied().collect());
    });
}

#[test]
fn rejected_events_leave_history_and_status_intact() {
    let foreign = [
        Event::revocation(&*OTHER).unwrap(),
        Event::update(&*OTHER, u64::MAX, &KEYS[0]).unwrap(),
    ];
    proptest!(proptest_config(64, file!()), |(
        input in deliveries(), f in fact(), position in any::<prop::sample::Index>(),
        bit in 0..8, warm in any::<bool>()
    )| {
        let mut h = history(&input);
        if warm && let Some(first) = input.first() {
            assert!(!h.verify_and_insert(EVENTS[first].as_bytes()).unwrap());
        }
        let mut status = h.status();
        let mut damaged = EVENTS[&f].as_bytes().to_vec();
        let index = position.index(damaged.len());
        damaged[index] ^= 1u8 << bit;
        assert!(verify(*ID, &damaged).is_err());
        assert!(h.verify_and_insert(&damaged).is_err());
        let mut other = History::new(Identity::from(OTHER.verifying_key()));
        for event in &foreign {
            let statement = event.statement();
            assert_eq!(status.apply(statement), Err(Error::IdentityMismatch));
            assert_eq!(h.insert(statement.clone()), Err(Error::IdentityMismatch));
            assert!(h.verify_and_insert(event.as_bytes()).is_err());
            other.insert(statement.clone()).unwrap();
        }
        assert_eq!(h.merge(&other), Err(Error::IdentityMismatch));
        assert!(h.audit(&other).is_err());
        assert_eq!(h, history(&input));
        check_status(&status, &input);
        assert_eq!(h.verify_and_insert(EVENTS[&f].as_bytes()).unwrap(), !input.contains(&f));
    });
}

#[test]
fn independently_signed_events_authenticate_the_same_statement() {
    proptest!(proptest_config(16, file!()), |(
        sequence in prop::option::of(any::<u64>()), seed in any::<[u8; 64]>()
    )| {
        let dk = DecapsulationKey1024::from_seed(&seed).unwrap();
        let sign = || match sequence {
            Some(n) => Event::update(&*OWNER, n, dk.encapsulation_key()).unwrap(),
            None => Event::revocation(&*OWNER).unwrap(),
        };
        let first = sign();
        let second = sign();
        assert!(first.as_bytes() != second.as_bytes());
        let statement = verify(*ID, first.as_bytes()).unwrap();
        assert_eq!(statement.update(), sequence.map(|n| (n, dk.encapsulation_key())));
        assert_eq!(&statement, second.statement());
        let mut h = History::new(*ID);
        assert!(h.verify_and_insert(first.as_bytes()).unwrap());
        assert!(!h.verify_and_insert(second.as_bytes()).unwrap());
        assert_eq!(h.statements().len(), 1);
        assert!(h.statements().contains(&statement));
    });
}
