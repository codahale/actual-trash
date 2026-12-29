//! Shared properties for local operator files and deployment choices.
use crate::key_events::vector::Vector;
use actual_trash_keys::{Identity, VerifyingKey87, checkpoint::WitnessPolicy};
use actual_trash_server::provision::{signing_key, verifying_key};
use std::{collections::BTreeSet, sync::LazyLock};

pub const FIXTURE: Vector = Vector(include_str!("../../../vectors/provisioning.txt"));

static PIN: LazyLock<VerifyingKey87> =
    LazyLock::new(|| VerifyingKey87::from_bytes(&FIXTURE.bytes("vk")));
static SEED: LazyLock<[u8; 32]> = LazyLock::new(|| FIXTURE.bytes("seed"));

// The mode selects an arbitrary key file or a mutation of a valid pin.
pub fn check_files(mode: u8, data: &[u8]) {
    match mode % 3 {
        0 => {
            let mut input = data;
            let key = verifying_key(&mut input);
            assert_eq!(key.is_ok(), data.len() == VerifyingKey87::SIZE);
            assert!(data.len() - input.len() <= VerifyingKey87::SIZE + 1);
            if let Ok(key) = key {
                assert_eq!(key.as_bytes(), data);
            }
        }
        1 => {
            let mut input = data;
            let key = signing_key(&mut input, None);
            assert_eq!(key.is_ok(), data.len() == 32);
            assert!(data.len() - input.len() <= 33);
            if let Ok(key) = key {
                assert!(signing_key(data, Some(key.verifying_key())).is_ok());
            }
        }
        _ => {
            let mut bytes = *PIN.as_bytes();
            if let [lo, hi, mask, ..] = data {
                let index = usize::from(u16::from_le_bytes([*lo, *hi])) % bytes.len();
                bytes[index] ^= mask;
            }
            let pin = verifying_key(bytes.as_slice()).unwrap();
            let result = signing_key(SEED.as_slice(), Some(&pin));
            assert_eq!(result.is_ok(), bytes == *PIN.as_bytes());
            if let Ok(key) = result {
                assert_eq!(
                    Identity::from(key.verifying_key()).as_bytes(),
                    &FIXTURE.bytes::<64>("fingerprint")
                );
            }
        }
    }
}

// Zero denotes the log. Equal labels denote equal keys, independent of order.
pub fn check_deployment(threshold: u8, faults: u8, labels: &[u8]) {
    let k = usize::from(threshold);
    let f = usize::from(faults);
    let n = labels.len();
    let distinct = labels.iter().copied().collect::<BTreeSet<_>>();
    let valid = distinct.len() == n
        && !distinct.contains(&0)
        && ((k == 0 && f == 0) || (k <= n && 2 * k > n + f));
    let key = |label| VerifyingKey87::from_bytes(&[label; VerifyingKey87::SIZE]);
    let witnesses: Vec<_> = labels.iter().copied().map(key).collect();
    let deployment = WitnessPolicy::new(&witnesses, k, f).and_then(|policy| {
        policy.check_log(&key(0))?;
        Ok(policy)
    });
    assert_eq!(deployment.is_ok(), valid);
    if let Ok(policy) = deployment {
        assert_eq!(policy.witness_ids().count(), n);
        assert_eq!(
            policy.required_responses(),
            if k == 0 { 0 } else { n + f + 1 - k }
        );
    }
}
