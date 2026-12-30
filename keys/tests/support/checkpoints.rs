//! Public, independently signed fixtures for checkpoint and witness tests.
use std::sync::LazyLock;

use super::vector::Vector;
use actual_trash_keys::{
    VerifyingKey87,
    checkpoint::{CheckpointBody, Error, Signature, WitnessPolicy, WitnessedCheckpoint},
    tlog::leaf_hash,
    witness::{CosignRequest, Decision, Signing, WitnessState},
};

pub const VECTORS: Vector = Vector(include_str!("../../../vectors/checkpoints.txt"));

pub struct Fixtures {
    pub log: VerifyingKey87,
    pub keys: [VerifyingKey87; 3],
    pub checkpoint: Vec<u8>,
    pub last_signed: Vec<u8>,
    pub renewal: Vec<u8>,
    pub bodies: [CheckpointBody; 4],
    pub replies: [Vec<u8>; 4],
    requests: Vec<Vec<Vec<u8>>>,
}

pub static DATA: LazyLock<Fixtures> = LazyLock::new(|| {
    let log = VerifyingKey87::from_bytes(&VECTORS.bytes("log_vk"));
    let keys =
        std::array::from_fn(|i| VerifyingKey87::from_bytes(&VECTORS.bytes(&format!("w{i}_vk"))));
    let bodies: [CheckpointBody; 4] = std::array::from_fn(|i| {
        CheckpointBody::parse(&VECTORS.bytes_vec(&format!("body_{i}"))).unwrap()
    });
    let replies = std::array::from_fn(|i| VECTORS.bytes_vec(&format!("w0_{i}")));
    let requests = bodies
        .iter()
        .enumerate()
        .map(|(n, body)| {
            let sig: Signature = VECTORS.bytes(&format!("log_{n}"));
            let signed = body.signing_request(&log).unwrap().finish(&sig).unwrap();
            (0..=n)
                .map(|m| {
                    // In a tree of at most three leaves, all proof siblings are leaves.
                    let proof: Vec<_> = (m..n)
                        .filter(|_| m != 0)
                        .map(|i| leaf_hash(&(i as u64).to_be_bytes()))
                        .collect();
                    CosignRequest::new(m as u64, &proof, signed)
                        .unwrap()
                        .encode()
                })
                .collect()
        })
        .collect();
    Fixtures {
        log,
        keys,
        bodies,
        replies,
        requests,
        checkpoint: VECTORS.bytes_vec("checkpoint"),
        last_signed: VECTORS.bytes_vec("last_signed"),
        renewal: VECTORS.bytes_vec("renewal"),
    }
});

impl Fixtures {
    pub fn request(&self, old: usize, new: usize) -> &[u8] {
        &self.requests[new][old]
    }

    pub fn verify(&self, bytes: &[u8], trusted: usize, k: usize) -> Result<CheckpointBody, Error> {
        let policy = WitnessPolicy::new(&self.keys[..trusted], k, 0)?;
        Ok(WitnessedCheckpoint::parse(bytes)?
            .verify(&self.log, &policy, None)?
            .body())
    }
}

/// Build arbitrary permutations, repeats and altered signatures from the three
/// signed entries. The oracle tracks each trusted witness independently.
pub fn check_entries(policy: u8, entries: &[u8]) {
    let (trusted, k) = [(0, 0), (1, 1), (2, 2), (3, 2), (3, 3)][usize::from(policy) % 5];
    let mut bytes = DATA.checkpoint[..4763].to_vec();
    bytes.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    let mut seen = [false; 3];
    let mut valid = true;
    for &op in entries {
        let index = usize::from(op % 3);
        let start = 4765 + [1, 2, 0][index] * 4699;
        bytes.extend_from_slice(&DATA.checkpoint[start..start + 4699]);
        valid &= !seen[index];
        seen[index] = true;
        if op & 128 != 0 {
            *bytes.last_mut().unwrap() ^= 1;
            valid &= index >= trusted;
        }
    }
    valid &= seen[..trusted].iter().filter(|&&v| v).count() >= k;
    let result = DATA.verify(&bytes, trusted, k);
    assert_eq!(result.is_ok(), valid);
    if valid {
        assert_eq!(result.unwrap(), DATA.bodies[3]);
    }
}

/// Model durable size and the last signed reply independently. At size
/// three, the proof corruption bit selects a renewal at second 160 instead.
/// Returning to second 100 after a successful renewal tests clock rollback.
pub fn check_history(ops: &[u8]) {
    let data = &*DATA;
    let mut state = WitnessState::genesis(&data.log, &data.keys[0]);
    let mut durable = 0;
    let mut cached: Option<(usize, u64, &[u8])> = None;
    for &op in ops {
        let target = usize::from(op & 3);
        let old = if op & 4 != 0 { 0 } else { durable.min(target) };
        let mut bytes = data.request(old, target).to_vec();
        let corrupt = op & 8 != 0 && old != 0 && old < target;
        if corrupt {
            bytes[9] ^= 1;
        }
        let request = CosignRequest::parse(&bytes)
            .unwrap()
            .verify(&data.log)
            .unwrap();
        let (now, reply) = if old == 3 && op & 8 != 0 {
            (160u64, data.renewal.as_slice())
        } else {
            (100, data.replies[target].as_slice())
        };
        let decision = state.plan(request);
        if target < durable {
            assert_eq!(decision.err(), Some(Error::Rollback));
        } else if old != durable {
            assert_eq!(decision.err(), Some(Error::Stale(durable as u64)));
        } else if corrupt {
            assert_eq!(decision.err(), Some(Error::InvalidProof));
        } else if let Some((size, previous, expected)) = cached
            && size == target
            && now <= previous
        {
            let Decision::Current(current) = decision.unwrap() else {
                panic!()
            };
            let result = current.at(Some(now));
            if now < previous {
                assert_eq!(result.err(), Some(Error::ClockError));
            } else {
                let Signing::Cached(sig) = result.unwrap() else {
                    panic!("duplicate signed again")
                };
                assert_eq!(sig.as_bytes().as_slice(), expected);
            }
        } else {
            let sign = match decision.unwrap() {
                Decision::Advance(proposal) => {
                    assert!(target > durable);
                    let result = proposal.commit(|expected, next| {
                        assert_eq!(expected, &data.bodies[durable]);
                        assert_eq!(next, &data.bodies[target]);
                        op & 16 == 0
                    });
                    if op & 16 == 0 {
                        durable = target;
                        Some(result.unwrap())
                    } else {
                        assert_eq!(result.err(), Some(Error::CommitFailed));
                        None
                    }
                }
                Decision::Current(sign) => {
                    assert_eq!(target, durable);
                    Some(sign)
                }
            };
            if let Some(sign) = sign {
                let Signing::Request(sign) = sign.at(Some(now)).unwrap() else {
                    panic!()
                };
                assert_eq!(sign.message()[..8], now.to_be_bytes());
                assert_eq!(&sign.message()[8..], data.bodies[durable].as_bytes());
                // Drop the request before signing to simulate a crash after commit.
                if op & 32 == 0 {
                    let sig = reply[8..].try_into().unwrap();
                    let result = sign.finish(sig, |expected, response| {
                        assert_eq!(expected, &data.bodies[durable]);
                        assert_eq!(&response[4763..], reply);
                        op & 64 == 0
                    });
                    if op & 64 == 0 {
                        assert_eq!(result.unwrap().as_bytes().as_slice(), reply);
                        cached = Some((target, now, reply));
                    } else {
                        assert_eq!(result, Err(Error::CommitFailed));
                    }
                }
            }
        }
        assert_eq!(state.last_body(), data.bodies[durable]);
        assert_eq!(
            state.last_signed().map(|b| &b[4763..]),
            cached.map(|(_, _, reply)| reply)
        );
        if op & 128 != 0 {
            state = WitnessState::restore(
                &data.log,
                &data.keys[0],
                state.last_body(),
                state.last_signed().map(|b| b.as_slice()),
            )
            .unwrap();
        }
    }
}

/// Compare the closed form to every pair of permissible subsets over
/// six distinct pins. A and B can have different thresholds and faults.
pub fn check_overlap([a, b, ka, kb, fa, fb, bound]: [u8; 7]) {
    let keys: Vec<_> = (0..6u8)
        .map(|i| VerifyingKey87::from_bytes(&[i; VerifyingKey87::SIZE]))
        .collect();
    let policy = |mask: u8, choice: u8, faults: u8| {
        let n = (mask & 63).count_ones() as usize;
        let (k, f) = if n == 0 || choice == 0 {
            (0, 0)
        } else {
            let k = n - usize::from(choice) % n.div_ceil(2);
            (k, usize::from(faults) % (2 * k - n))
        };
        let pins = keys
            .iter()
            .enumerate()
            .filter_map(|(i, key)| (mask & (1 << i) != 0).then_some(key));
        (WitnessPolicy::new(pins, k, f).unwrap(), k)
    };
    let (left, ka) = policy(a, ka, fa);
    let (right, kb) = policy(b, kb, fb);
    let minimum = |x: usize, y: usize| {
        let sets = |mask: u8, size: usize| {
            (0..64u8).filter(move |s| s & !mask == 0 && s.count_ones() as usize == size)
        };
        sets(a, x)
            .flat_map(|l| sets(b, y).map(move |r| (l & r).count_ones() as usize))
            .min()
            .unwrap()
    };
    let got = left.overlap(&right);
    assert_eq!(got.quorums, minimum(ka, kb));
    let f = usize::from(bound % 7);
    assert_eq!(got.tolerates(f), minimum(ka, kb) > f);
    assert_eq!(right.overlap(&left).tolerates(f), got.tolerates(f));
}
