use super::{
    proptest_config,
    support::certificates::{DATA, LOG, pins},
};
use actual_trash_keys::{
    VerifyingKey87,
    certificate::{Body, CosignResponse, Error, Pins, Signature},
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn threshold_model(n in 0usize..=17, k in 0usize..=18, f in 0usize..=17, mask in any::<[u8; 3]>()) {
        let keys = Vec::from_fn(n, |i| VerifyingKey87::from_bytes(&[i as u8; 2592]));
        let policy = Pins::new(&LOG, &keys, k, f);
        let valid = k <= n && f < k && 2 * k > n + f;
        prop_assert_eq!(policy.is_ok(), valid);
        if let Ok(policy) = policy {
            prop_assert_eq!(policy.threshold(), k);
            prop_assert_eq!(policy.faults(), f);
            let bytes = &mask[..n.div_ceil(8)];
            let bits = |i| bytes[i / 8] & (0x80u8 >> (i % 8)) != 0;
            let valid = !(n..8 * bytes.len()).any(bits);
            let count = (0..n).filter(|&i| bits(i)).count();
            prop_assert_eq!(policy.signer_count(bytes).ok(), valid.then_some(count));
        }
    }

    #[test]
    fn signer_subsets(mask in 0u8..16, now in 0u64..=800) {
        let pins = pins();
        let wire = DATA.bytes_vec("all_12");
        let cert = pins.verify(&wire).unwrap();
        let mut replies = cert.replies().clone();
        for (i, id) in pins.witnesses().keys().enumerate() {
            if mask & (1 << i) == 0 {
                replies.remove(id);
            }
        }
        let result = pins.assemble(cert.body(), cert.signature(), &replies);
        if mask.count_ones() < 3 {
            prop_assert_eq!(result, Err(Error::InsufficientWitnesses));
        } else {
            let bytes = result.unwrap();
            let verified = pins.verify(&bytes).unwrap();
            prop_assert_eq!(verified.replies(), &replies);
            let mut eligible = replies.values().map(|r| r.timestamp())
                .filter(|&t| t <= now && now - t <= 300).collect::<Vec<_>>();
            eligible.sort_unstable_by(|a, b| b.cmp(a));
            prop_assert_eq!(verified.observed_at(now), eligible.get(2).copied());
        }
    }

    #[test]
    fn changed_signatures(position in any::<usize>(), bit in 0..8u8) {
        let pins = pins();
        let mut bytes = DATA.bytes_vec("all_12");
        let start = Body::PREFIX;
        let index = start + position % size_of::<Signature>();
        bytes[index] ^= 1 << bit;
        prop_assert_eq!(pins.verify(&bytes).unwrap_err(), Error::InvalidLogSignature);
        bytes[index] ^= 1 << bit;
        let index = start + size_of::<Signature>() + 1 + position % (4 * CosignResponse::SIZE);
        bytes[index] ^= 1 << bit;
        prop_assert_eq!(pins.verify(&bytes).unwrap_err(), Error::InvalidWitnessSignature);
    }
}
