use super::*;
use crate::layout::{
    L1_STRIDE, L2_STRIDE, L3_STRIDE, MIN_PADDED_RECIPIENTS, cert_offset, certs_at, certs_before,
    chunk_hdr_offset, chunk_record_offset, header_len, total_certs,
};
use proptest::prelude::*;

#[derive(Clone, Copy, Debug)]
enum Tamper {
    Digest(usize, u8),
    Signature(usize, u8),
    AuthPath(usize, u8),
    Address,
}

fn tamper_strategy() -> impl Strategy<Value = Tamper> {
    prop_oneof![
        (0usize..32, 1u8..=255).prop_map(|(i, m)| Tamper::Digest(i, m)),
        (0usize..WOTS_SIG_SIZE, 1u8..=255).prop_map(|(i, m)| Tamper::Signature(i, m)),
        (0usize..HT_AUTH_SIZE, 1u8..=255).prop_map(|(i, m)| Tamper::AuthPath(i, m)),
        Just(Tamper::Address),
    ]
}

#[test]
fn wots_nibble_encoding_preserves_checksum() {
    proptest!(
        crate::proptest_config(64, file!()),
        |(digest in any::<[u8; 32]>())| {
            let nibbles = encode_nibbles(&digest);
            assert!(nibbles.iter().all(|&n| n < 16));
            let csum: u16 = nibbles[..64].iter().map(|&n| u16::from(15 - n)).sum();
            assert_eq!(
                (u16::from(nibbles[64]) << 8)
                    | (u16::from(nibbles[65]) << 4)
                    | u16::from(nibbles[66]),
                csum
            );
        }
    );
}

#[test]
fn wots_subtree_proofs_verify_and_reject_tampering() {
    struct Fixture {
        tree_seed: [u8; 32],
        cm: [u8; 64],
        sub: Subtree,
        root: [u8; 32],
    }
    static FIXTURE: std::sync::LazyLock<Fixture> = std::sync::LazyLock::new(|| {
        let tree_seed = [0x42u8; 32];
        let cm = [0x24u8; 64];
        let sub = Subtree::build(&tree_seed, pub_seed_of(&cm), 3, 7);
        let root = sub.root();
        Fixture {
            tree_seed,
            cm,
            sub,
            root,
        }
    });
    let Fixture {
        tree_seed,
        cm,
        sub,
        root,
    } = &*FIXTURE;
    let pub_seed = pub_seed_of(cm);

    proptest!(
        crate::proptest_config(64, file!()),
        |(digest in any::<[u8; 32]>(), leaf in 0u8..64, tamper in tamper_strategy())| {
            let addr = WotsAddr::new(3, 7, leaf);
            let sig = wots_sign(tree_seed, pub_seed, addr, &digest);
            let path = sub.auth_path(leaf);
            assert!(verify_subtree_proof(cm, addr, &digest, &sig, &path, root));

            match tamper {
                Tamper::Digest(idx, mask) => {
                    let mut bad_digest = digest;
                    bad_digest[idx] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm,
                        addr,
                        &bad_digest,
                        &sig,
                        &path,
                        root
                    ));
                }
                Tamper::Signature(idx, mask) => {
                    let mut bad_sig = sig;
                    bad_sig[idx] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm, addr, &digest, &bad_sig, &path, root
                    ));
                }
                Tamper::AuthPath(idx, mask) => {
                    let mut bad_path = path;
                    bad_path[idx] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm, addr, &digest, &sig, &bad_path, root
                    ));
                }
                Tamper::Address => {
                    let other_leaf = leaf ^ 1;
                    assert!(!verify_subtree_proof(
                        cm,
                        WotsAddr::new(3, 7, other_leaf),
                        &digest,
                        &sig,
                        &path,
                        root
                    ));
                    assert!(!verify_subtree_proof(
                        cm,
                        WotsAddr::new(3, 8, leaf),
                        &digest,
                        &sig,
                        &path,
                        root
                    ));
                }
            }
        }
    );
}

#[test]
fn hypertree_certificate_counts_and_offsets_hold_across_range() {
    let j_gen = prop_oneof![
        prop::sample::select(
            &[
                0u64,
                1,
                63,
                64,
                65,
                4_095,
                4_096,
                4_097,
                262_143,
                262_144,
                262_145,
                (1 << 24) - 2,
            ][..],
        ),
        0u64..((1 << 24) - 1),
    ];
    proptest!(crate::proptest_config(64, file!()), |(j in j_gen)| {
        assert_eq!(certs_before(j) + certs_at(j), certs_before(j + 1));
        assert_eq!(certs_before(j + 1), total_certs(j + 2));
        let h = header_len(MIN_PADDED_RECIPIENTS).unwrap();
        let i = j + 1;
        let rec = chunk_record_offset(h, i);
        let hdr = chunk_hdr_offset(h, i);
        assert_eq!(hdr, rec + certs_at(j) * SUBTREE_CERT_SIZE as u64);
        let t1 = (j / L1_STRIDE) as u32;
        let t2 = (j / L2_STRIDE) as u32;
        let t3 = (j / L3_STRIDE) as u32;
        assert!(cert_offset(h, 1, t1) < cert_offset(h, 2, t2));
        assert!(cert_offset(h, 2, t2) < cert_offset(h, 3, t3));
        assert!(cert_offset(h, 3, t3) + SUBTREE_CERT_SIZE as u64 <= hdr);
    });
}
