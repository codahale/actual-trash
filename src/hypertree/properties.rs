use super::*;
use crate::layout::{
    L1_STRIDE, L2_STRIDE, L3_STRIDE, cert_offset, certs_at, certs_before, chunk_hdr_offset,
    chunk_record_offset, total_certs,
};
use crate::short_cases::short_cases;
use bolero::{ValueGenerator, one_of, one_value_of, produce};

fn hypertree_inputs() -> impl ValueGenerator<Output = ([u8; 32], u8, u8, u8, u8, u64)> {
    let j_gen = one_of((
        one_value_of([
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
        ]),
        0u64..((1 << 24) - 1),
    ));
    (
        produce::<[u8; 32]>(),
        0u8..64,
        0u8..4,
        0u8..32,
        1u8..=255,
        j_gen,
    )
}

#[test]
fn short_inputs_cover_hypertree_cases() {
    let cases = short_cases::<4, _>((0u8..4, 0u8..64, 1u8..=255));
    for mode in 0u8..4 {
        assert!(
            cases.iter().any(|&(m, ..)| m == mode),
            "missing tamper mode {mode}"
        );
    }
}

#[test]
fn wots_and_hypertree_proofs_and_layout() {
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

    bolero::check!()
        .with_iterations(64)
        .with_generator(hypertree_inputs())
        .cloned()
        .for_each(|(digest, leaf, mode, byte_sel, mask, j)| {
            // 1. Base-16 checksum invariants.
            let nibbles = encode_nibbles(&digest);
            assert!(nibbles.iter().all(|&n| n < 16));
            let csum: u16 = nibbles[..64].iter().map(|&n| u16::from(15 - n)).sum();
            assert_eq!(
                (u16::from(nibbles[64]) << 8)
                    | (u16::from(nibbles[65]) << 4)
                    | u16::from(nibbles[66]),
                csum
            );

            // 2. WOTS+ and subtree auth path verification & tamper rejection.
            let addr = WotsAddr::new(3, 7, leaf);
            let sig = wots_sign(tree_seed, pub_seed, addr, &digest);
            let path = sub.auth_path(leaf);
            assert!(verify_subtree_proof(cm, addr, &digest, &sig, &path, root));

            match mode {
                0 => {
                    let mut bad_digest = digest;
                    bad_digest[usize::from(byte_sel)] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm,
                        addr,
                        &bad_digest,
                        &sig,
                        &path,
                        root
                    ));
                }
                1 => {
                    let mut bad_sig = sig;
                    let idx = (usize::from(byte_sel) * 67) % WOTS_SIG_SIZE;
                    bad_sig[idx] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm, addr, &digest, &bad_sig, &path, root
                    ));
                }
                2 => {
                    let mut bad_path = path;
                    let idx = (usize::from(byte_sel) * 5) % HT_AUTH_SIZE;
                    bad_path[idx] ^= mask;
                    assert!(!verify_subtree_proof(
                        cm, addr, &digest, &sig, &bad_path, root
                    ));
                }
                _ => {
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

            // 3. Certificate count and offset identities across the full 2^24 hypertree range.
            assert_eq!(certs_before(j) + certs_at(j), certs_before(j + 1));
            assert_eq!(certs_before(j + 1), total_certs(j + 2));
            let h = 32_247u64;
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
