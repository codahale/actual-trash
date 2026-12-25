//! Ephemeral WOTS+ (`n = 32`, `w = 16`, `len = 67`) and 4-layer lazy hypertree (§5.3).
use std::sync::Arc;

use rayon::prelude::*;
use verified_garbage::{aead::aes_gcm::AesGcm, hashes::sha512::Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Error, boxed,
    dem::Dem,
    header::{open_gcm, seal_gcm},
    layout::{L3_STRIDE, LAYER_STRIDES, SUBTREE_CERT_SIZE, certs_at},
};

pub(crate) const HT_H: usize = 6;
pub(crate) const HT_BRANCH: usize = 1 << HT_H;
pub(crate) const WOTS_N: usize = 32;
pub(crate) const WOTS_LEN: usize = 67;
pub(crate) const WOTS_SIG_SIZE: usize = WOTS_LEN * WOTS_N;
pub(crate) const HT_AUTH_SIZE: usize = HT_H * WOTS_N;
pub(crate) const SUBTREE_CERT_PLAIN: usize = WOTS_N + WOTS_SIG_SIZE + HT_AUTH_SIZE;
const TRAILER_LAYER: u8 = 0xFF;

const LEVEL_OFFSET: [usize; HT_H + 1] = [0, 64, 96, 112, 120, 124, 126];
const TREE_NODES: usize = 127;

const WOTS_SK_LABEL: &[u8] = b"actual-trash-v1 hash:wots:sk";
const WOTS_F_LABEL: &[u8] = b"actual-trash-v1 hash:wots:f";
const WOTS_PK_LABEL: &[u8] = b"actual-trash-v1 hash:wots:pk";
const HT_NODE_LABEL: &[u8] = b"actual-trash-v1 hash:ht:node";

const _: () = assert!(WOTS_SIG_SIZE == 2_144);
const _: () = assert!(HT_AUTH_SIZE == 192);
const _: () = assert!(SUBTREE_CERT_PLAIN == 2_368);
const _: () = assert!(SUBTREE_CERT_PLAIN + AesGcm::TAG_SIZE == SUBTREE_CERT_SIZE);
const _: () = assert!(WOTS_SK_LABEL.len() + 32 + 32 + 1 + 4 + 1 + 1 == 99);
const _: () = assert!(WOTS_F_LABEL.len() + 32 + 1 + 4 + 1 + 1 + 1 + 32 == 99);

#[inline]
pub(crate) fn truncate_sha512(digest: [u8; 64]) -> [u8; WOTS_N] {
    digest[..WOTS_N].try_into().unwrap()
}

#[inline]
fn sha512_256t(data: &[u8]) -> [u8; WOTS_N] {
    truncate_sha512(Sha512::digest(data))
}

#[inline]
pub(crate) fn pub_seed_of(cm: &[u8; 64]) -> &[u8; WOTS_N] {
    cm[..WOTS_N].try_into().unwrap()
}

/// Domain-separating WOTS+ address `(layer, tree, leaf)` (§5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WotsAddr {
    pub(crate) layer: u8,
    pub(crate) tree: u32,
    pub(crate) leaf: u8,
}

impl WotsAddr {
    pub(crate) const fn new(layer: u8, tree: u32, leaf: u8) -> Self {
        Self { layer, tree, leaf }
    }

    pub(crate) const fn chunk(i: u64) -> Self {
        let j = i - 1;
        Self {
            layer: 3,
            tree: (j / L3_STRIDE) as u32,
            leaf: (j % L3_STRIDE) as u8,
        }
    }

    pub(crate) const fn cert_parent(layer: u8, tree: u32) -> Self {
        Self {
            layer: layer - 1,
            tree: tree / HT_BRANCH as u32,
            leaf: (tree % HT_BRANCH as u32) as u8,
        }
    }

    pub(crate) const fn trailer() -> Self {
        Self {
            layer: TRAILER_LAYER,
            tree: 0,
            leaf: 0,
        }
    }
}

struct WotsSkBuf(Zeroizing<[u8; 99]>);

impl WotsSkBuf {
    const CHAIN_IDX: usize = WOTS_SK_LABEL.len() + WOTS_N + WOTS_N + 1 + 4 + 1;

    fn new(tree_seed: &[u8; WOTS_N], pub_seed: &[u8; WOTS_N], addr: WotsAddr) -> Self {
        let mut buf = Zeroizing::new([0u8; 99]);
        let mut off = 0;
        buf[off..off + WOTS_SK_LABEL.len()].copy_from_slice(WOTS_SK_LABEL);
        off += WOTS_SK_LABEL.len();
        buf[off..off + WOTS_N].copy_from_slice(pub_seed);
        off += WOTS_N;
        buf[off..off + WOTS_N].copy_from_slice(tree_seed);
        off += WOTS_N;
        buf[off] = addr.layer;
        off += 1;
        buf[off..off + 4].copy_from_slice(&addr.tree.to_be_bytes());
        off += 4;
        buf[off] = addr.leaf;
        Self(buf)
    }

    #[inline]
    fn eval(&mut self, chain: u8) -> Zeroizing<[u8; WOTS_N]> {
        self.0[Self::CHAIN_IDX] = chain;
        Zeroizing::new(sha512_256t(&*self.0))
    }
}

struct WotsChainBuf([u8; 99]);

impl WotsChainBuf {
    const CHAIN_IDX: usize = WOTS_F_LABEL.len() + WOTS_N + 1 + 4 + 1;
    const STEP_IDX: usize = Self::CHAIN_IDX + 1;
    const VAL_IDX: usize = Self::STEP_IDX + 1;

    fn new(pub_seed: &[u8; WOTS_N], addr: WotsAddr) -> Self {
        let mut buf = [0u8; 99];
        let mut off = 0;
        buf[off..off + WOTS_F_LABEL.len()].copy_from_slice(WOTS_F_LABEL);
        off += WOTS_F_LABEL.len();
        buf[off..off + WOTS_N].copy_from_slice(pub_seed);
        off += WOTS_N;
        buf[off] = addr.layer;
        off += 1;
        buf[off..off + 4].copy_from_slice(&addr.tree.to_be_bytes());
        off += 4;
        buf[off] = addr.leaf;
        Self(buf)
    }

    #[inline]
    fn step(&mut self, chain: u8, start_val: [u8; WOTS_N], start: u8, steps: u8) -> [u8; WOTS_N] {
        self.0[Self::CHAIN_IDX] = chain;
        let mut y = start_val;
        for r in 0..steps {
            self.0[Self::STEP_IDX] = start + r;
            self.0[Self::VAL_IDX..].copy_from_slice(&y);
            y = sha512_256t(&self.0);
        }
        y
    }
}

struct SecretWotsChainBuf(WotsChainBuf);

impl SecretWotsChainBuf {
    fn new(pub_seed: &[u8; WOTS_N], addr: WotsAddr) -> Self {
        Self(WotsChainBuf::new(pub_seed, addr))
    }

    #[inline]
    fn step(&mut self, chain: u8, mut y: Zeroizing<[u8; WOTS_N]>, steps: u8) -> [u8; WOTS_N] {
        self.0.0[WotsChainBuf::CHAIN_IDX] = chain;
        for r in 0..steps {
            self.0.0[WotsChainBuf::STEP_IDX] = r;
            self.0.0[WotsChainBuf::VAL_IDX..].copy_from_slice(&*y);
            *y = sha512_256t(&self.0.0);
        }
        *y
    }
}

impl Drop for SecretWotsChainBuf {
    fn drop(&mut self) {
        self.0.0[WotsChainBuf::VAL_IDX..].zeroize();
    }
}

const _: () = assert!(WotsSkBuf::CHAIN_IDX + 1 == 99);
const _: () = assert!(WotsChainBuf::VAL_IDX + WOTS_N == 99);

fn compress_wots_pk(
    pub_seed: &[u8; WOTS_N],
    addr: WotsAddr,
    tips: &[[u8; WOTS_N]; WOTS_LEN],
) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(WOTS_PK_LABEL);
    h.update(pub_seed);
    h.update(&[addr.layer]);
    h.update(&addr.tree.to_be_bytes());
    h.update(&[addr.leaf]);
    h.update(tips.as_flattened());
    truncate_sha512(h.finalize())
}

pub(crate) fn encode_nibbles(msg: &[u8; WOTS_N]) -> [u8; WOTS_LEN] {
    let mut out = [0u8; WOTS_LEN];
    let mut csum = 0u16;
    for (k, &byte) in msg.iter().enumerate() {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out[2 * k] = hi;
        out[2 * k + 1] = lo;
        csum += u16::from(15 - hi) + u16::from(15 - lo);
    }
    out[64] = ((csum >> 8) & 0x0f) as u8;
    out[65] = ((csum >> 4) & 0x0f) as u8;
    out[66] = (csum & 0x0f) as u8;
    out
}

pub(crate) fn wots_pk(
    tree_seed: &[u8; WOTS_N],
    pub_seed: &[u8; WOTS_N],
    addr: WotsAddr,
) -> [u8; WOTS_N] {
    let mut sk = WotsSkBuf::new(tree_seed, pub_seed, addr);
    let mut chain = SecretWotsChainBuf::new(pub_seed, addr);
    let mut tips = [[0u8; WOTS_N]; WOTS_LEN];
    for (c, tip) in tips.iter_mut().enumerate() {
        let sk_c = sk.eval(c as u8);
        *tip = chain.step(c as u8, sk_c, 15);
    }
    compress_wots_pk(pub_seed, addr, &tips)
}

pub(crate) fn wots_sign_into(
    tree_seed: &[u8; WOTS_N],
    pub_seed: &[u8; WOTS_N],
    addr: WotsAddr,
    msg: &[u8; WOTS_N],
    out: &mut [u8; WOTS_SIG_SIZE],
) {
    let nibbles = encode_nibbles(msg);
    let mut sk = WotsSkBuf::new(tree_seed, pub_seed, addr);
    let mut chain = SecretWotsChainBuf::new(pub_seed, addr);
    let (slots, _) = out.as_chunks_mut::<WOTS_N>();
    for (c, (&steps, slot)) in nibbles.iter().zip(slots).enumerate() {
        let sk_c = sk.eval(c as u8);
        *slot = chain.step(c as u8, sk_c, steps);
    }
}

#[cfg(test)]
pub(crate) fn wots_sign(
    tree_seed: &[u8; WOTS_N],
    pub_seed: &[u8; WOTS_N],
    addr: WotsAddr,
    msg: &[u8; WOTS_N],
) -> [u8; WOTS_SIG_SIZE] {
    let mut out = [0u8; WOTS_SIG_SIZE];
    wots_sign_into(tree_seed, pub_seed, addr, msg, &mut out);
    out
}

fn wots_recover_pk(
    pub_seed: &[u8; WOTS_N],
    addr: WotsAddr,
    msg: &[u8; WOTS_N],
    sig: &[u8; WOTS_SIG_SIZE],
) -> [u8; WOTS_N] {
    let nibbles = encode_nibbles(msg);
    let mut chain = WotsChainBuf::new(pub_seed, addr);
    let (sig_chunks, _) = sig.as_chunks::<WOTS_N>();
    let mut tips = [[0u8; WOTS_N]; WOTS_LEN];
    for (c, ((&start, sig_c), tip)) in nibbles.iter().zip(sig_chunks).zip(&mut tips).enumerate() {
        *tip = chain.step(c as u8, *sig_c, start, 15 - start);
    }
    compress_wots_pk(pub_seed, addr, &tips)
}

pub(crate) fn verify_standalone(
    cm: &[u8; 64],
    addr: WotsAddr,
    msg: &[u8; WOTS_N],
    sig: &[u8; WOTS_SIG_SIZE],
    expected_pk: &[u8; WOTS_N],
) -> bool {
    let recovered = wots_recover_pk(pub_seed_of(cm), addr, msg, sig);
    recovered == *expected_pk
}

fn ht_node(
    pub_seed: &[u8; WOTS_N],
    layer: u8,
    tree: u32,
    height: u8,
    pos: u8,
    left: &[u8; WOTS_N],
    right: &[u8; WOTS_N],
) -> [u8; WOTS_N] {
    let mut h = Sha512::default();
    h.update(HT_NODE_LABEL);
    h.update(pub_seed);
    h.update(&[layer]);
    h.update(&tree.to_be_bytes());
    h.update(&[height, pos]);
    h.update(left);
    h.update(right);
    truncate_sha512(h.finalize())
}

/// Complete 64-leaf Merkle subtree storing all 127 nodes for O(1) root and auth-path queries.
pub(crate) struct Subtree {
    nodes: Box<[[u8; WOTS_N]; TREE_NODES]>,
}

impl Subtree {
    pub(crate) fn build(
        tree_seed: &[u8; WOTS_N],
        pub_seed: &[u8; WOTS_N],
        layer: u8,
        tree: u32,
    ) -> Self {
        let mut nodes = boxed::zeroed_chunks::<WOTS_N, TREE_NODES>();
        if rayon::current_num_threads() > 1 {
            nodes[..HT_BRANCH]
                .par_iter_mut()
                .enumerate()
                .for_each(|(leaf, slot)| {
                    *slot = wots_pk(tree_seed, pub_seed, WotsAddr::new(layer, tree, leaf as u8));
                });
        } else {
            for (leaf, slot) in nodes[..HT_BRANCH].iter_mut().enumerate() {
                *slot = wots_pk(tree_seed, pub_seed, WotsAddr::new(layer, tree, leaf as u8));
            }
        }
        for height in 1..=HT_H {
            let prev_off = LEVEL_OFFSET[height - 1];
            let cur_off = LEVEL_OFFSET[height];
            let count = HT_BRANCH >> height;
            for pos in 0..count {
                let left = nodes[prev_off + 2 * pos];
                let right = nodes[prev_off + 2 * pos + 1];
                nodes[cur_off + pos] = ht_node(
                    pub_seed,
                    layer,
                    tree,
                    height as u8,
                    pos as u8,
                    &left,
                    &right,
                );
            }
        }
        Self { nodes }
    }

    pub(crate) fn root(&self) -> [u8; WOTS_N] {
        self.nodes[LEVEL_OFFSET[HT_H]]
    }

    pub(crate) fn auth_path(&self, leaf: u8) -> [u8; HT_AUTH_SIZE] {
        let mut out = [0u8; HT_AUTH_SIZE];
        let leaf = usize::from(leaf);
        for r in 0..HT_H {
            let sib = &self.nodes[LEVEL_OFFSET[r] + ((leaf >> r) ^ 1)];
            out[r * WOTS_N..(r + 1) * WOTS_N].copy_from_slice(sib);
        }
        out
    }
}

pub(crate) fn verify_subtree_proof(
    cm: &[u8; 64],
    addr: WotsAddr,
    msg: &[u8; WOTS_N],
    sig: &[u8; WOTS_SIG_SIZE],
    auth_path: &[u8; HT_AUTH_SIZE],
    expected_root: &[u8; WOTS_N],
) -> bool {
    let pub_seed = pub_seed_of(cm);
    let mut acc = wots_recover_pk(pub_seed, addr, msg, sig);
    let (siblings, _) = auth_path.as_chunks::<WOTS_N>();
    for (r, sib) in siblings.iter().enumerate() {
        let pos = addr.leaf >> (r + 1);
        acc = if (addr.leaf >> r) & 1 == 0 {
            ht_node(
                pub_seed,
                addr.layer,
                addr.tree,
                (r + 1) as u8,
                pos,
                &acc,
                sib,
            )
        } else {
            ht_node(
                pub_seed,
                addr.layer,
                addr.tree,
                (r + 1) as u8,
                pos,
                sib,
                &acc,
            )
        };
    }
    acc == *expected_root
}

fn cert_aad(cm: &[u8; 64], layer: u8, tree: u32) -> [u8; 69] {
    let mut aad = [0u8; 69];
    aad[..64].copy_from_slice(cm);
    aad[64] = layer;
    aad[65..69].copy_from_slice(&tree.to_be_bytes());
    aad
}

fn seal_subtree_cert_into(
    dem: &Dem,
    cm: &[u8; 64],
    target: (u8, u32),
    child_root: &[u8; WOTS_N],
    sign_wots: impl FnOnce(&mut [u8; WOTS_SIG_SIZE]),
    auth_path: &[u8; HT_AUTH_SIZE],
    bytes: &mut [u8; SUBTREE_CERT_SIZE],
) {
    let (layer, tree) = target;
    let key = dem.subtree_cert_key(layer, tree);
    bytes[..WOTS_N].copy_from_slice(child_root);
    sign_wots(
        (&mut bytes[WOTS_N..WOTS_N + WOTS_SIG_SIZE])
            .try_into()
            .unwrap(),
    );
    bytes[WOTS_N + WOTS_SIG_SIZE..SUBTREE_CERT_PLAIN].copy_from_slice(auth_path);
    seal_gcm(&key, &cert_aad(cm, layer, tree), bytes);
}

#[cfg(test)]
pub(crate) fn seal_subtree_cert(
    dem: &Dem,
    cm: &[u8; 64],
    layer: u8,
    tree: u32,
    child_root: &[u8; WOTS_N],
    wots_sig: &[u8; WOTS_SIG_SIZE],
    auth_path: &[u8; HT_AUTH_SIZE],
) -> Box<[u8; SUBTREE_CERT_SIZE]> {
    let mut bytes = boxed::zeroed::<SUBTREE_CERT_SIZE>();
    seal_subtree_cert_into(
        dem,
        cm,
        (layer, tree),
        child_root,
        |slot| slot.copy_from_slice(wots_sig),
        auth_path,
        &mut bytes,
    );
    bytes
}

pub(crate) fn open_and_verify_subtree_cert(
    dem: &Dem,
    cm: &[u8; 64],
    layer: u8,
    tree: u32,
    expected_parent_root: &[u8; WOTS_N],
    bytes: &mut [u8; SUBTREE_CERT_SIZE],
) -> Result<[u8; WOTS_N], Error> {
    debug_assert!((1..=3).contains(&layer));
    let key = dem.subtree_cert_key(layer, tree);
    let plain = open_gcm(&key, &cert_aad(cm, layer, tree), bytes)?;
    let root: &[u8; WOTS_N] = plain[..WOTS_N].try_into().unwrap();
    let sig: &[u8; WOTS_SIG_SIZE] = plain[WOTS_N..WOTS_N + WOTS_SIG_SIZE].try_into().unwrap();
    let path: &[u8; HT_AUTH_SIZE] = plain[WOTS_N + WOTS_SIG_SIZE..].try_into().unwrap();
    if !verify_subtree_proof(
        cm,
        WotsAddr::cert_parent(layer, tree),
        root,
        sig,
        path,
        expected_parent_root,
    ) {
        return Err(Error::InvalidMessage);
    }
    Ok(*root)
}

/// Lazy single-pass 4-layer ephemeral hypertree signer for multi-chunk encryption (§5.3).
pub(crate) struct HypertreeSigner {
    tree_seed: Zeroizing<[u8; WOTS_N]>,
    pub_seed: [u8; WOTS_N],
    active: [Option<(u32, Arc<Subtree>)>; 4],
}

impl HypertreeSigner {
    pub(crate) fn generate(cm: &[u8; 64]) -> Result<(Self, [u8; WOTS_N], [u8; WOTS_N]), Error> {
        let mut tree_seed = Zeroizing::new([0u8; WOTS_N]);
        getrandom::fill(&mut *tree_seed).map_err(|_| Error::Randomness)?;
        Ok(Self::from_seed(tree_seed, cm))
    }

    pub(crate) fn from_seed(
        tree_seed: Zeroizing<[u8; WOTS_N]>,
        cm: &[u8; 64],
    ) -> (Self, [u8; WOTS_N], [u8; WOTS_N]) {
        let pub_seed = *pub_seed_of(cm);
        let root_tree = Arc::new(Subtree::build(&tree_seed, &pub_seed, 0, 0));
        let ht_root = root_tree.root();
        let trailer_pk = wots_pk(&tree_seed, &pub_seed, WotsAddr::trailer());
        let signer = Self {
            tree_seed,
            pub_seed,
            active: [Some((0, root_tree)), None, None, None],
        };
        (signer, ht_root, trailer_pk)
    }

    /// Lazily build any boundary subtrees triggered at chunk leaf index `j = i - 1`,
    /// sealing their certificates in top-down order (`ℓ = 1, 2, 3`), and return the
    /// active layer-3 subtree for signing chunk `i`.
    pub(crate) fn prepare_chunk(
        &mut self,
        j: u64,
        dem: &Dem,
        cm: &[u8; 64],
    ) -> (Vec<[u8; SUBTREE_CERT_SIZE]>, Arc<Subtree>) {
        let count = certs_at(j) as usize;
        let mut certs = vec![[0u8; SUBTREE_CERT_SIZE]; count];
        let mut next = 0;
        for (layer, stride) in LAYER_STRIDES {
            if j.is_multiple_of(stride) {
                let t_l = (j / stride) as u32;
                let child = Arc::new(Subtree::build(&self.tree_seed, &self.pub_seed, layer, t_l));
                let child_root = child.root();
                let parent_addr = WotsAddr::cert_parent(layer, t_l);
                let (parent_tree_idx, parent_tree) = self.active[usize::from(parent_addr.layer)]
                    .as_ref()
                    .unwrap();
                debug_assert_eq!(*parent_tree_idx, parent_addr.tree);
                let path = parent_tree.auth_path(parent_addr.leaf);
                seal_subtree_cert_into(
                    dem,
                    cm,
                    (layer, t_l),
                    &child_root,
                    |sig_slot| {
                        wots_sign_into(
                            &self.tree_seed,
                            &self.pub_seed,
                            parent_addr,
                            &child_root,
                            sig_slot,
                        );
                    },
                    &path,
                    &mut certs[next],
                );
                next += 1;
                self.active[usize::from(layer)] = Some((t_l, child));
            }
        }
        debug_assert_eq!(next, count);
        let t_3 = (j / L3_STRIDE) as u32;
        let (cur_t3, sub3) = self.active[3].as_ref().unwrap();
        debug_assert_eq!(*cur_t3, t_3);
        (certs, Arc::clone(sub3))
    }

    pub(crate) fn tree_seed(&self) -> &[u8; WOTS_N] {
        &self.tree_seed
    }

    pub(crate) fn sign_trailer_into(&self, d_end: &[u8; WOTS_N], out: &mut [u8; WOTS_SIG_SIZE]) {
        wots_sign_into(
            &self.tree_seed,
            &self.pub_seed,
            WotsAddr::trailer(),
            d_end,
            out,
        );
    }

    #[cfg(test)]
    pub(crate) fn sign_trailer(&self, d_end: &[u8; WOTS_N]) -> [u8; WOTS_SIG_SIZE] {
        let mut out = [0u8; WOTS_SIG_SIZE];
        self.sign_trailer_into(d_end, &mut out);
        out
    }
}

#[cfg(test)]
#[path = "hypertree/properties.rs"]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::HYPERTREE;

    #[test]
    fn reference_hypertree_vectors() {
        let tree_seed = HYPERTREE.bytes("tree_seed");
        let cm = HYPERTREE.bytes("cm");
        let pub_seed = pub_seed_of(&cm);
        let dem = Dem::new(&HYPERTREE.bytes("k"));

        let d_zero = HYPERTREE.bytes("digest_zero");
        let d_ff = HYPERTREE.bytes("digest_ff");
        let d_seq = HYPERTREE.bytes("digest_seq");
        assert_eq!(encode_nibbles(&d_zero), HYPERTREE.bytes("nibbles_zero"));
        assert_eq!(encode_nibbles(&d_ff), HYPERTREE.bytes("nibbles_ff"));
        assert_eq!(encode_nibbles(&d_seq), HYPERTREE.bytes("nibbles_seq"));

        let origin = WotsAddr::new(0, 0, 0);
        let sk0 = WotsSkBuf::new(&tree_seed, pub_seed, origin).eval(0);
        assert_eq!(*sk0, HYPERTREE.bytes("prf_sk_0_0_0_0"));
        assert_eq!(
            WotsChainBuf::new(pub_seed, origin).step(0, *sk0, 0, 1),
            HYPERTREE.bytes("f_0_0_0_0_0")
        );
        assert_eq!(
            wots_pk(&tree_seed, pub_seed, origin),
            HYPERTREE.bytes("wots_pk_0_0_0")
        );

        let (mut signer, ht_root, trailer_pk) =
            HypertreeSigner::from_seed(Zeroizing::new(tree_seed), &cm);
        assert_eq!(ht_root, HYPERTREE.bytes("ht_root"));
        assert_eq!(trailer_pk, HYPERTREE.bytes("trailer_pk"));

        let trailer_sig = signer.sign_trailer(&d_seq);
        assert_eq!(trailer_sig, HYPERTREE.bytes("trailer_sig"));
        assert!(verify_standalone(
            &cm,
            WotsAddr::trailer(),
            &d_seq,
            &trailer_sig,
            &trailer_pk
        ));

        let (certs_0, sub_3_0) = signer.prepare_chunk(0, &dem, &cm);
        assert_eq!(certs_0.len(), 3);
        assert_eq!(certs_0[0], HYPERTREE.bytes("cert_1_0"));
        assert_eq!(certs_0[1], HYPERTREE.bytes("cert_2_0"));
        assert_eq!(certs_0[2], HYPERTREE.bytes("cert_3_0"));

        let mut c1 = certs_0[0];
        let r1 = open_and_verify_subtree_cert(&dem, &cm, 1, 0, &ht_root, &mut c1).unwrap();
        assert_eq!(r1, HYPERTREE.bytes("root_1_0"));
        let mut c2 = certs_0[1];
        let r2 = open_and_verify_subtree_cert(&dem, &cm, 2, 0, &r1, &mut c2).unwrap();
        assert_eq!(r2, HYPERTREE.bytes("root_2_0"));
        let mut c3 = certs_0[2];
        let r3 = open_and_verify_subtree_cert(&dem, &cm, 3, 0, &r2, &mut c3).unwrap();
        assert_eq!(r3, HYPERTREE.bytes("root_3_0"));
        assert_eq!(sub_3_0.root(), r3);

        let addr_3_0_0 = WotsAddr::new(3, 0, 0);
        let sig_zero = wots_sign(&tree_seed, pub_seed, addr_3_0_0, &d_zero);
        let path_3_0_0 = sub_3_0.auth_path(0);
        assert_eq!(sig_zero, HYPERTREE.bytes("wots_sig_zero"));
        assert_eq!(path_3_0_0, HYPERTREE.bytes("auth_path_3_0_0"));
        assert!(verify_subtree_proof(
            &cm,
            addr_3_0_0,
            &d_zero,
            &sig_zero,
            &path_3_0_0,
            &r3
        ));

        let addr_3_0_63 = WotsAddr::new(3, 0, 63);
        let sig_ff = wots_sign(&tree_seed, pub_seed, addr_3_0_63, &d_ff);
        let path_3_0_63 = sub_3_0.auth_path(63);
        assert_eq!(sig_ff, HYPERTREE.bytes("wots_sig_ff"));
        assert_eq!(path_3_0_63, HYPERTREE.bytes("auth_path_3_0_63"));
        assert!(verify_subtree_proof(
            &cm,
            addr_3_0_63,
            &d_ff,
            &sig_ff,
            &path_3_0_63,
            &r3
        ));

        // Roll over to j = 64 -> triggers only layer 3 certificate (3, 1).
        let (certs_64, sub_3_1) = signer.prepare_chunk(64, &dem, &cm);
        assert_eq!(certs_64.len(), 1);
        assert_eq!(certs_64[0], HYPERTREE.bytes("cert_3_1"));
        let mut c3_1 = certs_64[0];
        let r3_1 = open_and_verify_subtree_cert(&dem, &cm, 3, 1, &r2, &mut c3_1).unwrap();
        assert_eq!(r3_1, HYPERTREE.bytes("root_3_1"));
        assert_eq!(sub_3_1.root(), r3_1);

        let addr_3_1_0 = WotsAddr::new(3, 1, 0);
        let sig_seq = wots_sign(&tree_seed, pub_seed, addr_3_1_0, &d_seq);
        let path_3_1_0 = sub_3_1.auth_path(0);
        assert_eq!(sig_seq, HYPERTREE.bytes("wots_sig_seq"));
        assert_eq!(path_3_1_0, HYPERTREE.bytes("auth_path_3_1_0"));
        assert!(verify_subtree_proof(
            &cm,
            addr_3_1_0,
            &d_seq,
            &sig_seq,
            &path_3_1_0,
            &r3_1
        ));
    }
}
