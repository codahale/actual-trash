//! Values computed outside the crate. See vectors/README.md.

use verified_garbage::hashes::sha3::Shake256;

pub const KEYS: Vector = Vector(include_str!("../vectors/keys.txt"));
pub const DEM: Vector = Vector(include_str!("../vectors/dem.txt"));
pub const REJECT: Vector = Vector(include_str!("../vectors/reject.txt"));
pub const SIGNATURES: [Vector; 7] = [
    Vector(include_str!("../vectors/sign-0.txt")),
    Vector(include_str!("../vectors/sign-1048575.txt")),
    Vector(include_str!("../vectors/sign-1048576.txt")),
    Vector(include_str!("../vectors/sign-1048577.txt")),
    Vector(include_str!("../vectors/sign-2097152.txt")),
    Vector(include_str!("../vectors/sign-2097153.txt")),
    Vector(include_str!("../vectors/sign-4194305.txt")),
];

pub const ENCRYPTION: [Vector; 9] = [
    Vector(include_str!("../vectors/encrypt-0.txt")),
    Vector(include_str!("../vectors/encrypt-1.txt")),
    Vector(include_str!("../vectors/encrypt-17.txt")),
    Vector(include_str!("../vectors/encrypt-712.txt")),
    Vector(include_str!("../vectors/encrypt-16777215.txt")),
    Vector(include_str!("../vectors/encrypt-16777216.txt")),
    Vector(include_str!("../vectors/encrypt-16777217.txt")),
    Vector(include_str!("../vectors/encrypt-33554432.txt")),
    Vector(include_str!("../vectors/encrypt-33554433.txt")),
];

pub struct Vector(&'static str);

fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

pub fn mldsa_sign_with_rnd(
    key: &crate::SigningKey87,
    ctx: &[u8],
    message: &[u8],
    rnd: &[u8; 32],
) -> Box<[u8; crate::keys::MLDSA_SIGNATURE_SIZE]> {
    let mut tr = [0u8; 64];
    let mut tr_hasher = Shake256::new();
    tr_hasher.update(key.verifying_key().as_bytes());
    tr_hasher.finalize(&mut tr);

    let mut mu = [0u8; 64];
    let mut mu_hasher = Shake256::new();
    mu_hasher.update(&tr);
    mu_hasher.update(&[0u8, u8::try_from(ctx.len()).unwrap()]);
    mu_hasher.update(ctx);
    mu_hasher.update(message);
    mu_hasher.finalize(&mut mu);

    Box::new(key.sign_mu(&mu, rnd).unwrap())
}

impl Vector {
    pub fn field(&self, name: &str) -> &'static str {
        self.0
            .lines()
            .filter_map(|line| line.split_once(" = "))
            .find(|(key, _)| *key == name)
            .unwrap()
            .1
    }

    pub fn bytes<const N: usize>(&self, name: &str) -> [u8; N] {
        decode_hex(self.field(name))
    }

    pub fn bytes_vec(&self, name: &str) -> Vec<u8> {
        let hex = self.field(name);
        assert!(hex.len().is_multiple_of(2));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    pub fn bytes_at<const N: usize>(&self, name: &str, start: usize) -> [u8; N] {
        decode_hex(&self.field(name)[start * 2..(start + N) * 2])
    }

    pub fn u64(&self, name: &str) -> u64 {
        u64::from_be_bytes(self.bytes(name))
    }

    pub fn message_len(&self) -> u64 {
        self.u64("total_length")
    }

    pub fn padded_recipient_count(&self) -> usize {
        u16::from_be_bytes(self.bytes_at("manifest_meta", crate::keys::MLDSA_PUBLIC_KEY_SIZE))
            as usize
    }

    pub fn recipient_indices(&self) -> impl Iterator<Item = usize> {
        (0..self.padded_recipient_count()).filter(|i| {
            let target = format!("recipient_kem_seed_{i}");
            self.0
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .any(|(key, _)| key == target)
        })
    }

    pub fn recipient_secret(&self, i: usize) -> (crate::Identity, crate::DecapsulationKey1024) {
        let id = crate::Identity::from_bytes(self.bytes::<64>(&format!("recipient_id_{i}")));
        let dk =
            crate::DecapsulationKey1024::from_seed(&self.bytes(&format!("recipient_kem_seed_{i}")))
                .unwrap();
        (id, dk)
    }

    pub fn sign(
        &self,
        key: &crate::SigningKey87,
        ctx: &[u8],
        message: &[u8],
    ) -> Box<[u8; crate::keys::MLDSA_SIGNATURE_SIZE]> {
        mldsa_sign_with_rnd(key, ctx, message, &self.bytes("rnd"))
    }

    pub fn file(&self) -> Vec<u8> {
        contents(self.u64("length").try_into().unwrap())
    }
}

pub fn contents(n: usize) -> Vec<u8> {
    (0u8..=250).cycle().take(n).collect()
}

#[test]
fn message_primitive_vectors() {
    for v in ENCRYPTION {
        let sender = crate::SigningKey87::from_seed(&v.bytes("sender_mldsa_seed")).unwrap();
        assert_eq!(sender.verifying_key().as_bytes(), &v.bytes::<2592>("vk_s"));
        assert_eq!(
            crate::Identity::from(sender.verifying_key()).as_bytes(),
            &v.bytes::<64>("id_s")
        );
        let ephem = crate::SigningKey87::from_seed(&v.bytes("ephem_seed")).unwrap();
        assert_eq!(
            ephem.verifying_key().as_bytes(),
            &v.bytes::<2592>("ephem_vk")
        );

        let header_msg = v.bytes::<258>("header_msg");
        let signature = v.sign(&sender, b"actual-trash-v1 sig:header", &header_msg);
        assert_eq!(*signature, v.bytes("header_sig"));
        sender
            .verifying_key()
            .verify(&header_msg, b"actual-trash-v1 sig:header", &signature)
            .unwrap();

        let chunks = v.u64("chunks");
        let cm = v.bytes::<64>("cm");
        for i in 0..chunks {
            let meta = v.bytes::<5>(&format!("chunk_meta_{i}"));
            let d = v.bytes::<64>(&format!("chunk_d_{i}"));
            let msg = crate::chunks::chunk_sign_message(&cm, i, &meta, &d);
            let rnd = v.bytes::<32>(&format!("chunk_rnd_{i}"));
            let chunk_sig = mldsa_sign_with_rnd(&ephem, crate::chunks::CHUNK_SIG_CTX, &msg, &rnd);
            assert_eq!(*chunk_sig, v.bytes(&format!("chunk_sig_{i}")));
            ephem
                .verifying_key()
                .verify(&msg, crate::chunks::CHUNK_SIG_CTX, &chunk_sig)
                .unwrap();
        }

        let trailer_msg =
            crate::chunks::trailer_sign_message(&cm, v.u64("length"), &v.bytes("padding_digest"));
        let trailer_sig = mldsa_sign_with_rnd(
            &ephem,
            crate::chunks::TRAILER_SIG_CTX,
            &trailer_msg,
            &v.bytes("trailer_rnd"),
        );
        assert_eq!(*trailer_sig, v.bytes("trailer_sig"));
        ephem
            .verifying_key()
            .verify(&trailer_msg, crate::chunks::TRAILER_SIG_CTX, &trailer_sig)
            .unwrap();

        for i in v.recipient_indices() {
            let (_, dk) = v.recipient_secret(i);
            let (ss, ct) = dk
                .encapsulation_key()
                .encapsulate_internal(&v.bytes(&format!("m_{i}")))
                .unwrap();
            assert_eq!(ct, v.bytes(&format!("ct_{i}")));
            assert_eq!(ss, v.bytes(&format!("ss_{i}")));
        }
    }
}
