//! Values computed outside the crate. See vectors/README.md.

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
    Vector(include_str!("../vectors/encrypt-0-padded.txt")),
    Vector(include_str!("../vectors/encrypt-1.txt")),
    Vector(include_str!("../vectors/encrypt-17.txt")),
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
        usize::from(u16::from_be_bytes(self.bytes_at("metadata_0", 64)))
    }

    pub fn recipient_indices(&self) -> impl Iterator<Item = usize> {
        (0..self.padded_recipient_count()).filter(|i| {
            let target = format!("recipient_{i}");
            self.0
                .lines()
                .filter_map(|line| line.split_once(" = "))
                .any(|(key, _)| key == target)
        })
    }

    // FIPS 204 Algorithms 2 and 7. Only the test path supplies rnd.
    pub fn sign(
        &self,
        key: &crate::SecretKey,
        ctx: &[u8],
        message: &[u8],
    ) -> [u8; crate::signature::ML_DSA_SIGNATURE_SIZE] {
        self.sign_with_rnd(key, ctx, message, "rnd")
    }

    pub fn sign_with_rnd(
        &self,
        key: &crate::SecretKey,
        ctx: &[u8],
        message: &[u8],
        rnd_field: &str,
    ) -> [u8; crate::signature::ML_DSA_SIGNATURE_SIZE] {
        use verified_garbage::hashes::sha3::Shake256;
        let mut tr = [0; 64];
        Shake256::digest(key.sk().verifying_key().as_bytes(), &mut tr);
        let mut h = Shake256::new();
        h.update(&tr);
        let ctx_len = u8::try_from(ctx.len()).unwrap();
        h.update(&[0, ctx_len]);
        h.update(ctx);
        h.update(message);
        let mut mu = [0; 64];
        h.finalize(&mut mu);
        key.sk().sign_mu(&mu, &self.bytes(rnd_field)).unwrap()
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
        let sender = crate::SecretKey::from_seed(&v.bytes("sender")).unwrap();
        let signature = v.sign(
            &sender,
            b"actual-trash-v1 sig:header",
            &v.bytes::<64>("d_0"),
        );
        assert_eq!(signature, v.bytes("signature_0"));
        let chunks = v.u64("chunks");
        if chunks > 1 {
            for i in 1..chunks {
                let sig = v.sign_with_rnd(
                    &sender,
                    b"actual-trash-v1 sig:chunk",
                    &v.bytes::<64>(&format!("chunk_d_{i}")),
                    &format!("chunk_rnd_{i}"),
                );
                assert_eq!(sig, v.bytes(&format!("chunk_sig_{i}")));
            }
            let sig = v.sign_with_rnd(
                &sender,
                b"actual-trash-v1 sig:trailer",
                &v.bytes::<64>("trailer_d"),
                "trailer_rnd",
            );
            assert_eq!(sig, v.bytes("trailer_sig"));
        }
        for i in v.recipient_indices() {
            let receiver =
                crate::SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
            let (ss, ct) = receiver
                .as_ref()
                .ek()
                .encapsulate_internal(&v.bytes(&format!("m_{i}")))
                .unwrap();
            assert_eq!(ct, v.bytes(&format!("ct_{i}")));
            assert_eq!(ss, v.bytes(&format!("ss_{i}")));
        }
    }
}
