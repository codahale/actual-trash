//! Values computed outside the crate. See vectors/README.md.

pub const KEYS: Vector = Vector(include_str!("../vectors/keys.txt"));
pub const DEM: Vector = Vector(include_str!("../vectors/dem.txt"));
pub const HYPERTREE: Vector = Vector(include_str!("../vectors/hypertree.txt"));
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
        usize::from(u16::from_be_bytes(self.bytes_at("metadata_0", 64)))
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

    pub fn recipient_secret(&self, i: usize) -> crate::SecretKey {
        let vk = self.bytes::<64>(&format!("recipient_vk_{i}"));
        let seed_byte = if vk
            == *crate::SecretKey::from_slh_seed(&[1; 96])
                .identity()
                .as_bytes()
        {
            1
        } else {
            2
        };
        let mut key = crate::SecretKey::from_slh_seed(&[seed_byte; 96]);
        assert_eq!(key.identity().as_bytes(), &vk);
        key.add_kem_seed(&self.bytes(&format!("recipient_kem_seed_{i}")), 0, 1)
            .unwrap();
        key
    }

    pub fn sign(
        &self,
        key: &crate::SecretKey,
        ctx: &[u8],
        message: &[u8],
    ) -> Box<[u8; crate::keys::SLH_SIGNATURE_SIZE]> {
        key.sign_bytes_with_rnd(message, ctx, &self.bytes("rnd"))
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
        let sender = crate::SecretKey::from_slh_seed(&v.bytes("sender_slh_seed"));
        let mut header_msg = Vec::with_capacity(64 + 271);
        header_msg.extend_from_slice(&v.bytes::<64>("cm"));
        header_msg.extend_from_slice(&v.bytes::<271>("metadata_0"));
        let signature = v.sign(&sender, b"actual-trash-v1 sig:header", &header_msg);
        assert_eq!(*signature, v.bytes("signature_0"));
        for i in v.recipient_indices() {
            let receiver = v.recipient_secret(i);
            let entries = receiver.receiver_entries().unwrap();
            let (ss, ct) = entries[0]
                .1
                .ek()
                .encapsulate_internal(&v.bytes(&format!("m_{i}")))
                .unwrap();
            assert_eq!(ct, v.bytes(&format!("ct_{i}")));
            assert_eq!(ss, v.bytes(&format!("ss_{i}")));
        }
    }
}
