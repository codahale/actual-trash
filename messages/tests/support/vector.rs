//! Shared reader and deterministic signer for the Python/OpenSSL test vectors.
use verified_garbage::{
    hashes::sha3::Shake256,
    mldsa87::{SigningKey87, VerifyingKey87},
};

pub struct Vector(pub &'static str);

pub fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

pub fn mldsa_sign_with_rnd(
    key: &SigningKey87,
    ctx: &[u8],
    message: &[u8],
    rnd: &[u8; 32],
) -> Box<[u8; VerifyingKey87::SIGNATURE_SIZE]> {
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
}
