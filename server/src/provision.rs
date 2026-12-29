//! Operator provisioning and bounded readers for raw key files shared by
//! the key generator, log and witness executables.

use actual_trash_keys::VerifyingKey87;
use std::io::{ErrorKind, Read};
use verified_garbage::mldsa87::SigningKey87;
use zeroize::Zeroizing;

/// Operator commands can fail on key files, configuration or storage.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn exact(mut input: impl Read, buf: &mut [u8], message: &'static str) -> Result<()> {
    match input.read_exact(buf) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(message.into()),
        Err(e) => return Err(e.into()),
    }
    if input.read(&mut *Zeroizing::new([0]))? != 0 {
        return Err(message.into());
    }
    Ok(())
}

/// Read exactly one raw ML-DSA-87 seed and check an optional public pin.
pub fn signing_key(input: impl Read, pin: Option<&VerifyingKey87>) -> Result<SigningKey87> {
    let mut seed = Zeroizing::new([0; 32]);
    exact(
        input,
        seed.as_mut(),
        "expected a raw 32-byte ML-DSA-87 seed",
    )?;
    let key = SigningKey87::from_seed(&seed).map_err(|_| "invalid ML-DSA-87 seed")?;
    if pin.is_some_and(|p| p.as_bytes() != key.verifying_key().as_bytes()) {
        return Err("signing seed does not match pinned verification key".into());
    }
    Ok(key)
}

/// Read exactly one raw ML-DSA-87 verification key.
pub fn verifying_key(input: impl Read) -> Result<VerifyingKey87> {
    let mut bytes = [0; VerifyingKey87::SIZE];
    exact(
        input,
        &mut bytes,
        "expected a raw 2592-byte ML-DSA-87 verifying key",
    )?;
    Ok(VerifyingKey87::from_bytes(&bytes))
}
