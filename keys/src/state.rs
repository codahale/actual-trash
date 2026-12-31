//! Public key material for signing requests and offline key resolution.

use crate::{EncapsulationKey1024, Error};

/// Effective key material. Indexed replay uses [crate::directory::Leaf].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Active {
        seq: u64,
        ek: Option<Box<EncapsulationKey1024>>,
        leaf_hash: [u8; 64],
    },
    Revoked,
}

/// The only permissible successor for this key choice.
pub(crate) fn next_publish(
    previous: Option<&State>,
    new_ek: Option<&[u8; EncapsulationKey1024::SIZE]>,
) -> Result<(u64, [u8; 64]), Error> {
    match previous {
        None => Ok((0, [0; 64])),
        Some(State::Active { seq, ek, leaf_hash })
            if ek.as_deref().map(EncapsulationKey1024::as_bytes) != new_ek =>
        {
            Ok((seq.checked_add(1).ok_or(Error::Conflict)?, *leaf_hash))
        }
        _ => Err(Error::Conflict),
    }
}
