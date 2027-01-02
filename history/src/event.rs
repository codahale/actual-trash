use crate::{EncapsulationKey1024, Error, Identity, SignError, Signer, VerifyingKey87};
use actual_trash_identity::{PinnedSigner, pkh_mldsa_bytes};
use std::{
    fmt,
    hash::{Hash, Hasher},
    sync::Arc,
};
use verified_garbage::{hashes::sha512::Sha512, mldsa87::PreparedVerifyingKey87};

const UPDATE: u8 = 0;
const REVOCATION: u8 = 1;
const UPDATE_CONTEXT: &[u8] = b"actual-trash sig:history:encryption-key";
const REVOCATION_CONTEXT: &[u8] = b"actual-trash sig:history:revocation";
const REVOCATION_LEN: usize = 1 + VerifyingKey87::SIZE + VerifyingKey87::SIGNATURE_SIZE;
const UPDATE_LEN: usize = REVOCATION_LEN + 8 + EncapsulationKey1024::SIZE;

fn digest(statement: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::default();
    hash.update(b"actual-trash hash:history:statement");
    hash.update(statement);
    hash.finalize()
}

/// An authenticated update or revocation. Two signatures on the same statement
/// yield equal statements, even if their signature bytes differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    key: Arc<AuthenticatedKey>,
    update: Option<(u64, Arc<EncapsulationKey1024>)>,
}

#[derive(Debug, PartialEq, Eq)]
struct AuthenticatedKey {
    id: Identity,
    vk: VerifyingKey87,
}

impl Statement {
    /// Identity of the signing key.
    pub fn identity(&self) -> Identity {
        self.key.id
    }

    /// The ML-DSA key that authenticated this statement.
    pub fn verifying_key(&self) -> &VerifyingKey87 {
        &self.key.vk
    }

    /// Sequence number and ML-KEM key for an update, or `None` for a revocation.
    pub fn update(&self) -> Option<(u64, &EncapsulationKey1024)> {
        self.shared_update().map(|(n, ek)| (n, ek.as_ref()))
    }

    pub(crate) fn shared_update(&self) -> Option<(u64, &Arc<EncapsulationKey1024>)> {
        self.update.as_ref().map(|(n, ek)| (*n, ek))
    }
}

impl Hash for Statement {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.identity().hash(state);
        self.update().map(|(n, ek)| (n, ek.as_bytes())).hash(state);
    }
}

/// A signed event ready for storage or transfer. Use [verify] on received bytes.
pub struct Event {
    bytes: Box<[u8]>,
    statement: Statement,
}

impl fmt::Debug for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Event")
            .field("statement", &self.statement)
            .finish_non_exhaustive()
    }
}

impl Event {
    /// Sign an initial or replacement encryption key.
    ///
    /// The issuer must possess the corresponding decapsulation key and stop
    /// issuing updates after release of a revocation. Choose a sequence greater
    /// than every update issued or authenticated by this device. Any sequence
    /// is allowed if none are known. Never wrap. Retry a publication with the
    /// original sequence. See `HISTORY.md` §5.1.4.
    pub fn update(
        signer: &dyn Signer,
        sequence: u64,
        ek: &EncapsulationKey1024,
    ) -> Result<Self, Error> {
        Self::sign(signer, Some((sequence, ek)))
    }

    /// Sign an unconditional revocation certificate. Keep it private until
    /// release. Anyone who obtains it can permanently revoke the signing key.
    pub fn revocation(signer: &dyn Signer) -> Result<Self, Error> {
        Self::sign(signer, None)
    }

    fn sign(
        signer: &dyn Signer,
        update: Option<(u64, &EncapsulationKey1024)>,
    ) -> Result<Self, Error> {
        let signer = PinnedSigner::new(signer);
        let vk = signer.verifying_key();
        let (tag, len, context) = if update.is_some() {
            (UPDATE, UPDATE_LEN, UPDATE_CONTEXT)
        } else {
            (REVOCATION, REVOCATION_LEN, REVOCATION_CONTEXT)
        };
        let mut bytes = Vec::with_capacity(len);
        bytes.push(tag);
        bytes.extend_from_slice(vk.as_bytes());
        if let Some((sequence, ek)) = update {
            bytes.extend_from_slice(&sequence.to_be_bytes());
            bytes.extend_from_slice(ek.as_bytes());
        }
        let message = digest(&bytes);
        let signature = signer.try_sign(&message, context)?;
        vk.verify(&message, context, &signature)
            .map_err(|_| SignError::Signing("signer returned an invalid signature"))?;
        bytes.extend_from_slice(&*signature);
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            statement: Statement {
                key: Arc::new(AuthenticatedKey {
                    id: Identity::from(vk),
                    vk: vk.clone(),
                }),
                update: update.map(|(n, ek)| (n, Arc::new(ek.clone()))),
            },
        })
    }

    /// The full wire encoding, including the signature.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The authenticated statement carried by this event.
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
}

/// Verify exactly one event for an independently authenticated identity.
/// Successful verification authenticates the statement without checking
/// freshness, sequence order, or prior revocation.
pub fn verify(id: Identity, bytes: &[u8]) -> Result<Statement, Error> {
    verify_with(Key::Identity(id), bytes)
}

// Reuse the authenticated key and its identifier across an entire audit.
// Statements can outlive the audit without retaining the prepared matrix.
#[derive(Debug)]
pub(crate) struct PreparedKey {
    key: Arc<AuthenticatedKey>,
    verifier: PreparedVerifyingKey87,
}

impl PreparedKey {
    pub(crate) fn new(statement: &Statement) -> Self {
        Self {
            key: statement.key.clone(),
            verifier: statement.verifying_key().clone().prepare(),
        }
    }

    pub(crate) fn verify(&self, bytes: &[u8]) -> Result<Statement, Error> {
        verify_with(Key::Prepared(self), bytes)
    }
}

enum Key<'a> {
    Identity(Identity),
    Prepared(&'a PreparedKey),
}

fn verify_with(key: Key<'_>, bytes: &[u8]) -> Result<Statement, Error> {
    let context = match bytes.first() {
        Some(&UPDATE) if bytes.len() == UPDATE_LEN => UPDATE_CONTEXT,
        Some(&REVOCATION) if bytes.len() == REVOCATION_LEN => REVOCATION_CONTEXT,
        _ => return Err(Error::InvalidEvent),
    };
    // The exact length for this tag establishes every field boundary.
    let (encoded, signature) = bytes
        .split_last_chunk::<{ VerifyingKey87::SIGNATURE_SIZE }>()
        .unwrap();
    let (raw_vk, payload) = encoded[1..]
        .split_first_chunk::<{ VerifyingKey87::SIZE }>()
        .unwrap();
    let update = if bytes[0] == UPDATE {
        let (sequence, ek) = payload.split_first_chunk::<8>().unwrap();
        let ek = EncapsulationKey1024::from_bytes(ek.try_into().unwrap())
            .map_err(|_| Error::InvalidEvent)?;
        Some((u64::from_be_bytes(*sequence), ek))
    } else {
        None
    };

    let key = match key {
        Key::Identity(id) => {
            if pkh_mldsa_bytes(raw_vk) != *id.as_bytes() {
                return Err(Error::IdentityMismatch);
            }
            let vk = VerifyingKey87::from_bytes(raw_vk);
            vk.verify(&digest(encoded), context, signature)
                .map_err(|_| Error::InvalidEvent)?;
            Arc::new(AuthenticatedKey { id, vk })
        }
        Key::Prepared(prepared) => {
            if raw_vk != prepared.key.vk.as_bytes() {
                return Err(Error::IdentityMismatch);
            }
            prepared
                .verifier
                .verify(&digest(encoded), context, signature)
                .map_err(|_| Error::InvalidEvent)?;
            prepared.key.clone()
        }
    };
    Ok(Statement {
        key,
        update: update.map(|(n, ek)| (n, Arc::new(ek))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecapsulationKey1024, SigningKey87};
    use std::cell::Cell;

    // Simulate a device that may fail, or sign with a different credential
    // than the one selected at the start of the operation.
    struct Device<'a> {
        selected: &'a VerifyingKey87,
        response: Result<&'a SigningKey87, SignError>,
        signed: Cell<bool>,
    }

    impl Signer for Device<'_> {
        fn verifying_key(&self) -> &VerifyingKey87 {
            assert!(!self.signed.get(), "key queried after signing");
            self.selected
        }

        fn try_sign(
            &self,
            message: &[u8],
            context: &[u8],
        ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            assert!(!self.signed.replace(true));
            assert_eq!(message.len(), 64);
            self.response?.try_sign(message, context)
        }
    }

    #[test]
    fn signer_failures_propagate() {
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        for error in [
            SignError::Randomness,
            SignError::Cryptography,
            SignError::Signing("cancelled"),
        ] {
            let device = Device {
                selected: key.verifying_key(),
                response: Err(error),
                signed: Cell::new(false),
            };
            assert_eq!(
                Event::revocation(&device).unwrap_err(),
                Error::Signing(error)
            );
        }
    }

    #[test]
    fn returned_signature_must_match_the_selected_key() {
        let key = SigningKey87::from_seed(&[1; 32]).unwrap();
        let other = SigningKey87::from_seed(&[2; 32]).unwrap();
        let dk = DecapsulationKey1024::from_seed(&[3; 64]).unwrap();
        let device = |signing_key| Device {
            selected: key.verifying_key(),
            response: Ok(signing_key),
            signed: Cell::new(false),
        };
        for result in [
            Event::update(&device(&other), 0, dk.encapsulation_key()),
            Event::revocation(&device(&other)),
        ] {
            assert!(matches!(result, Err(Error::Signing(_))));
        }

        let event = Event::update(&device(&key), 0, dk.encapsulation_key()).unwrap();
        let id = Identity::from(key.verifying_key());
        assert_eq!(verify(id, event.as_bytes()).unwrap(), *event.statement());
    }
}
