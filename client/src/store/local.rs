//! Private client records. Keep seed storage separate from expanded keys.

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod enclave;

use super::{
    ClientStore, Error, Result,
    profile::{Profile, Signer as SavedSigner},
};
use crate::{KeyUse, Messages, Mode};
use actual_trash_identity::{SignError, Signer, SigningKey87};
use actual_trash_keys::{
    DecapsulationKey1024 as Receiver, EncapsulationKey1024 as Key, Identity, Revocation,
    SigningRequest, VerifyingKey87,
    client::{self, Client},
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A device-bound key from trusted local storage. The store provisions keys
/// with user presence required. Restoring a profile trusts its provenance.
/// CryptoKit's ML-DSA API exposes no access policy on a reopened key.
///
/// Callers cannot construct a key from an arbitrary CryptoKit representation.
///
/// ```compile_fail,E0451
/// use actual_trash_messages::VerifyingKey87;
/// use actual_trash_client::store::SecureEnclaveKey;
/// fn import(vk: Box<VerifyingKey87>, data: Vec<u8>) -> SecureEnclaveKey {
///     SecureEnclaveKey { vk, data: data.into() }
/// }
/// ```
pub struct SecureEnclaveKey {
    vk: Box<VerifyingKey87>,
    data: Zeroizing<Vec<u8>>,
}

impl SecureEnclaveKey {
    pub(super) const MAX_SIZE: usize = 65_536;

    pub(crate) fn from_trusted(vk: Box<VerifyingKey87>, data: Zeroizing<Vec<u8>>) -> Option<Self> {
        (1..=Self::MAX_SIZE)
            .contains(&data.len())
            .then_some(Self { vk, data })
    }

    pub fn verifying_key(&self) -> &VerifyingKey87 {
        &self.vk
    }

    /// The private, device-bound representation. Never log these bytes.
    pub fn data_representation(&self) -> &[u8] {
        &self.data
    }
}

/// Whether the store accepts this PIV key slot for a YubiKey signer.
pub fn valid_piv_slot(slot: u8) -> bool {
    matches!(slot, 0x82..=0x95 | 0x9a | 0x9c..=0x9e)
}

fn valid_token(serial: u32, slot: u8) -> bool {
    serial != 0 && valid_piv_slot(slot)
}

enum Binding<'a> {
    Software(&'a SigningKey87),
    YubiKey(&'a dyn Signer, u32, u8),
    #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
    SecureEnclave(&'a SecureEnclaveKey),
}

enum Origin {
    Generated,
    Existing,
}

/// Local signing material. Loading a reference never contacts hardware.
pub enum StoredSigner {
    Software(Box<SigningKey87>),
    YubiKey {
        vk: Box<VerifyingKey87>,
        serial: u32,
        slot: u8,
    },
    SecureEnclave(SecureEnclaveKey),
}

impl StoredSigner {
    /// Resolve a software key without consulting a device.
    pub fn software(&self) -> Result<&SigningKey87> {
        match self {
            Self::Software(key) => Ok(key),
            _ => Err(Error::MissingSigningKey),
        }
    }
}

/// The next Publish either installs a fresh encryption key or has no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    /// First encryption key, re-enablement or rotation.
    Rotate,
    /// Initial signing-only registration or retirement of encryption.
    SigningOnly,
}

/// A short-lived offline snapshot. Drop it before refreshing or pruning.
/// Expanded signing and decryption keys are zeroized on drop by their provider.
pub struct Local<'a> {
    pub(super) client: &'a Client<'a>,
    pub(super) contacts: &'a BTreeMap<String, Identity>,
    pub(super) records: Records,
}

pub(super) struct Records {
    signers: BTreeMap<Identity, StoredSigner>,
    receivers: Vec<(Identity, Box<Receiver>)>,
}

impl Local<'_> {
    /// Public state from the same generation as the local keys and contacts.
    pub fn client(&self) -> &Client<'_> {
        self.client
    }

    /// Exact, case-sensitive local pins. Multiple nicknames can refer to one identity.
    pub fn contacts(&self) -> &BTreeMap<String, Identity> {
        self.contacts
    }

    /// Read the local signing material without contacting a device.
    pub fn signer(&self, id: Identity) -> Result<&StoredSigner> {
        self.records
            .signers
            .get(&id)
            .ok_or(Error::MissingSigningKey)
    }

    /// Public counterparts of all locally available decryption keys.
    pub fn receiver_keys(&self) -> impl Iterator<Item = (Identity, &Key)> {
        self.records
            .receivers
            .iter()
            .map(|(id, dk)| (*id, dk.encapsulation_key()))
    }

    /// Resolve all contacts and locally available receiver keys offline.
    /// Time units follow [Messages::new].
    pub fn messages(
        &self,
        mode: Mode,
        now: impl Into<Option<u64>>,
        threshold: u64,
    ) -> Messages<'_> {
        Messages::new(
            self.client,
            self.contacts().values().copied(),
            self.records
                .receivers
                .iter()
                .map(|(id, dk)| (*id, dk.as_ref())),
            mode,
            now,
            threshold,
        )
    }
}

fn fresh<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut seed = Zeroizing::new([0; N]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(seed)
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && !name.contains(char::is_control)
}

impl SavedSigner {
    fn expand(&self, id: Identity) -> Result<StoredSigner> {
        let signer = match self {
            Self::Software(seed) => StoredSigner::Software(Box::new(
                SigningKey87::from_seed(seed).map_err(|_| Error::Corrupt)?,
            )),
            Self::Token(vk, serial, slot) if valid_token(*serial, *slot) => StoredSigner::YubiKey {
                vk: vk.clone(),
                serial: *serial,
                slot: *slot,
            },
            Self::Enclave(vk, data) => StoredSigner::SecureEnclave(
                SecureEnclaveKey::from_trusted(vk.clone(), data.clone()).ok_or(Error::Corrupt)?,
            ),
            _ => return Err(Error::Corrupt),
        };
        let vk = match &signer {
            StoredSigner::Software(k) => k.verifying_key(),
            StoredSigner::YubiKey { vk, .. } => vk.as_ref(),
            StoredSigner::SecureEnclave(k) => k.verifying_key(),
        };
        if Identity::from(vk) != id {
            return Err(Error::Corrupt);
        }
        Ok(signer)
    }
}

impl Profile {
    pub(super) fn load(&self, client: &Client<'_>) -> Result<Records> {
        let mut signers = BTreeMap::new();
        let mut receivers = Vec::new();
        for (&id, owner) in &self.owners {
            if let Some(signer) = &owner.signer {
                if is_operator(client, id) {
                    return Err(Error::Corrupt);
                }
                signers.insert(id, signer.expand(id)?);
            }
            let mut retired = std::collections::BTreeSet::new();
            for r in &owner.receivers {
                let key = Receiver::from_seed(&r.seed).map_err(|_| Error::Corrupt)?;
                if key.encapsulation_key() != r.ek.as_ref()
                    || (r.retired != 0) != (owner.state.key_use(&r.ek) == KeyUse::Retired)
                    || (r.retired != 0 && !retired.insert(r.retired))
                {
                    return Err(Error::Corrupt);
                }
                receivers.push((id, Box::new(key)));
            }
            if retired.len() > owner.retention as usize {
                return Err(Error::Corrupt);
            }
        }
        Ok(Records { signers, receivers })
    }
}

fn is_operator(client: &Client<'_>, id: Identity) -> bool {
    id == client.log_id() || client.policy().witness_ids().any(|key| key == id)
}

impl ClientStore<'_> {
    /// Load all locally held keys and pinned contacts from a single generation.
    /// No file lock survives the call.
    pub fn local(&self) -> Result<Local<'_>> {
        self.storage.check()?;
        Ok(Local {
            client: &self.client,
            contacts: &self.storage.profile.contacts,
            records: self.storage.profile.load(&self.client)?,
        })
    }

    /// Create a signing identity locally. This does not publish an event.
    pub fn generate_identity(&mut self) -> Result<Identity> {
        let key = SigningKey87::from_seed(&*fresh::<32>()?).map_err(|_| Error::Cryptography)?;
        self.bind_signer(Binding::Software(&key), Origin::Generated)
    }

    /// Import a signing seed before replay, or for an already tracked owner.
    /// The caller is responsible for erasing the supplied seed.
    pub fn import_identity(&mut self, seed: &[u8; 32]) -> Result<Identity> {
        let key = SigningKey87::from_seed(seed).map_err(|_| Error::Cryptography)?;
        self.bind_signer(Binding::Software(&key), Origin::Existing)
    }

    /// Attach an existing token before replay, or for an already tracked owner.
    /// The caller checks the PIV key origin and policies.
    pub fn attach_yubikey(
        &mut self,
        signer: &dyn Signer,
        serial: u32,
        slot: u8,
    ) -> Result<Identity> {
        self.bind_signer(Binding::YubiKey(signer, serial, slot), Origin::Existing)
    }

    /// Only for a trusted provider that just generated a fresh PIV key.
    /// For any preexisting key use [Self::attach_yubikey].
    pub fn register_generated_yubikey(
        &mut self,
        signer: &dyn Signer,
        serial: u32,
        slot: u8,
    ) -> Result<Identity> {
        self.bind_signer(Binding::YubiKey(signer, serial, slot), Origin::Generated)
    }

    fn bind_signer(&mut self, binding: Binding<'_>, origin: Origin) -> Result<Identity> {
        #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
        let enrollment;
        let (signer, stored): (&dyn Signer, _) = match binding {
            Binding::Software(sk) => (sk, SavedSigner::Software(Zeroizing::new(*sk.seed()))),
            Binding::YubiKey(signer, serial, slot) => {
                if !valid_token(serial, slot) {
                    return Err(Error::InvalidHardwareKey);
                }
                (
                    signer,
                    SavedSigner::Token(Box::new(signer.verifying_key().clone()), serial, slot),
                )
            }
            #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
            Binding::SecureEnclave(key) => {
                enrollment = key.signer(SecureEnclaveKey::ENROLLMENT_REASON);
                (
                    &enrollment,
                    SavedSigner::Enclave(key.vk.clone(), key.data.clone()),
                )
            }
        };
        let vk = match &stored {
            SavedSigner::Software(_) => signer.verifying_key(),
            SavedSigner::Token(vk, ..) | SavedSigner::Enclave(vk, _) => vk.as_ref(),
        };
        let id = Identity::from(vk);
        if is_operator(&self.client, id) {
            return Err(Error::OperatorKey);
        }
        match origin {
            Origin::Existing => self.check_recovery(id)?,
            Origin::Generated => {
                let state = self.client()?.snapshot();
                if state.own.contains_key(&id)
                    || state.identities.contains_key(&id)
                    || state.imported.contains(&id)
                {
                    return Err(Error::SigningKeyConflict);
                }
            }
        }
        if !matches!(stored, SavedSigner::Software(_)) {
            const CONTEXT: &[u8] = b"actual-trash-v1 local:enroll";
            let challenge = fresh::<32>()?;
            let signature = signer.try_sign(&*challenge, CONTEXT).map_err(sign_error)?;
            vk.verify(&*challenge, CONTEXT, &signature)
                .map_err(|_| Error::Signing("device signature failed verification"))?;
        }
        self.storage.write(|profile, _| {
            let owner = profile.owners.entry(id).or_default();
            if owner.signer.as_ref().is_some_and(|s| *s != stored) {
                return Err(Error::SigningKeyConflict);
            }
            owner.signer = Some(stored);
            Ok(())
        })?;
        self.client.register_own(id, None);
        Ok(id)
    }

    /// Load a single signing identity, releasing the lock before signing.
    pub fn signer(&self, id: Identity) -> Result<StoredSigner> {
        self.storage.check()?;
        self.storage
            .profile
            .owners
            .get(&id)
            .and_then(|o| o.signer.as_ref())
            .ok_or(Error::MissingSigningKey)?
            .expand(id)
    }

    fn owner(&self, vk: &VerifyingKey87) -> Result<Identity> {
        let id = Identity::from(vk);
        if !self.client()?.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        Ok(id)
    }

    /// Export a standalone signed Revoke for offline safekeeping. This does
    /// not revoke the identity locally or transmit the certificate.
    pub fn revoke_certificate(&self, key: &dyn Signer) -> Result<Revocation<'static>> {
        let vk = key.verifying_key();
        self.owner(vk)?;
        let request = SigningRequest::revoke(vk);
        let signature = sign(key, &request)?;
        Ok(request
            .finish_revoke(&signature)
            .map_err(client::Error::from)?)
    }

    /// Sign and persist a Publish, including its new receiver seed if any,
    /// before returning bytes to the caller. Use [Self::pending_publish] for
    /// retries. A new preparation supersedes the prior pending event. Its
    /// key is then subject to the same retention limit as a retired key.
    pub fn prepare_publish(&mut self, key: &dyn Signer, choice: Publication) -> Result<Vec<u8>> {
        let vk = key.verifying_key();
        let id = self.owner(vk)?;
        if self.client.is_revoked(id) {
            return Err(client::Error::Revoked.into());
        }
        let receiver = match choice {
            Publication::Rotate => {
                Some(Receiver::from_seed(&*fresh::<64>()?).map_err(|_| Error::Cryptography)?)
            }
            Publication::SigningOnly => None,
        };
        let request = SigningRequest::publish(
            vk,
            self.client.snapshot().identities.get(&id),
            receiver.as_ref(),
        )
        .map_err(client::Error::from)?;
        let signature = sign(key, &request)?;
        let raw = request.finish(&signature).map_err(client::Error::from)?;
        self.authorize(&raw, receiver.as_ref())?;
        Ok(raw)
    }

    /// Authorize an externally signed Publish and save its matching
    /// decryption key atomically. Keep the signed bytes local until success.
    pub fn authorize_with_key(&mut self, raw: &[u8], key: &Receiver) -> Result<()> {
        self.authorize(raw, Some(key))
    }

    /// Attach a previously external key to a matching active or pending
    /// public key.
    pub fn import_receiver(&mut self, id: Identity, key: &Receiver) -> Result<()> {
        let own = self
            .client()?
            .snapshot()
            .own
            .get(&id)
            .ok_or(client::Error::UnknownOwner)?;
        if own.key_use(key.encapsulation_key()) == KeyUse::Retired {
            return Err(Error::KeyMismatch);
        }
        self.storage
            .write(|profile, _| profile.owner(id)?.save(key))
    }

    /// Remove one locally stored decryption key from future views, even
    /// before a rotation is confirmed. Keep the public active key and audit
    /// history. Cancel a matching pending submission in the same commit.
    /// This cannot recall a submitted event or erase previously opened views.
    pub fn discard_receiver(&mut self, id: Identity, ek: &Key) -> Result<()> {
        let own = self
            .client()?
            .snapshot()
            .own
            .get(&id)
            .ok_or(client::Error::UnknownOwner)?;
        let cancel = own.pending.as_ref().and_then(|p| p.ek.as_deref()) == Some(ek);
        self.storage.write(|profile, _| {
            let owner = profile.owner(id)?;
            let index = owner
                .receivers
                .iter()
                .position(|k| k.ek.as_ref() == ek)
                .ok_or(Error::MissingReceiver)?;
            owner.receivers.remove(index);
            if cancel {
                owner.raw = None;
                owner.state.pending = None;
            }
            Ok(())
        })?;
        if cancel {
            self.client.cancel_pending(id);
        }
        Ok(())
    }

    /// Maximum number of retired keys retained for this identity. Defaults to two.
    pub fn retention(&self, id: Identity) -> Result<u8> {
        self.storage.check()?;
        Ok(self
            .storage
            .profile
            .owners
            .get(&id)
            .ok_or(client::Error::UnknownOwner)?
            .retention)
    }

    /// Lowering the limit immediately prunes the oldest retired keys.
    pub fn set_retention(&mut self, id: Identity, keep: u8) -> Result<usize> {
        if !self.client()?.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        self.storage.write(|profile, _| {
            let owner = profile.owner(id)?;
            owner.retention = keep;
            Ok(owner.prune(keep))
        })
    }

    /// Discard all retired keys without changing the future retention limit.
    pub fn prune_retired(&mut self, id: Identity) -> Result<usize> {
        if !self.client()?.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        self.storage
            .write(|profile, _| Ok(profile.owner(id)?.prune(0)))
    }

    /// Pin an out-of-band identity. A nickname cannot silently change owners.
    /// Names are exact, nonempty UTF-8 with no control characters or
    /// leading or trailing whitespace.
    pub fn pin_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        if !valid_name(name) {
            return Err(Error::InvalidNickname);
        }
        self.storage.write(|profile, _| {
            if profile
                .contacts
                .insert(name.into(), id)
                .is_some_and(|old| old != id)
            {
                return Err(Error::ContactConflict);
            }
            Ok(())
        })
    }

    /// Remove only the binding the caller has reviewed.
    pub fn remove_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        self.storage.write(|profile, _| {
            if profile.contacts.remove(name) != Some(id) {
                return Err(Error::ContactConflict);
            }
            Ok(())
        })
    }
}

fn sign(
    key: &dyn Signer,
    request: &SigningRequest<'_>,
) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>> {
    key.try_sign(request.message(), request.context())
        .map_err(sign_error)
}

fn sign_error(e: SignError) -> Error {
    match e {
        SignError::Signing(reason) => Error::Signing(reason),
        SignError::Randomness => Error::Randomness,
        SignError::Cryptography => Error::Cryptography,
    }
}
