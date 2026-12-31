//! Owner authorization, receiver retention and recovery (KEYS.md §8).
//! Never hold a profile lock while prompting for a hardware signature.

use super::{
    ClientStore, Error, Hash, Identity, Key, Owner, Profile, Receiver, Result, SavedSigner, Value,
};
use actual_trash_identity::{PinnedSigner, SignError, Signer, SigningKey87};
use actual_trash_keys::{
    DecapsulationKey1024 as Secret, Event, Revocation, SigningRequest, State, VerifyingKey87,
    leaf_hash,
};
use verified_garbage::hashes::sha512::Sha512;
use zeroize::Zeroizing;

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod enclave;

/// A device-bound key from trusted local storage. The store provisions keys
/// with user presence required. Restoring a profile trusts its provenance.
/// CryptoKit's ML-DSA API exposes no access policy on a reopened key.
///
/// Callers cannot construct a key from an arbitrary CryptoKit representation.
///
/// ```compile_fail,E0451
/// use actual_trash_messages::VerifyingKey87;
/// use actual_trash_client::thin::SecureEnclaveKey;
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

    fn from_trusted(vk: Box<VerifyingKey87>, data: Zeroizing<Vec<u8>>) -> Option<Self> {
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

fn fresh<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut seed = Zeroizing::new([0; N]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(seed)
}

fn sign_error(error: SignError) -> Error {
    match error {
        SignError::Cryptography => Error::Cryptography,
        SignError::Randomness => Error::Randomness,
        SignError::Signing(reason) => Error::Signing(reason),
    }
}

fn sign(
    key: &dyn Signer,
    request: &SigningRequest<'_>,
) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>> {
    key.try_sign(request.message(), request.context())
        .map_err(sign_error)
}

impl SavedSigner {
    pub(super) fn expand(&self, id: Identity) -> Result<StoredSigner> {
        let signer = match self {
            Self::Software(seed) => StoredSigner::Software(Box::new(
                SigningKey87::from_seed(seed).map_err(|_| Error::Corrupt)?,
            )),
            Self::Token(vk, serial, slot) if *serial != 0 && valid_piv_slot(*slot) => {
                StoredSigner::YubiKey {
                    vk: vk.clone(),
                    serial: *serial,
                    slot: *slot,
                }
            }
            Self::Enclave(vk, data) => StoredSigner::SecureEnclave(
                SecureEnclaveKey::from_trusted(vk.clone(), data.clone()).ok_or(Error::Corrupt)?,
            ),
            _ => return Err(Error::Corrupt),
        };
        let vk = match &signer {
            StoredSigner::Software(key) => key.verifying_key(),
            StoredSigner::YubiKey { vk, .. } => vk.as_ref(),
            StoredSigner::SecureEnclave(key) => key.verifying_key(),
        };
        if id != Identity::from(vk) {
            return Err(Error::Corrupt);
        }
        Ok(signer)
    }
}

impl Profile {
    fn retain_revocation(&mut self, id: Identity, raw: &[u8]) {
        let certificates = self.revocations.entry(id).or_default();
        if !certificates.iter().any(|saved| saved == raw) {
            certificates.push(raw.to_vec());
        }
    }

    fn publisher(&self, id: Identity) -> Result<&Owner> {
        let owner = self.owners.get(&id).ok_or(Error::UnknownOwner)?;
        if self.revocations.contains_key(&id)
            || matches!(
                owner.audit.entry.as_ref().map(|e| e.leaf.value),
                Some(Value::Revoked { .. })
            )
        {
            return Err(Error::Revoked);
        }
        if owner.restricted() {
            return Err(Error::Restricted);
        }
        // A full log admits no successor, including a next sequence whose
        // effective event count would overflow.
        if owner.audit.size == Some(u64::MAX) {
            return Err(Error::InvalidEvent);
        }
        Ok(owner)
    }

    fn owner_mut(&mut self, id: Identity) -> Result<&mut Owner> {
        self.owners.get_mut(&id).ok_or(Error::UnknownOwner)
    }
}

impl Owner {
    fn initial(recovery: bool) -> Self {
        Self {
            retention: 2,
            recovery,
            ..Self::default()
        }
    }

    fn predecessor(&self) -> Option<State> {
        let entry = self.audit.entry.as_ref()?;
        match entry.leaf.value {
            Value::Absent => None,
            Value::Active { seq, hash, .. } => Some(State::Active {
                seq,
                ek: entry.key.clone(),
                leaf_hash: hash,
            }),
            Value::Revoked { .. } => Some(State::Revoked),
        }
    }

    fn save(&mut self, dk: &Secret) -> Result<()> {
        let key = dk.encapsulation_key();
        if let Some(receiver) = self.receivers.iter_mut().find(|r| r.key.as_ref() == key) {
            if &*receiver.seed != dk.seed() {
                return Err(Error::KeyMismatch);
            }
            receiver.retired = None;
        } else {
            self.receivers.push(Receiver {
                key: Box::new(key.clone()),
                seed: Zeroizing::new(*dk.seed()),
                retired: None,
            });
        }
        Ok(())
    }

    fn prune(&mut self, keep: u8) -> usize {
        let before = self.receivers.len();
        // Keep all active and still possible bindings. Ties can occur when
        // a single audit rules out several competing publications.
        let mut retired: Vec<_> = self
            .receivers
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.retired.map(|at| (at, i)))
            .collect();
        let remove = retired.len().saturating_sub(usize::from(keep));
        if remove > 0 {
            let cutoff = *retired.select_nth_unstable(remove - 1).1;
            let mut i = 0;
            self.receivers.retain(|r| {
                let retain = r.retired.is_none_or(|at| (at, i) > cutoff);
                i += 1;
                retain
            });
        }
        before - self.receivers.len()
    }

    /// A completed audit can rule out a predecessor. An omitted event
    /// alone says nothing about whether it can still become current.
    #[cfg(any(feature = "sync", test))]
    pub(super) fn reconcile(&mut self) {
        let previous = self.predecessor();
        self.retries.retain(|_, raw| {
            Event::parse(raw).is_ok_and(|event| event.precheck(previous.as_ref()).is_ok())
        });
        let active = self
            .audit
            .entry
            .as_ref()
            .and_then(|entry| entry.key.as_deref());
        let mut pending = std::collections::BTreeSet::new();
        for raw in self.retries.values() {
            if let Ok(event) = Event::parse(raw).and_then(Event::verify)
                && let Some(key) = event.encapsulation_key()
            {
                pending.insert(actual_trash_identity::pkh_kem(key));
            }
        }
        for receiver in &mut self.receivers {
            if Some(receiver.key.as_ref()) == active
                || pending.contains(&actual_trash_identity::pkh_kem(&receiver.key))
            {
                receiver.retired = None;
            } else if receiver.retired.is_none() {
                receiver.retired = self.audit.size;
            }
        }
        self.prune(self.retention);
    }
}

// The backup identifies its log and owner. Its checksum detects damage,
// but only the operator can establish the source of the authorization set.
const BACKUP: &[u8] = b"ATKA\x01";

impl ClientStore<'_> {
    fn check_operator(&self, id: Identity) -> Result<()> {
        if id == Identity::from(self.deployment.log.0)
            || self
                .deployment
                .witnesses
                .iter()
                .any(|&k| id == Identity::from(k))
        {
            return Err(Error::OperatorKey);
        }
        Ok(())
    }

    /// Adopt an existing external identity for recovery. Existing ownership
    /// records, including any outstanding audit, are never reset here.
    pub fn register_own(&mut self, id: Identity) -> Result<()> {
        self.check_operator(id)?;
        self.update(|p| {
            p.owners.entry(id).or_insert_with(|| Owner::initial(true));
            Ok(())
        })
    }

    /// Begin recovery from the initial empty history. Preserve the pin,
    /// last owner checkpoint and verified times, pending audit position,
    /// keys, revocations and all publication facts.
    pub fn begin_recovery(&mut self, id: Identity) -> Result<()> {
        self.update(|p| {
            let owner = p.owner_mut(id)?;
            owner.recovery = true;
            owner.audit.size = None;
            owner.audit.entry = None;
            owner.audit.freshness.status = None;
            Ok(())
        })
    }

    pub fn generate_identity(&mut self) -> Result<Identity> {
        self.software_identity(&*fresh::<32>()?, true)
    }

    /// A previously used seed can have a history even on a new device.
    /// Newly imported owners must complete recovery before publishing.
    pub fn import_identity(&mut self, seed: &[u8; 32]) -> Result<Identity> {
        self.software_identity(seed, false)
    }

    fn software_identity(&mut self, seed: &[u8; 32], generated: bool) -> Result<Identity> {
        let key = SigningKey87::from_seed(seed).map_err(|_| Error::Cryptography)?;
        self.bind_signer(
            Identity::from(key.verifying_key()),
            SavedSigner::Software(Zeroizing::new(*seed)),
            generated,
        )
    }

    pub fn attach_yubikey(
        &mut self,
        signer: &dyn Signer,
        serial: u32,
        slot: u8,
    ) -> Result<Identity> {
        self.token_identity(signer, serial, slot, false)
    }

    /// Only for a trusted provider that just generated a fresh PIV key.
    pub fn register_generated_yubikey(
        &mut self,
        signer: &dyn Signer,
        serial: u32,
        slot: u8,
    ) -> Result<Identity> {
        self.token_identity(signer, serial, slot, true)
    }

    fn token_identity(
        &mut self,
        signer: &dyn Signer,
        serial: u32,
        slot: u8,
        generated: bool,
    ) -> Result<Identity> {
        if serial == 0 || !valid_piv_slot(slot) {
            return Err(Error::InvalidHardwareKey);
        }
        let signer = PinnedSigner::new(signer);
        let id = self.prove_device(&signer)?;
        self.bind_signer(
            id,
            SavedSigner::Token(Box::new(signer.verifying_key().clone()), serial, slot),
            generated,
        )
    }

    fn prove_device(&self, signer: &dyn Signer) -> Result<Identity> {
        let vk = signer.verifying_key();
        let id = Identity::from(vk);
        self.check_operator(id)?;
        self.check()?;
        const CONTEXT: &[u8] = b"actual-trash-v1 local:enroll";
        let challenge = fresh::<32>()?;
        let sig = signer.try_sign(&*challenge, CONTEXT).map_err(sign_error)?;
        vk.verify(&*challenge, CONTEXT, &sig)
            .map_err(|_| Error::Signing("device signature failed verification"))?;
        Ok(id)
    }

    fn bind_signer(
        &mut self,
        id: Identity,
        signer: SavedSigner,
        generated: bool,
    ) -> Result<Identity> {
        self.check_operator(id)?;
        self.update(|p| {
            if generated
                && (p.owners.contains_key(&id)
                    || p.contacts.contains_key(&id)
                    || p.revocations.contains_key(&id))
            {
                return Err(Error::SigningKeyConflict);
            }
            let owner = p
                .owners
                .entry(id)
                .or_insert_with(|| Owner::initial(!generated));
            match (&owner.signer, &signer) {
                (None, _) => owner.signer = Some(signer),
                (Some(SavedSigner::Software(_)), SavedSigner::Software(_)) => {}
                (
                    Some(SavedSigner::Token(_, old_serial, old_slot)),
                    SavedSigner::Token(_, serial, slot),
                ) if serial == old_serial && slot == old_slot => {}
                _ => return Err(Error::SigningKeyConflict),
            }
            Ok(id)
        })
    }

    /// Expand software material or return a hardware reference without opening a device.
    pub fn signer(&self, id: Identity) -> Result<StoredSigner> {
        self.check()?;
        self.profile
            .owners
            .get(&id)
            .and_then(|o| o.signer.as_ref())
            .ok_or(Error::MissingSigningKey)?
            .expand(id)
    }

    /// Authorize this exact signature and retain any new receiver seed
    /// before releasing the bytes. Multiple choices may share a predecessor.
    pub fn prepare_publish(&mut self, key: &dyn Signer, choice: Publication) -> Result<Vec<u8>> {
        self.check()?;
        let vk = key.verifying_key();
        let id = Identity::from(vk);
        let previous = self.profile.publisher(id)?.predecessor();
        let dk = match choice {
            Publication::Rotate => {
                Some(Secret::from_seed(&*fresh::<64>()?).map_err(|_| Error::Cryptography)?)
            }
            Publication::SigningOnly => None,
        };
        let request = SigningRequest::publish(vk, previous.as_ref(), dk.as_ref())?;
        let sig = sign(key, &request)?;
        let raw = request.finish(&sig)?;
        let hash = leaf_hash(&raw);
        self.update(|profile| {
            let owner = profile.publisher(id)?;
            if owner.predecessor() != previous {
                return Err(Error::Stale);
            }
            let owner = profile.owner_mut(id)?;
            if let Some(dk) = &dk {
                owner.save(dk)?;
                owner.authorized_encryption = true;
            }
            owner.publications.entry(hash).or_default().authorized = true;
            owner.retries.insert(hash, raw.clone());
            Ok(raw)
        })
    }

    /// Exact retry candidates. Eligibility is checked again by [Self::retry].
    pub fn retry_hashes(&self, id: Identity) -> Result<Vec<Hash>> {
        self.check()?;
        Ok(self
            .profile
            .owners
            .get(&id)
            .ok_or(Error::UnknownOwner)?
            .retries
            .keys()
            .copied()
            .collect())
    }

    pub fn retry(&self, id: Identity, hash: Hash) -> Result<Vec<u8>> {
        let _guard = self.storage.acquire()?;
        let owner = self.profile.publisher(id)?;
        let raw = owner
            .retries
            .get(&hash)
            .ok_or(Error::NoPendingPublication)?;
        if !owner
            .publications
            .get(&hash)
            .is_some_and(|flags| flags.authorized)
            || leaf_hash(raw) != hash
        {
            return Err(Error::Corrupt);
        }
        let event = Event::parse(raw)?;
        if event.identity() != id || event.is_revoke() {
            return Err(Error::Corrupt);
        }
        event.precheck(owner.predecessor().as_ref())?;
        let verified = event.verify()?;
        if let Some(ek) = verified.encapsulation_key() {
            let receiver = owner
                .receivers
                .iter()
                .find(|r| r.key.as_ref() == ek)
                .ok_or(Error::MissingReceiver)?;
            if Secret::from_seed(&receiver.seed)
                .map_err(|_| Error::Corrupt)?
                .encapsulation_key()
                != ek
            {
                return Err(Error::KeyMismatch);
            }
        }
        Ok(raw.clone())
    }

    /// Restore the key for the audited public binding. Possession of the
    /// private seed cannot authorize a publication or clear an alert.
    pub fn import_receiver(&mut self, id: Identity, key: &Secret) -> Result<()> {
        self.update(|p| {
            let owner = p.owner_mut(id)?;
            if owner.audit.entry.as_ref().and_then(|e| e.key.as_deref())
                != Some(key.encapsulation_key())
            {
                return Err(Error::KeyMismatch);
            }
            owner.save(key)
        })
    }

    /// Delete the local seed and every retry using it. Keep authorization
    /// and the audited binding, even if this event takes effect later.
    pub fn discard_receiver(&mut self, id: Identity, ek: &Key) -> Result<()> {
        self.update(|p| {
            let owner = p.owner_mut(id)?;
            let at = owner
                .receivers
                .iter()
                .position(|r| r.key.as_ref() == ek)
                .ok_or(Error::MissingReceiver)?;
            owner.receivers.remove(at);
            owner.retries.retain(|_, raw| {
                Event::parse(raw)
                    .and_then(Event::verify)
                    .is_ok_and(|event| event.encapsulation_key() != Some(ek))
            });
            Ok(())
        })
    }

    pub fn retention(&self, id: Identity) -> Result<u8> {
        self.check()?;
        Ok(self
            .profile
            .owners
            .get(&id)
            .ok_or(Error::UnknownOwner)?
            .retention)
    }

    /// Set the number of retired receivers to retain. Active and competing
    /// candidates remain available until the audit rules them out.
    pub fn set_retention(&mut self, id: Identity, keep: u8) -> Result<usize> {
        self.update(|p| {
            let owner = p.owner_mut(id)?;
            owner.retention = keep;
            Ok(owner.prune(keep))
        })
    }

    pub fn prune_retired(&mut self, id: Identity) -> Result<usize> {
        self.update(|p| Ok(p.owner_mut(id)?.prune(0)))
    }

    /// Export original authorization hashes, excluding receiver material.
    pub fn export_authorizations(&self, id: Identity) -> Result<Vec<u8>> {
        self.check()?;
        let owner = self.profile.owners.get(&id).ok_or(Error::UnknownOwner)?;
        let mut out = BACKUP.to_vec();
        out.extend_from_slice(Identity::from(self.deployment.log.0).as_bytes());
        out.extend_from_slice(id.as_bytes());
        for (hash, flags) in &owner.publications {
            if flags.authorized {
                out.extend_from_slice(hash);
            }
        }
        out.extend_from_slice(&Sha512::digest(&out));
        Ok(out)
    }

    /// Only import trusted backups of the original pre-release records.
    /// A verified audit must still resolve occurrences and finish recovery.
    pub fn import_authorizations(&mut self, id: Identity, backup: &[u8]) -> Result<usize> {
        let (body, checksum) = backup
            .split_last_chunk::<64>()
            .ok_or(Error::InvalidBackup)?;
        let bytes = body
            .strip_prefix(BACKUP)
            .and_then(|b| b.strip_prefix(Identity::from(self.deployment.log.0).as_bytes()))
            .and_then(|b| b.strip_prefix(id.as_bytes()))
            .ok_or(Error::InvalidBackup)?;
        let (hashes, extra) = bytes.as_chunks::<64>();
        if !extra.is_empty()
            || &Sha512::digest(body) != checksum
            || hashes.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(Error::InvalidBackup);
        }
        self.update(|p| {
            let owner = p.owner_mut(id)?;
            let mut added = 0;
            for &hash in hashes {
                let flags = owner.publications.entry(hash).or_default();
                if !flags.authorized {
                    flags.authorized = true;
                    added += 1;
                }
            }
            Ok(added)
        })
    }

    /// Sign an offline revocation backup without activating it.
    pub fn revoke_certificate(&self, key: &dyn Signer) -> Result<Revocation<'static>> {
        self.check()?;
        let vk = key.verifying_key();
        if !self.profile.owners.contains_key(&Identity::from(vk)) {
            return Err(Error::UnknownOwner);
        }
        let request = SigningRequest::revoke(vk);
        let signature = sign(key, &request)?;
        Ok(request.finish_revoke(&signature)?)
    }

    /// Activate and durably retain a live revocation before release.
    pub fn revoke(&mut self, key: &dyn Signer) -> Result<Vec<u8>> {
        let key = PinnedSigner::new(key);
        let id = Identity::from(key.verifying_key());
        if let Some(raw) = self.revocation(id)
            && self.profile.owners.contains_key(&id)
        {
            self.check()?;
            return Ok(raw.to_vec());
        }
        let certificate = self.revoke_certificate(&key)?;
        self.activate_revoke(id, certificate.as_bytes())?;
        Ok(certificate.as_bytes().to_vec())
    }

    /// Activate a pre-generated certificate for the intended local identity.
    pub fn activate_revoke(&mut self, id: Identity, raw: &[u8]) -> Result<()> {
        let certificate = Revocation::verify(raw)?;
        if certificate.identity() != id {
            return Err(Error::KeyMismatch);
        }
        self.update(|p| {
            p.owner_mut(id)?;
            p.retain_revocation(id, raw);
            Ok(())
        })
    }

    /// Import explicit out-of-band evidence. This never creates a contact.
    pub fn import_revoke(&mut self, raw: &[u8]) -> Result<Identity> {
        let certificate = Revocation::verify(raw)?;
        self.import_certificate(&certificate)
    }

    pub fn import_certificate(&mut self, certificate: &Revocation<'_>) -> Result<Identity> {
        let id = certificate.identity();
        self.update(|p| {
            p.retain_revocation(id, certificate.as_bytes());
            Ok(id)
        })
    }
}

#[cfg(test)]
mod tests;
