//! Private client records. Never expose SQLite seed buffers as owned Vecs.

#[cfg(all(target_os = "macos", feature = "secure-enclave"))]
mod enclave;

use super::{ClientStore, Error, Result, changed};
use crate::{KeyUse, Messages, Mode};
use actual_trash_identity::{SignError, Signer, SigningKey87};
use actual_trash_keys::{
    DecapsulationKey1024 as Receiver, EncapsulationKey1024 as Key, Identity, Revocation,
    SigningRequest, VerifyingKey87,
    client::{self, Client},
};
use rusqlite::{Connection, Row, Transaction, params};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// A device-bound key from trusted local storage. The store provisions keys
/// with user presence required. Restoring a database trusts its provenance.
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
    fn from_trusted(vk: Box<VerifyingKey87>, data: Zeroizing<Vec<u8>>) -> Option<Self> {
        (1..=65536)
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
    pub(super) records: Records,
}

pub(super) struct Records {
    contacts: BTreeMap<String, Identity>,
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
        &self.records.contacts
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
    pub fn messages(&self, mode: Mode, now: u64, threshold: u64) -> Messages<'_> {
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

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && !name.contains(char::is_control)
}

fn blob<'a, const N: usize>(row: &'a Row<'_>, column: usize) -> Result<&'a [u8; N]> {
    row.get_ref(column)?
        .as_blob()
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Error::Corrupt)
}

const SIGNERS: &str = "SELECT id,signing_seed,signing_vk,yubikey_serial,yubikey_slot,enclave_key
    FROM owners WHERE (signing_seed IS NOT NULL OR signing_vk IS NOT NULL)";

fn signer(row: &Row<'_>, client: &Client<'_>) -> Result<(Identity, StoredSigner)> {
    let id = Identity::from_bytes(row.get(0)?);
    if is_operator(client, id) {
        return Err(Error::Corrupt);
    }
    let key = if row.get_ref(1)? != rusqlite::types::ValueRef::Null {
        let sk = SigningKey87::from_seed(blob(row, 1)?).map_err(|_| Error::Corrupt)?;
        if Identity::from(sk.verifying_key()) != id {
            return Err(Error::Corrupt);
        }
        StoredSigner::Software(Box::new(sk))
    } else {
        let vk = Box::new(VerifyingKey87::from_bytes(blob(row, 2)?));
        if Identity::from(vk.as_ref()) != id {
            return Err(Error::Corrupt);
        }
        if let Some(serial) = row.get::<_, Option<u32>>(3)? {
            let slot = row.get(4)?;
            if !valid_token(serial, slot) {
                return Err(Error::Corrupt);
            }
            StoredSigner::YubiKey { vk, serial, slot }
        } else {
            let data = Zeroizing::new(row.get::<_, Vec<u8>>(5)?);
            StoredSigner::SecureEnclave(
                SecureEnclaveKey::from_trusted(vk, data).ok_or(Error::Corrupt)?,
            )
        }
    };
    Ok((id, key))
}

pub(super) fn load(db: &Connection, client: &Client<'_>) -> Result<Records> {
    let mut contacts = BTreeMap::new();
    let mut stmt = db.prepare("SELECT nickname, id FROM contacts")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        if !valid_name(&name) {
            return Err(Error::Corrupt);
        }
        contacts.insert(name, Identity::from_bytes(row.get(1)?));
    }

    let mut signers = BTreeMap::new();
    let mut stmt = db.prepare(SIGNERS)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let (id, key) = signer(row, client)?;
        signers.insert(id, key);
    }

    let invalid: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM owners WHERE retention <
             (SELECT count(*) FROM receivers WHERE owner=owners.id AND retired IS NOT NULL))
         OR EXISTS(SELECT 1 FROM receivers WHERE retired > (SELECT generation FROM head))",
        [],
        |r| r.get(0),
    )?;
    if invalid {
        return Err(Error::Corrupt);
    }
    let mut receivers = Vec::new();
    let mut stmt = db.prepare("SELECT owner, ek, seed, retired FROM receivers")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = Identity::from_bytes(row.get(0)?);
        let own = client.snapshot().own.get(&id).ok_or(Error::Corrupt)?;
        let key = Receiver::from_seed(blob(row, 2)?).map_err(|_| Error::Corrupt)?;
        let ek = key.encapsulation_key();
        let retired = row.get::<_, Option<i64>>(3)?.is_some();
        if ek.as_bytes() != blob(row, 1)? || retired != (own.key_use(ek) == KeyUse::Retired) {
            return Err(Error::Corrupt);
        }
        receivers.push((id, Box::new(key)));
    }
    Ok(Records {
        contacts,
        signers,
        receivers,
    })
}

pub(super) fn save_receiver(tx: &Transaction<'_>, id: Identity, key: &Receiver) -> Result<()> {
    // The same public key can have a different ML-KEM rejection seed.
    // Never replace an already stored seed on a retry.
    if tx.execute(
        "INSERT INTO receivers(owner,ek,seed) VALUES(?,?,?)
         ON CONFLICT(owner,ek) DO UPDATE SET retired=NULL WHERE seed=excluded.seed",
        params![
            id.as_bytes(),
            key.encapsulation_key().as_bytes(),
            key.seed()
        ],
    )? != 1
    {
        return Err(Error::KeyMismatch);
    }
    Ok(())
}

fn prune(tx: &Transaction<'_>, id: Identity, keep: u8) -> Result<usize> {
    Ok(tx.execute(
        "DELETE FROM receivers WHERE owner=?1 AND retired IN
           (SELECT retired FROM receivers WHERE owner=?1 AND retired IS NOT NULL
            ORDER BY retired DESC LIMIT -1 OFFSET ?2)",
        params![id.as_bytes(), keep],
    )?)
}

fn limit(db: &Connection, id: Identity) -> Result<u8> {
    Ok(db.query_row(
        "SELECT retention FROM owners WHERE id=?",
        [id.as_bytes()],
        |r| r.get(0),
    )?)
}

// Run after changing either the active or the pending key. A superseded
// pending publication may have reached senders even without local confirmation.
pub(super) fn update_receivers(
    tx: &Transaction<'_>,
    id: Identity,
    pending: Option<&Key>,
) -> Result<()> {
    tx.execute(
        "UPDATE receivers SET retired=CASE
           WHEN ek IS (SELECT active FROM owners WHERE id=?1) OR ek IS ?2 THEN NULL
           ELSE coalesce(retired, (SELECT generation FROM head)) END
         WHERE owner=?1",
        params![id.as_bytes(), pending.map(Key::as_bytes)],
    )?;
    prune(tx, id, limit(tx, id)?)?;
    Ok(())
}

fn is_operator(client: &Client<'_>, id: Identity) -> bool {
    id == client.log_id() || client.policy().witness_ids().any(|key| key == id)
}

impl ClientStore<'_> {
    /// Load all locally held keys and pinned contacts from a single generation.
    /// No read transaction survives the call.
    pub fn local(&self) -> Result<Local<'_>> {
        let tx = self.db.read()?;
        Ok(Local {
            client: &self.client,
            records: load(&tx, &self.client)?,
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
        let (signer, seed, serial, slot, enclave): (&dyn Signer, _, _, _, Option<&[u8]>) =
            match binding {
                Binding::Software(sk) => (sk, Some(sk.seed()), None, None, None),
                Binding::YubiKey(signer, serial, slot) => {
                    if !valid_token(serial, slot) {
                        return Err(Error::InvalidHardwareKey);
                    }
                    (signer, None, Some(serial), Some(slot), None)
                }
                #[cfg(all(target_os = "macos", feature = "secure-enclave"))]
                Binding::SecureEnclave(key) => {
                    enrollment = key.signer(SecureEnclaveKey::ENROLLMENT_REASON);
                    (
                        &enrollment,
                        None,
                        None,
                        None,
                        Some(key.data_representation()),
                    )
                }
            };
        let vk = signer.verifying_key();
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
        if seed.is_none() {
            const CONTEXT: &[u8] = b"actual-trash-v1 local:enroll";
            let challenge = fresh::<32>()?;
            let signature = signer.try_sign(&*challenge, CONTEXT).map_err(sign_error)?;
            vk.verify(&*challenge, CONTEXT, &signature)
                .map_err(|_| Error::Signing("device signature failed verification"))?;
        }
        let public = seed.is_none().then(|| vk.as_bytes());
        self.db.write(|tx| {
            let changed = tx.execute(
                "INSERT INTO owners(id,signing_seed,signing_vk,yubikey_serial,yubikey_slot,enclave_key)
                 VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(id) DO UPDATE SET signing_seed=?2,signing_vk=?3,
                   yubikey_serial=?4,yubikey_slot=?5,enclave_key=?6
                 WHERE (signing_seed IS NULL AND signing_vk IS NULL)
                    OR (signing_seed IS ?2 AND signing_vk IS ?3 AND yubikey_serial IS ?4
                        AND yubikey_slot IS ?5 AND enclave_key IS ?6)",
                params![id.as_bytes(), seed, public, serial, slot, enclave],
            )?;
            if changed == 0 {
                return Err(Error::SigningKeyConflict);
            }
            Ok(())
        })?;
        self.client.register_own(id, None);
        Ok(id)
    }

    /// Load a single signing identity, releasing the transaction before signing.
    pub fn signer(&self, id: Identity) -> Result<StoredSigner> {
        let tx = self.db.read()?;
        let mut stmt = tx.prepare(&format!("{SIGNERS} AND id=?"))?;
        let mut rows = stmt.query([id.as_bytes()])?;
        Ok(signer(rows.next()?.ok_or(Error::MissingSigningKey)?, &self.client)?.1)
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
        self.db.write(|tx| save_receiver(tx, id, key))
    }

    /// Remove one locally stored decryption key from future views, even
    /// before a rotation is confirmed. Keep the public active key and audit
    /// history. Cancel a matching pending submission in the same transaction.
    /// This cannot recall a submitted event or erase previously opened views.
    pub fn discard_receiver(&mut self, id: Identity, ek: &Key) -> Result<()> {
        let own = self
            .client()?
            .snapshot()
            .own
            .get(&id)
            .ok_or(client::Error::UnknownOwner)?;
        let cancel = own.pending.as_ref().and_then(|p| p.ek.as_deref()) == Some(ek);
        self.db.write(|tx| {
            if tx.execute(
                "DELETE FROM receivers WHERE owner=? AND ek=?",
                params![id.as_bytes(), ek.as_bytes()],
            )? == 0
            {
                return Err(Error::MissingReceiver);
            }
            if cancel {
                changed(tx.execute(
                    "UPDATE owners SET pending=NULL WHERE id=? AND pending IS NOT NULL",
                    [id.as_bytes()],
                )?)?;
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
        let tx = self.db.read()?;
        if !self.client.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        limit(&tx, id)
    }

    /// Lowering the limit immediately prunes the oldest retired keys.
    pub fn set_retention(&mut self, id: Identity, keep: u8) -> Result<usize> {
        if !self.client()?.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        self.db.write(|tx| {
            changed(tx.execute(
                "UPDATE owners SET retention=? WHERE id=?",
                params![keep, id.as_bytes()],
            )?)?;
            prune(tx, id, keep)
        })
    }

    /// Discard all retired keys without changing the future retention limit.
    pub fn prune_retired(&mut self, id: Identity) -> Result<usize> {
        if !self.client()?.snapshot().own.contains_key(&id) {
            return Err(client::Error::UnknownOwner.into());
        }
        self.db.write(|tx| prune(tx, id, 0))
    }

    /// Pin an out-of-band identity. A nickname cannot silently change owners.
    /// Names are exact, nonempty UTF-8 with no control characters or
    /// leading or trailing whitespace.
    pub fn pin_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        if !valid_name(name) {
            return Err(Error::InvalidNickname);
        }
        self.db.write(|tx| {
            if tx.execute(
                "INSERT INTO contacts VALUES(?,?) ON CONFLICT(nickname)
                DO UPDATE SET id=excluded.id WHERE id=excluded.id",
                params![name, id.as_bytes()],
            )? != 1
            {
                return Err(Error::ContactConflict);
            }
            Ok(())
        })
    }

    /// Remove only the binding the caller has reviewed.
    pub fn remove_contact(&mut self, name: &str, id: Identity) -> Result<()> {
        self.db.write(|tx| {
            if tx.execute(
                "DELETE FROM contacts WHERE nickname=? AND id=?",
                params![name, id.as_bytes()],
            )? != 1
            {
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
