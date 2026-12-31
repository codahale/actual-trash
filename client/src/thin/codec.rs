//! Canonical trusted profile. The replaceable pin certificate and frontier
//! live outside this payload. Counts and lengths are big-endian u64s, maps
//! and sets are strictly ordered, and a shared owner certificate occurs once.
use super::{
    Coverage, Deployment, Entry, Error, Flags, Freshness, Identity, Key, Leaf, Owner, Pin, Pins,
    Profile, Receiver, Result, SavedSigner, Status, Value, VerifyingKey87,
};
use actual_trash_identity::pkh_kem;
use actual_trash_keys::{
    DecapsulationKey1024, Event, VerifiedEvent, certificate::WITNESS_MAX_AGE, leaf_hash,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use zeroize::Zeroizing;

fn length(n: usize) -> [u8; 8] {
    (n as u64).to_be_bytes()
}

fn optional(value: Option<u64>, emit: &mut impl FnMut(&[u8])) {
    emit(&[u8::from(value.is_some())]);
    if let Some(n) = value {
        emit(&n.to_be_bytes());
    }
}

fn coverage(record: &Coverage, scratch: &mut Vec<u8>, emit: &mut impl FnMut(&[u8])) {
    optional(record.size, emit);
    if let Some(entry) = &record.entry {
        scratch.clear();
        entry.leaf.encode_prior(scratch);
        emit(scratch);
        if let Some(key) = &entry.key {
            emit(key.as_bytes());
        }
    }
    emit(&[match record.freshness.status {
        None => 0,
        Some(Status::Verified) => 1,
        Some(Status::ClockError) => 2,
        Some(Status::StaleCheckpoint) => 3,
    }]);
    optional(record.freshness.observed, emit);
    optional(record.freshness.local, emit);
}

fn fields(profile: &Profile, checkpoints: &BTreeMap<&[u8], usize>, mut emit: impl FnMut(&[u8])) {
    optional(profile.pin.highest, &mut emit);
    emit(&[u8::from(profile.pin.reset)]);
    emit(&length(profile.names.len()));
    for (name, id) in &profile.names {
        emit(&length(name.len()));
        emit(name.as_bytes());
        emit(id.as_bytes());
    }
    emit(&length(profile.revocations.len()));
    for (id, certificates) in &profile.revocations {
        emit(id.as_bytes());
        emit(&length(certificates.len()));
        for raw in certificates {
            emit(raw);
        }
    }
    let mut scratch = Vec::new();
    emit(&length(profile.contacts.len()));
    for (id, contact) in &profile.contacts {
        emit(id.as_bytes());
        coverage(contact, &mut scratch, &mut emit);
    }
    emit(&length(checkpoints.len()));
    for cert in checkpoints.keys() {
        emit(&length(cert.len()));
        emit(cert);
    }
    emit(&length(profile.owners.len()));
    for (id, owner) in &profile.owners {
        emit(id.as_bytes());
        coverage(&owner.audit, &mut scratch, &mut emit);
        emit(&length(
            owner.checkpoint.as_deref().map_or(0, |c| checkpoints[c]),
        ));
        emit(&owner.pending.to_be_bytes());
        emit(&[u8::from(owner.recovery)]);
        emit(&[u8::from(owner.authorized_encryption)]);
        emit(&length(owner.publications.len()));
        for (hash, flags) in &owner.publications {
            emit(hash);
            emit(&[u8::from(flags.authorized)
                | u8::from(flags.included) << 1
                | u8::from(flags.effective) << 2]);
        }
        emit(&length(owner.unresolved.len()));
        for (index, hash) in &owner.unresolved {
            emit(&index.to_be_bytes());
            emit(hash);
        }
        emit(&length(owner.retries.len()));
        for (hash, raw) in &owner.retries {
            emit(hash);
            emit(raw);
        }
        match &owner.signer {
            None => emit(&[0]),
            Some(SavedSigner::Software(seed)) => {
                emit(&[1]);
                emit(&**seed);
            }
            Some(SavedSigner::Token(key, serial, slot)) => {
                emit(&[2]);
                emit(key.as_bytes());
                emit(&serial.to_be_bytes());
                emit(&[*slot]);
            }
            Some(SavedSigner::Enclave(key, data)) => {
                emit(&[3]);
                emit(key.as_bytes());
                emit(&length(data.len()));
                emit(data);
            }
        }
        emit(&[owner.retention]);
        emit(&length(owner.receivers.len()));
        for receiver in &owner.receivers {
            emit(receiver.key.as_bytes());
            emit(&*receiver.seed);
            optional(receiver.retired, &mut emit);
        }
    }
}

pub(super) fn encode(profile: &Profile) -> Zeroizing<Vec<u8>> {
    let mut checkpoints: BTreeMap<_, _> = profile
        .owners
        .values()
        .filter_map(|owner| Some((owner.checkpoint.as_deref()?, 0)))
        .collect();
    for (index, slot) in checkpoints.values_mut().enumerate() {
        *slot = index + 1;
    }
    // Don't leave secret seeds in old allocations during growth.
    let mut size = 0;
    fields(profile, &checkpoints, |part| size += part.len());
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    fields(profile, &checkpoints, |part| bytes.extend_from_slice(part));
    bytes
}

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Corrupt)
}

fn insert<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, value: V) -> Result<()> {
    require(map.last_key_value().is_none_or(|(last, _)| *last < key))?;
    map.insert(key, value);
    Ok(())
}

struct Checkpoint {
    bytes: Arc<[u8]>,
    size: u64,
    used: bool,
}

struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error::Corrupt)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }

    fn flag(&mut self) -> Result<bool> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Corrupt),
        }
    }

    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(*self.take()?))
    }

    fn optional(&mut self) -> Result<Option<u64>> {
        self.flag()?.then(|| self.number()).transpose()
    }

    fn index(&mut self) -> Result<usize> {
        usize::try_from(self.number()?).map_err(|_| Error::Corrupt)
    }

    // Never allocate from a claimed count. Check the minimum record width
    // against remaining input and consume each field before inserting it.
    fn count(&mut self, width: usize) -> Result<usize> {
        let n = self.index()?;
        require(n <= self.0.len() / width)?;
        Ok(n)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.index()?;
        let (bytes, rest) = self.0.split_at_checked(len).ok_or(Error::Corrupt)?;
        self.0 = rest;
        Ok(bytes)
    }

    fn identity(&mut self) -> Result<Identity> {
        Ok(Identity::from_bytes(*self.take()?))
    }

    fn key(&mut self) -> Result<Box<Key>> {
        Key::from_bytes(self.take()?)
            .map(Box::new)
            .map_err(|_| Error::Corrupt)
    }

    fn event(&mut self, id: Identity, revoke: bool) -> Result<VerifiedEvent<'a>> {
        let (event, rest) = Event::decode(self.0)
            .map_err(|_| Error::Corrupt)?
            .ok_or(Error::Corrupt)?;
        self.0 = rest;
        require(event.identity() == id && event.is_revoke() == revoke)?;
        event.verify().map_err(|_| Error::Corrupt)
    }

    fn coverage(&mut self, id: Identity, profile: &Profile) -> Result<Coverage> {
        let size = self.optional()?;
        require(size <= profile.pin.highest)?;
        let entry = if let Some(size) = size {
            let leaf = Leaf::decode_prior(id, size, &mut self.0).map_err(|_| Error::Corrupt)?;
            let key = match leaf.value {
                Value::Active {
                    ek_hash: Some(hash),
                    ..
                } => {
                    let key = self.key()?;
                    require(pkh_kem(&key) == hash)?;
                    Some(key)
                }
                Value::Revoked { .. } => {
                    // Independent evidence may be a different valid signature.
                    require(profile.revocations.contains_key(&id))?;
                    None
                }
                _ => None,
            };
            Some(Entry { leaf, key })
        } else {
            None
        };
        let status = match self.byte()? {
            0 => None,
            1 => Some(Status::Verified),
            2 => Some(Status::ClockError),
            3 => Some(Status::StaleCheckpoint),
            _ => return Err(Error::Corrupt),
        };
        let observed = self.optional()?;
        let local = self.optional()?;
        require(status.is_some() == size.is_some() && observed.is_some() == local.is_some())?;
        if let (Some(signed), Some(now)) = (observed, local) {
            require(
                now.checked_sub(signed)
                    .is_some_and(|age| age <= WITNESS_MAX_AGE),
            )?;
        }
        require(status != Some(Status::Verified) || observed.is_some())?;
        Ok(Coverage {
            size,
            entry,
            freshness: Freshness {
                status,
                observed,
                local,
            },
        })
    }

    fn checkpoints(&mut self, pins: &Pins<'_>) -> Result<Vec<Checkpoint>> {
        let mut certs = Vec::new();
        let mut previous = None;
        for _ in 0..self.count(8)? {
            let raw = self.bytes()?;
            require(
                certs
                    .last()
                    .is_none_or(|c: &Checkpoint| c.bytes.as_ref() < raw),
            )?;
            let cert = pins.verify(raw).map_err(|_| Error::Corrupt)?;
            // For one pinned log, certificate order starts with tree size.
            if let Some(old) = &previous {
                cert.body()
                    .check_successor(old)
                    .map_err(|_| Error::Corrupt)?;
            }
            previous = Some(cert.body().clone());
            certs.push(Checkpoint {
                bytes: raw.into(),
                size: cert.body().tree_size(),
                used: false,
            });
        }
        Ok(certs)
    }

    fn signer(&mut self, id: Identity) -> Result<Option<SavedSigner>> {
        let signer = match self.byte()? {
            0 => return Ok(None),
            1 => SavedSigner::Software(Zeroizing::new(*self.take()?)),
            2 => SavedSigner::Token(
                Box::new(VerifyingKey87::from_bytes(self.take()?)),
                u32::from_be_bytes(*self.take()?),
                self.byte()?,
            ),
            3 => {
                let key = Box::new(VerifyingKey87::from_bytes(self.take()?));
                let data = self.bytes()?;
                require((1..=super::SecureEnclaveKey::MAX_SIZE).contains(&data.len()))?;
                SavedSigner::Enclave(key, Zeroizing::new(data.to_vec()))
            }
            _ => return Err(Error::Corrupt),
        };
        signer.expand(id)?;
        Ok(Some(signer))
    }

    fn owner(
        &mut self,
        id: Identity,
        profile: &Profile,
        certs: &mut [Checkpoint],
    ) -> Result<Owner> {
        let audit = self.coverage(id, profile)?;
        if let Some(contact) = profile.contacts.get(&id)
            && contact.size == audit.size
        {
            require(contact.entry == audit.entry)?;
        }
        let index = self.index()?;
        let pending = self.number()?;
        let highest = profile.pin.highest.unwrap_or_default();
        require(pending == 0 || (pending > audit.size.unwrap_or_default() && pending <= highest))?;
        let mut owner = Owner {
            audit,
            pending,
            recovery: self.flag()?,
            authorized_encryption: self.flag()?,
            ..Owner::default()
        };
        owner.checkpoint = match index {
            0 => {
                // Only a surviving audit checkpoint can carry verified
                // times across a reset to the empty replay base.
                require(owner.audit.size.is_none() && owner.audit.freshness.observed.is_none())?;
                None
            }
            n => {
                let cert = certs.get_mut(n - 1).ok_or(Error::Corrupt)?;
                require(
                    Some(cert.size) <= profile.pin.highest && owner.accepts_checkpoint(cert.size),
                )?;
                cert.used = true;
                Some(cert.bytes.clone())
            }
        };
        self.publications(&mut owner, highest)?;
        self.keyring(&mut owner, id, highest)?;
        Ok(owner)
    }

    fn publications(&mut self, owner: &mut Owner, highest: u64) -> Result<()> {
        // Recovery from genesis retains prior flags and unresolved indices.
        let limit = if owner.recovery {
            highest
        } else {
            owner
                .audit
                .entry
                .as_ref()
                .map_or(0, |entry| entry.leaf.modified)
        };
        let mut unknown = BTreeSet::new();
        for _ in 0..self.count(65)? {
            let hash = *self.take()?;
            let bits = self.byte()?;
            let flags = Flags {
                authorized: bits & 1 != 0,
                included: bits & 2 != 0,
                effective: bits & 4 != 0,
            };
            require(
                bits < 8
                    && (flags.authorized || flags.included)
                    && (!flags.effective || flags.included),
            )?;
            require(!flags.included || limit > 0)?;
            if !flags.authorized {
                unknown.insert(hash);
            }
            insert(&mut owner.publications, hash, flags)?;
        }
        if let Some(Value::Active { hash, .. }) =
            owner.audit.entry.as_ref().map(|entry| entry.leaf.value)
        {
            require(
                owner
                    .publications
                    .get(&hash)
                    .is_some_and(|flags| flags.effective),
            )?;
        }
        for _ in 0..self.count(72)? {
            let index = self.number()?;
            let hash = *self.take()?;
            require(index < limit)?;
            require(
                owner
                    .unresolved
                    .last()
                    .is_none_or(|(last, _)| *last < index),
            )?;
            require(
                owner
                    .publications
                    .get(&hash)
                    .is_some_and(|flags| flags.included),
            )?;
            unknown.remove(&hash);
            owner.unresolved.insert((index, hash));
        }
        require(unknown.is_empty())
    }

    fn keyring(&mut self, owner: &mut Owner, id: Identity, highest: u64) -> Result<()> {
        let mut pending_keys = BTreeSet::new();
        for _ in 0..self.count(64 + Event::SIZES[1])? {
            let hash = *self.take()?;
            let event = self.event(id, false)?;
            let raw = event.event().as_bytes();
            require(
                leaf_hash(raw) == hash
                    && owner.publications.get(&hash).is_some_and(|f| f.authorized),
            )?;
            if let Some(key) = event.encapsulation_key() {
                require(owner.authorized_encryption)?;
                pending_keys.insert(pkh_kem(key));
            }
            insert(&mut owner.retries, hash, raw.to_vec())?;
        }
        owner.signer = self.signer(id)?;
        owner.retention = self.byte()?;
        let mut keys = BTreeSet::new();
        let mut retired_count = 0;
        for _ in 0..self.count(Key::SIZE + 65)? {
            let key = self.key()?;
            let seed = Zeroizing::new(*self.take()?);
            let retired = self.optional()?;
            if let Some(at) = retired {
                retired_count += 1;
                require(at <= highest && retired_count <= usize::from(owner.retention))?;
            }
            let dk = DecapsulationKey1024::from_seed(&seed).map_err(|_| Error::Corrupt)?;
            let hash = pkh_kem(&key);
            require(dk.encapsulation_key() == key.as_ref() && keys.insert(hash))?;
            if pending_keys.remove(&hash)
                || owner.audit.entry.as_ref().and_then(|e| e.key.as_ref()) == Some(&key)
            {
                require(retired.is_none())?;
            }
            owner.receivers.push(Receiver { key, seed, retired });
        }
        require(pending_keys.is_empty())
    }
}

pub(super) fn decode(bytes: &[u8], deployment: &Deployment<'_>) -> Result<Profile> {
    let pins = deployment.pins()?;
    let mut input = Input(bytes);
    let mut profile = Profile {
        pin: Pin {
            highest: input.optional()?,
            reset: input.flag()?,
            ..Pin::default()
        },
        ..Profile::default()
    };
    let mut named = BTreeSet::new();
    for _ in 0..input.count(8 + Identity::SIZE)? {
        let name = std::str::from_utf8(input.bytes()?).map_err(|_| Error::Corrupt)?;
        require(!name.is_empty() && name.trim() == name && !name.contains(char::is_control))?;
        let id = input.identity()?;
        insert(&mut profile.names, name.to_owned(), id)?;
        named.insert(id);
    }
    for _ in 0..input.count(Identity::SIZE + Event::SIZES[0])? {
        let id = input.identity()?;
        let count = input.count(Event::SIZES[0])?;
        require(count > 0)?;
        let mut hashes = BTreeSet::new();
        let mut certificates = Vec::with_capacity(count);
        for _ in 0..count {
            let raw = input.event(id, true)?.event().as_bytes();
            require(hashes.insert(leaf_hash(raw)))?;
            certificates.push(raw.to_vec());
        }
        insert(&mut profile.revocations, id, certificates)?;
    }
    let contacts = input.count(Identity::SIZE)?;
    require(contacts == named.len())?;
    for id in named {
        require(id == input.identity()?)?;
        let contact = input.coverage(id, &profile)?;
        require(contact.size.is_some() || contact.freshness.observed.is_none())?;
        profile.contacts.insert(id, contact);
    }
    let mut certs = input.checkpoints(&pins)?;
    let log_id = Identity::from(pins.log());
    let mut unresolved = BTreeSet::new();
    for _ in 0..input.count(Identity::SIZE)? {
        let id = input.identity()?;
        require(id != log_id && !pins.witnesses().contains_key(&id))?;
        let owner = input.owner(id, &profile, &mut certs)?;
        require(
            owner
                .unresolved
                .iter()
                .all(|&(index, _)| unresolved.insert(index)),
        )?;
        insert(&mut profile.owners, id, owner)?;
    }
    require(input.0.is_empty() && certs.iter().all(|c| c.used))?;
    Ok(profile)
}

#[cfg(test)]
mod tests;
