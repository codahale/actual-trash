//! The private payload is independent of its on-disk protection envelope.
//! Each record is a one-byte tag, a big-endian u64 length and its fields.
use super::{Error, Result, local, view::View};
use actual_trash_keys::{
    DecapsulationKey1024 as Receiver, EncapsulationKey1024 as Key, Event, Identity, State,
    VerifyingKey87,
    checkpoint::WitnessedCheckpoint,
    client::{Freshness, OwnIdentity, Pending, Reason, Snapshot, Update},
    tlog::{Hash, leaf_hash},
};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

const CHECKPOINT: u8 = 1;
const FRESHNESS: u8 = 2;
const VERIFIED_TIME: u8 = 3;
const IMPORTED: u8 = 4;
const OWNER: u8 = 5;
const PENDING: u8 = 6;
const AUTHORIZATION: u8 = 7;
const ALERT: u8 = 8;
const SIGNER: u8 = 9;
const RECEIVER: u8 = 10;
const CONTACT: u8 = 11;

#[derive(Clone, Default)]
pub(super) struct Profile {
    pub owners: BTreeMap<Identity, Owner>,
    pub contacts: BTreeMap<String, Identity>,
    pub imported: BTreeSet<Identity>,
    checkpoint: Option<Vec<u8>>,
    pub freshness: Option<Freshness>,
    verified: Option<u64>,
}

#[derive(Clone, PartialEq)]
pub(super) enum Signer {
    Software(Zeroizing<[u8; 32]>),
    Token(Box<VerifyingKey87>, u32, u8),
    Enclave(Box<VerifyingKey87>, Zeroizing<Vec<u8>>),
}

#[derive(Clone)]
pub(super) struct SavedKey {
    pub ek: Box<Key>,
    pub seed: Zeroizing<[u8; 64]>,
    // Zero denotes an active or pending key.
    pub retired: u64,
}

#[derive(Clone)]
pub(super) struct Owner {
    pub state: OwnIdentity,
    pub raw: Option<Vec<u8>>,
    pub signer: Option<Signer>,
    pub retention: u8,
    pub receivers: Vec<SavedKey>,
}

impl Default for Owner {
    fn default() -> Self {
        Self {
            state: OwnIdentity::default(),
            raw: None,
            signer: None,
            retention: 2,
            receivers: Vec::new(),
        }
    }
}

impl Owner {
    pub fn save(&mut self, key: &Receiver) -> Result<()> {
        let ek = key.encapsulation_key();
        match self
            .receivers
            .binary_search_by_key(&ek.as_bytes(), |k| k.ek.as_bytes())
        {
            Ok(i) => {
                // A retry must preserve the rejection seed as well as the public key.
                if &*self.receivers[i].seed != key.seed() {
                    return Err(Error::KeyMismatch);
                }
                self.receivers[i].retired = 0;
            }
            Err(i) => self.receivers.insert(
                i,
                SavedKey {
                    ek: Box::new(ek.clone()),
                    seed: Zeroizing::new(*key.seed()),
                    retired: 0,
                },
            ),
        }
        Ok(())
    }

    fn read_receiver(&mut self, field: &mut &[u8], generation: u64) -> Result<()> {
        let ek = key(field)?;
        let retired = number(field)?;
        if retired > generation
            || self.receivers.len() >= self.retention as usize + 2
            || self
                .receivers
                .last()
                .is_some_and(|k| k.ek.as_bytes() >= ek.as_bytes())
        {
            return Err(Error::Corrupt);
        }
        self.receivers.push(SavedKey {
            ek,
            retired,
            seed: Zeroizing::new(*take(field)?),
        });
        Ok(())
    }

    pub fn prune(&mut self, keep: u8) -> usize {
        let mut retired: Vec<_> = self
            .receivers
            .iter()
            .map(|k| k.retired)
            .filter(|&n| n != 0)
            .collect();
        let remove = retired.len().saturating_sub(keep as usize);
        if remove != 0 {
            retired.sort_unstable();
            self.receivers
                .retain(|k| k.retired == 0 || k.retired > retired[remove - 1]);
        }
        remove
    }

    pub fn reconcile(&mut self, generation: u64) {
        for key in &mut self.receivers {
            if self.state.key_use(&key.ek) != actual_trash_keys::client::KeyUse::Retired {
                key.retired = 0;
            } else if key.retired == 0 {
                key.retired = generation;
            }
        }
        self.prune(self.retention);
    }
}

fn take<'a, const N: usize>(data: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (chunk, rest) = data.split_first_chunk().ok_or(Error::Corrupt)?;
    *data = rest;
    Ok(chunk)
}

fn number(data: &mut &[u8]) -> Result<u64> {
    Ok(u64::from_be_bytes(*take(data)?))
}

fn identity(data: &mut &[u8]) -> Result<Identity> {
    Ok(Identity::from_bytes(*take(data)?))
}

fn key(data: &mut &[u8]) -> Result<Box<Key>> {
    Key::from_bytes(take(data)?)
        .map(Box::new)
        .map_err(|_| Error::Corrupt)
}

impl Signer {
    fn decode(field: &mut &[u8]) -> Result<Self> {
        let [kind] = *take(field)?;
        match kind {
            0 => Ok(Self::Software(Zeroizing::new(*take(field)?))),
            1 => Ok(Self::Token(
                Box::new(VerifyingKey87::from_bytes(take(field)?)),
                u32::from_be_bytes(*take(field)?),
                take::<1>(field)?[0],
            )),
            2 => {
                let vk = Box::new(VerifyingKey87::from_bytes(take(field)?));
                if !(1..=local::SecureEnclaveKey::MAX_SIZE).contains(&field.len()) {
                    return Err(Error::Corrupt);
                }
                Ok(Self::Enclave(
                    vk,
                    Zeroizing::new(std::mem::take(field).to_vec()),
                ))
            }
            _ => Err(Error::Corrupt),
        }
    }
}

fn pending(id: Identity, raw: &[u8]) -> Result<Pending> {
    let event = Event::parse(raw).map_err(|_| Error::Corrupt)?;
    if event.is_revoke() || event.identity() != id {
        return Err(Error::Corrupt);
    }
    let verified = event.verify().map_err(|_| Error::Corrupt)?;
    Ok(Pending {
        leaf_hash: leaf_hash(raw),
        ek: verified.encapsulation_key().cloned().map(Box::new),
    })
}

const STATUSES: [Freshness; 6] = [
    Freshness::Verified,
    Freshness::NotFresh(Reason::WitnessShortfall),
    Freshness::NotFresh(Reason::WitnessLag),
    Freshness::NotFresh(Reason::BudgetDeferred),
    Freshness::NotFresh(Reason::WitnessLagDeferred),
    Freshness::NotFresh(Reason::NoWitnesses),
];

impl Profile {
    pub fn owner(&mut self, id: Identity) -> Result<&mut Owner> {
        self.owners.get_mut(&id).ok_or(Error::Corrupt)
    }

    pub fn apply(&mut self, update: &Update, generation: u64) -> Result<()> {
        self.checkpoint = Some(update.checkpoint.clone());
        self.freshness = Some(update.freshness);
        self.verified = update.last_verified_sync_time;
        for (&id, change) in &update.own {
            let owner = self.owner(id)?;
            if let Some(promotion) = &change.promotion {
                if owner.state.pending.as_ref() != Some(promotion) {
                    return Err(Error::Corrupt);
                }
                owner.state.active = promotion.ek.clone();
                owner.state.pending = None;
                owner.raw = None;
                owner.reconcile(generation);
            }
            owner.state.unreviewed.extend(&change.alerts);
        }
        Ok(())
    }

    fn records(&self, mut record: impl FnMut(u8, &[&[u8]])) {
        if let Some(cp) = &self.checkpoint {
            record(CHECKPOINT, &[cp]);
        }
        if let Some(status) = self.freshness {
            record(
                FRESHNESS,
                &[&[STATUSES.iter().position(|s| *s == status).unwrap() as u8]],
            );
        }
        if let Some(time) = self.verified {
            record(VERIFIED_TIME, &[&time.to_be_bytes()]);
        }
        for id in &self.imported {
            record(IMPORTED, &[id.as_bytes()]);
        }
        for (id, o) in &self.owners {
            let id = id.as_bytes();
            let active = o
                .state
                .active
                .as_ref()
                .map_or(&[][..], |k| k.as_bytes().as_slice());
            record(OWNER, &[id, &[o.retention], active]);
            if let Some(raw) = &o.raw {
                record(PENDING, &[id, raw]);
            }
            for hash in &o.state.authorized {
                record(AUTHORIZATION, &[id, hash]);
            }
            for (index, hash) in &o.state.unreviewed {
                record(ALERT, &[id, &index.to_be_bytes(), hash]);
            }
            match &o.signer {
                None => (),
                Some(Signer::Software(seed)) => record(SIGNER, &[id, &[0], &**seed]),
                Some(Signer::Token(vk, serial, slot)) => record(
                    SIGNER,
                    &[id, &[1], vk.as_bytes(), &serial.to_be_bytes(), &[*slot]],
                ),
                Some(Signer::Enclave(vk, data)) => record(SIGNER, &[id, &[2], vk.as_bytes(), data]),
            }
            for k in &o.receivers {
                record(
                    RECEIVER,
                    &[id, k.ek.as_bytes(), &k.retired.to_be_bytes(), &*k.seed],
                );
            }
        }
        for (name, id) in &self.contacts {
            record(CONTACT, &[id.as_bytes(), name.as_bytes()]);
        }
    }

    pub fn encode(&self, binding: &Hash, view: View) -> Zeroizing<Vec<u8>> {
        // Pre-size the private buffer to avoid leaving seeds in old allocations.
        let mut size = 64 + 8 + 8 + 64;
        self.records(|_, fields| size += 9 + fields.iter().map(|f| f.len()).sum::<usize>());
        let mut data = Zeroizing::new(Vec::with_capacity(size));
        data.extend_from_slice(binding);
        data.extend_from_slice(&view.generation.to_be_bytes());
        data.extend_from_slice(&view.length.to_be_bytes());
        data.extend_from_slice(&view.digest);
        self.records(|tag, fields| {
            data.push(tag);
            let len = fields.iter().map(|f| f.len() as u64).sum::<u64>();
            data.extend_from_slice(&len.to_be_bytes());
            for f in fields {
                data.extend_from_slice(f);
            }
        });
        data
    }

    pub fn decode(mut data: &[u8], binding: &Hash, generation: u64) -> Result<(Self, View)> {
        if take(&mut data)? != binding {
            return Err(Error::Configuration);
        }
        let view = View {
            generation: number(&mut data)?,
            length: number(&mut data)?,
            digest: *take(&mut data)?,
        };
        if view.generation > generation {
            return Err(Error::Corrupt);
        }
        let mut profile = Self::default();
        let mut alerts = BTreeSet::new();
        while !data.is_empty() {
            let [tag] = *take(&mut data)?;
            let len = usize::try_from(number(&mut data)?).map_err(|_| Error::Corrupt)?;
            let (mut field, rest) = data.split_at_checked(len).ok_or(Error::Corrupt)?;
            data = rest;
            match tag {
                CHECKPOINT
                    if profile.checkpoint.is_none() && len <= WitnessedCheckpoint::MAX_SIZE =>
                {
                    profile.checkpoint = Some(field.to_vec());
                    continue;
                }
                FRESHNESS if profile.freshness.is_none() => {
                    profile.freshness = Some(
                        *STATUSES
                            .get(take::<1>(&mut field)?[0] as usize)
                            .ok_or(Error::Corrupt)?,
                    )
                }
                VERIFIED_TIME if profile.verified.is_none() => {
                    profile.verified = Some(number(&mut field)?)
                }
                IMPORTED => {
                    if !profile.imported.insert(identity(&mut field)?) {
                        return Err(Error::Corrupt);
                    }
                }
                OWNER => {
                    let id = identity(&mut field)?;
                    let mut owner = Owner {
                        retention: take::<1>(&mut field)?[0],
                        ..Owner::default()
                    };
                    if !field.is_empty() {
                        owner.state.active = Some(key(&mut field)?);
                    }
                    if profile.owners.insert(id, owner).is_some() {
                        return Err(Error::Corrupt);
                    }
                }
                PENDING => {
                    let id = identity(&mut field)?;
                    let owner = profile.owner(id)?;
                    if owner.raw.is_some() {
                        return Err(Error::Corrupt);
                    }
                    owner.state.pending = Some(pending(id, field)?);
                    owner.raw = Some(field.to_vec());
                    continue;
                }
                AUTHORIZATION => {
                    let owner = profile.owner(identity(&mut field)?)?;
                    if !owner.state.authorized.insert(*take(&mut field)?) {
                        return Err(Error::Corrupt);
                    }
                }
                ALERT => {
                    let owner = profile.owner(identity(&mut field)?)?;
                    let index = number(&mut field)?;
                    if !alerts.insert(index) {
                        return Err(Error::Corrupt);
                    }
                    owner.state.unreviewed.insert(index, *take(&mut field)?);
                }
                SIGNER => {
                    let owner = profile.owner(identity(&mut field)?)?;
                    if owner.signer.is_some() {
                        return Err(Error::Corrupt);
                    }
                    owner.signer = Some(Signer::decode(&mut field)?);
                }
                RECEIVER => {
                    let owner = profile.owner(identity(&mut field)?)?;
                    owner.read_receiver(&mut field, generation)?;
                }
                CONTACT => {
                    let id = identity(&mut field)?;
                    let name = std::str::from_utf8(field).map_err(|_| Error::Corrupt)?;
                    if !local::valid_name(name)
                        || profile.contacts.insert(name.into(), id).is_some()
                    {
                        return Err(Error::Corrupt);
                    }
                    continue;
                }
                _ => return Err(Error::Corrupt),
            }
            if !field.is_empty() {
                return Err(Error::Corrupt);
            }
        }
        Ok((profile, view))
    }

    pub fn restore(&self, state: &mut Snapshot, threshold: usize) -> Result<()> {
        let witnessed = threshold != 0;
        if self.verified.is_some() && !witnessed {
            return Err(Error::Corrupt);
        }
        let valid = match self.freshness {
            None => self.checkpoint.is_none(),
            Some(Freshness::NotFresh(Reason::BudgetDeferred)) => true,
            Some(Freshness::NotFresh(Reason::WitnessLagDeferred)) => witnessed,
            _ if self.checkpoint.is_none() => false,
            Some(Freshness::Verified) => witnessed && self.verified.is_some(),
            Some(Freshness::NotFresh(Reason::WitnessLag | Reason::WitnessShortfall)) => witnessed,
            Some(Freshness::NotFresh(Reason::NoWitnesses)) => !witnessed,
        };
        if !valid {
            return Err(Error::Corrupt);
        }
        state.checkpoint = self.checkpoint.clone();
        state.freshness = self.freshness;
        state.last_verified_sync_time = self.verified;
        state.imported.clone_from(&self.imported);
        for (&id, owner) in &self.owners {
            let own = &owner.state;
            if let Some(p) = &own.pending
                && (!own.authorized.contains(&p.leaf_hash)
                    || matches!(state.identities.get(&id),
                        Some(State::Active { leaf_hash, .. }) if *leaf_hash == p.leaf_hash))
            {
                return Err(Error::Corrupt);
            }
            if own
                .unreviewed
                .last_key_value()
                .is_some_and(|(i, _)| *i >= state.frontier.size())
            {
                return Err(Error::Corrupt);
            }
            state.own.insert(id, own.clone());
        }
        Ok(())
    }
}
