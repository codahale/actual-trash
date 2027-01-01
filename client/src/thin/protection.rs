//! The input to each decisive check is part of the private profile until
//! the check and any resulting restriction have committed together.

#[cfg(feature = "sync")]
use super::{ClientStore, Openings, VerifiedEvent};
use super::{Error, Identity, Leaf, Profile, Result};
#[cfg(feature = "sync")]
use actual_trash_keys::directory::{Bucket, verify_group};
use actual_trash_keys::{
    Event,
    certificate::Body,
    directory::{OpeningCheck, Prefix, verify_group_with},
};

pub(super) enum Evidence {
    Revocation(Vec<u8>),
    Owner(Box<(OpeningCheck, Leaf, Vec<u8>)>),
    Group(Box<(Body, Prefix, Vec<u8>)>),
}

fn check_position(profile: &mut Profile, id: Identity, modified: u64) {
    if let Some(owner) = profile.owners.get_mut(&id)
        && modified > owner.audit.size.unwrap_or(0)
    {
        owner.pending = owner.pending.max(modified);
    }
}

impl Evidence {
    pub(super) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Revocation(raw) => {
                let mut out = vec![1];
                out.extend_from_slice(raw);
                out
            }
            Self::Owner(input) => {
                let (check, leaf, proof) = input.as_ref();
                let data = check.encode();
                let mut out = vec![2];
                out.extend((data.len() as u16).to_be_bytes());
                out.extend(data);
                out.extend(leaf.id.as_bytes());
                leaf.encode_prior(&mut out);
                out.extend_from_slice(proof);
                out
            }
            Self::Group(input) => {
                // The pin can be lost independently of the recovery intent.
                let (body, group, proof) = input.as_ref();
                let mut out = vec![3];
                out.extend(body.encode());
                out.extend(group.key().as_bytes());
                out.extend_from_slice(proof);
                out
            }
        }
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [1, raw @ ..] => Ok(Self::Revocation(raw.to_vec())),
            [2, a, b, rest @ ..] => {
                let len = usize::from(u16::from_be_bytes([*a, *b]));
                let (data, rest) = rest.split_at_checked(len).ok_or(Error::Corrupt)?;
                let check = OpeningCheck::decode(data)?;
                let (id, mut proof) = rest.split_first_chunk().ok_or(Error::Corrupt)?;
                let leaf = Leaf::decode_prior(Identity::from_bytes(*id), u64::MAX, &mut proof)?;
                Ok(Self::Owner(Box::new((check, leaf, proof.to_vec()))))
            }
            [3, rest @ ..] => {
                let len = Body::framed_len(rest).map_err(|_| Error::Corrupt)?;
                let (encoded, rest) = rest.split_at_checked(len).ok_or(Error::Corrupt)?;
                let body = Body::parse(encoded).map_err(|_| Error::Corrupt)?;
                let (key, proof) = rest.split_first_chunk().ok_or(Error::Corrupt)?;
                let group = Prefix::new(
                    Identity::from_bytes(*key),
                    body.population().depth().saturating_sub(5),
                )?;
                if group.key().as_bytes() != key {
                    return Err(Error::Corrupt);
                }
                Ok(Self::Group(Box::new((body, group, proof.to_vec()))))
            }
            _ => Err(Error::Corrupt),
        }
    }

    pub(super) fn apply(&self, profile: &mut Profile) -> bool {
        match self {
            Self::Revocation(raw) => {
                let Ok(event) = Event::parse(raw) else {
                    return false;
                };
                let id = event.identity();
                if !event.is_revoke() || event.verify().is_err() {
                    return false;
                }
                if profile.contacts.contains_key(&id) || profile.owners.contains_key(&id) {
                    profile
                        .revocations
                        .entry(id)
                        .or_insert_with(|| vec![raw.clone()]);
                }
            }
            Self::Owner(input) => {
                let (check, leaf, proof) = input.as_ref();
                if check.verify(leaf, proof).is_err() {
                    return false;
                }
                check_position(profile, leaf.id, leaf.modified);
            }
            Self::Group(input) => {
                let (body, group, proof) = input.as_ref();
                return verify_group_with(
                    body.tree_size(),
                    body.directory_root(),
                    body.population(),
                    *group,
                    proof,
                    |id, modified| check_position(profile, id, modified),
                )
                .is_ok();
            }
        }
        true
    }
}

#[cfg(feature = "sync")]
impl ClientStore<'_> {
    fn protect(&mut self, evidence: Evidence) -> Result<bool> {
        let _guard = self.storage.acquire()?;
        self.storage.save(&self.profile, Some(&evidence))?;
        let mut next = self.profile.clone();
        let verified = evidence.apply(&mut next);
        #[cfg(test)]
        if tests::CRASH.with(|flag| flag.get()) {
            assert!(verified);
            std::process::exit(73);
        }
        if let Err(e) = self.storage.save(&next, None) {
            self.storage.invalidate();
            return Err(e);
        }
        self.profile = next;
        Ok(verified)
    }

    pub(super) fn verify_event<'a>(&mut self, event: Event<'a>) -> Result<VerifiedEvent<'a>> {
        if event.is_revoke() {
            let id = event.identity();
            if (self.profile.contacts.contains_key(&id) || self.profile.owners.contains_key(&id))
                && !self.profile.revocations.contains_key(&id)
            {
                let valid = self.protect(Evidence::Revocation(event.as_bytes().to_vec()))?;
                if !valid {
                    return Err(Error::InvalidEvent);
                }
            } else {
                let _guard = self.storage.serial()?;
                return Ok(event.verify()?);
            }
        }
        Ok(event.verify()?)
    }

    pub(super) fn open_group(
        &mut self,
        body: &Body,
        group: Prefix,
        proof: &[u8],
    ) -> Result<Vec<Bucket>> {
        // DISPLACED always carries the full fingerprint verbatim. Only
        // skip the durable intent when no local owner can be exposed.
        // A byte match alone never establishes an owner's position.
        let _guard;
        if body.population().depth() >= 2
            && !self.profile.owners.is_empty()
            && proof
                .array_windows::<64>()
                .any(|id| self.profile.owners.contains_key(&Identity::from_bytes(*id)))
        {
            if !self.protect(Evidence::Group(Box::new((
                body.clone(),
                group,
                proof.to_vec(),
            ))))? {
                return Err(Error::InvalidProof);
            }
        } else {
            _guard = self.storage.serial()?;
        }
        Ok(verify_group(
            body.tree_size(),
            body.directory_root(),
            body.population(),
            group,
            proof,
        )?)
    }

    pub(super) fn open_leaf(
        &mut self,
        openings: &mut Openings,
        leaf: &Leaf,
        mut proof: &[u8],
    ) -> Result<()> {
        let _guard;
        if self.profile.owners.contains_key(&leaf.id) {
            leaf.validate(u64::MAX)?;
            let check = openings.opening_check(leaf.id)?;
            if !self.protect(Evidence::Owner(Box::new((check, *leaf, proof.to_vec()))))? {
                return Err(Error::InvalidProof);
            }
        } else {
            _guard = self.storage.serial()?;
        }
        openings.verify(leaf, &mut proof)?;
        if !proof.is_empty() {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "sync"))]
mod tests;
