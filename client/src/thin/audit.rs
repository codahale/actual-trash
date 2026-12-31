//! Replay one owner history from the completed audit (§8.2.2).
//! Keep only the resulting entry, distinct publication effects and new alerts.
//! Revocations have their own commit boundary inside `verify_event`.

use super::{AuditReport, ClientStore, Entry, Error, Owner, Result, Status, Value, net};
use actual_trash_https::Session;
use actual_trash_keys::{Event, Identity, VerifiedEvent, directory::Effect, leaf_hash, tlog::Hash};
use std::collections::BTreeMap;

struct Replay {
    entry: Entry,
    start: u64,
    end: u64,
    publications: BTreeMap<Hash, bool>,
    unknown: Vec<(u64, Hash)>,
}

impl Replay {
    fn new(owner: &Owner, id: Identity, target: &Entry, size: u64) -> Result<Self> {
        let start = owner.audit.size.unwrap_or(0);
        let entry = owner
            .audit
            .entry
            .clone()
            .unwrap_or_else(|| Entry::empty(id));
        let end = target.leaf.modified;
        target.leaf.validate(size)?;
        if start > size || target.leaf.id != id || end < owner.pending {
            return Err(Error::InvalidProof);
        }
        if end <= start {
            if *target != entry || owner.pending != 0 {
                return Err(Error::InvalidProof);
            }
        } else if owner.pending == 0 || target.leaf.head == entry.leaf.head {
            return Err(Error::InvalidProof);
        }
        Ok(Self {
            entry,
            start,
            end,
            publications: BTreeMap::new(),
            unknown: Vec::new(),
        })
    }

    fn append(&mut self, owner: &Owner, index: u64, verified: &VerifiedEvent<'_>) -> Result<()> {
        // Leaf::apply checks the identity and strict ordering after the
        // first record. The completed checkpoint may be ahead of that leaf.
        if index < self.start || index >= self.end {
            return Err(Error::InvalidProof);
        }
        let effect = self.entry.leaf.apply(index, verified)?;
        if effect == Effect::RepeatedRevoke {
            return Err(Error::InvalidProof);
        }
        let effective = effect == Effect::Effective;
        if effective {
            self.entry.key = verified.encapsulation_key().cloned().map(Box::new);
        }
        let event = verified.event();
        if !event.is_revoke() {
            let hash = leaf_hash(event.as_bytes());
            *self.publications.entry(hash).or_default() |= effective;
            if !owner.publications.get(&hash).is_some_and(|f| f.authorized)
                && !owner.unresolved.contains(&(index, hash))
            {
                self.unknown.push((index, hash));
            }
        }
        Ok(())
    }
}

pub(super) async fn audit(
    store: &mut ClientStore<'_>,
    session: &Session<'_>,
    id: Identity,
    target: Entry,
    clock: &dyn Fn() -> Option<u64>,
    sample: Option<u64>,
) -> Result<AuditReport> {
    let pinned = store
        .profile
        .pin
        .certificate
        .clone()
        .ok_or(Error::PinLost)?;
    let checkpoint = store.deployment.pins()?.verify(&pinned)?;
    let size = checkpoint.body().tree_size();
    let owner = store.profile.owners.get(&id).ok_or(Error::UnknownOwner)?;
    let mut replay = Replay::new(owner, id, &target, size)?;
    if replay.end > replay.start {
        let path = format!(
            "/audit/{id}/{}/{}",
            Identity::from(replay.entry.leaf.head),
            Identity::from(target.leaf.head)
        );
        net::stream(session, &path, async |input| {
            while !input.eof().await? {
                let header = input.take(12).await?;
                let length = u32::from_be_bytes(*header.first_chunk().unwrap()) as usize;
                let len = length
                    .checked_sub(8)
                    .filter(|n| Event::SIZES.contains(n))
                    .ok_or(Error::InvalidResponse)?;
                let index = u64::from_be_bytes(*header.last_chunk().unwrap());
                // A valid Revoke is complete at the shortest length, even
                // if a larger declared length would stall the stream.
                let mut bytes = input.take(Event::SIZES[0]).await?;
                let event = match Event::decode(&bytes)? {
                    Some((event, _)) => event,
                    None => {
                        bytes.extend(input.take(len - bytes.len()).await?);
                        Event::parse(&bytes)?
                    }
                };
                let verified = store.verify_event(event)?;
                if event.as_bytes().len() != len {
                    return Err(Error::InvalidResponse);
                }
                replay.append(&store.profile.owners[&id], index, &verified)?;
            }
            Ok(())
        })
        .await?;
    }
    // Compare position, head, effective state and public key together.
    if replay.entry != target {
        return Err(Error::InvalidProof);
    }

    // update holds the profile lock and rejects any intervening generation.
    store.update(|profile| {
        let owner = profile.owners.get_mut(&id).ok_or(Error::UnknownOwner)?;
        if profile.pin.certificate.as_ref() != Some(&pinned) || owner.pending > replay.end {
            return Err(Error::Stale);
        }
        owner.audit.size = Some(size);
        owner.audit.entry = Some(target);
        owner.checkpoint = Some(pinned.clone());
        owner.pending = 0;
        for (hash, effective) in replay.publications {
            let flags = owner.publications.entry(hash).or_default();
            flags.included = true;
            flags.effective |= effective;
        }
        owner.unresolved.extend(replay.unknown.iter().copied());
        owner.reconcile();
        let status = owner.audit.freshness.commit(&checkpoint, sample, clock());
        if status == Status::Verified {
            owner.unresolved.retain(|(_, hash)| {
                !owner
                    .publications
                    .get(hash)
                    .is_some_and(|flags| flags.authorized)
            });
            if owner.unresolved.is_empty() {
                owner.recovery = false;
            }
        }
        let missing_receiver = matches!(
            replay.entry.leaf.value,
            Value::Active {hash, ..}
                if owner.publications.get(&hash).is_some_and(|f| f.authorized)
                && replay.entry.key.is_some_and(|key| owner.receivers.iter().all(|r| r.key != key))
        );
        Ok(AuditReport {
            id,
            unknown: replay.unknown,
            missing_receiver,
            status,
        })
    })
}

#[cfg(test)]
mod tests;
