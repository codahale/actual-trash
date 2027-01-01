//! Numbered responses are independent HTTP representations but share one
//! authenticated traversal. Check coverage only between complete responses.

use super::{
    ClientStore, Coverage, Entry, Error, Profile, Result,
    net::{Input, start, stream},
};
use actual_trash_https::Session;
use actual_trash_identity::pkh_kem;
use actual_trash_keys::{
    Event, Identity, VerifyingKey87,
    directory::{
        Bucket, Leaf, Openings, Prefix, Summary, Value, opening_bitmap_len, opening_sibling_count,
    },
    tlog::{Hash, leaf_hash},
};
use futures_util::{StreamExt, stream::FuturesOrdered};
use std::collections::BTreeMap;

pub(super) fn prefix(path: Prefix) -> String {
    if path.depth() == 0 {
        return "-".into();
    }
    let key = path.key();
    (0..usize::from(path.depth()))
        .map(|i| {
            if key.as_bytes()[i / 8] & (0x80 >> (i % 8)) != 0 {
                '1'
            } else {
                '0'
            }
        })
        .collect()
}

fn cutoff(profile: &Profile, path: Prefix) -> Result<u64> {
    profile
        .contacts
        .iter()
        .chain(profile.owners.iter().map(|(id, owner)| (id, &owner.audit)))
        .filter(|(id, _)| path.contains(**id))
        .map(|(_, prior)| prior.size.unwrap_or(0))
        .min()
        .ok_or(Error::Configuration)
}

// Only the effective value and key must be identical across a history-only
// change. The head and last append position may both have advanced.
fn continuity(prior: &Coverage, next: &Entry, predecessor: Option<Hash>) -> Result<()> {
    let (size, old) = match (prior.size, &prior.entry) {
        (None, None) => return Ok(()),
        (Some(size), Some(old)) => (size, old),
        _ => return Err(Error::Corrupt),
    };
    let before = old.leaf.value;
    let after = next.leaf.value;
    if before == after && old.key == next.key {
        return Ok(());
    }
    if matches!(before, Value::Revoked { .. }) {
        return Err(Error::InvalidProof);
    }
    let index = after.index().ok_or(Error::InvalidProof)?;
    let change = after
        .count()?
        .checked_sub(before.count()?)
        .ok_or(Error::InvalidProof)?;
    if index < size || change == 0 || change - 1 > index - size {
        return Err(Error::InvalidProof);
    }
    // Standalone verification already requires a zero predecessor at
    // sequence zero. Only consecutive publications have a known predecessor.
    if change == 1
        && let (
            Value::Active {
                hash,
                ek_hash: old_key,
                ..
            },
            Value::Active {
                ek_hash: new_key, ..
            },
        ) = (before, after)
        && (predecessor != Some(hash) || old_key == new_key)
    {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

async fn field<const N: usize>(input: &mut Input) -> Result<[u8; N]> {
    input
        .take(N)
        .await?
        .try_into()
        .map_err(|_| Error::InvalidResponse)
}

pub(super) async fn read_opening(input: &mut Input, start: u16) -> Result<Vec<u8>> {
    let end = u16::from_be_bytes(field(input).await?);
    let bitmap = input.take(opening_bitmap_len(start, end)?).await?;
    let sibling_bytes = opening_sibling_count(start, end, &bitmap)? * Summary::SIZE;
    let mut proof = Vec::with_capacity(2 + bitmap.len() + sibling_bytes);
    proof.extend_from_slice(&end.to_be_bytes());
    proof.extend_from_slice(&bitmap);
    proof.extend_from_slice(&input.take(sibling_bytes).await?);
    Ok(proof)
}

async fn record(
    store: &mut ClientStore<'_>,
    input: &mut Input,
    openings: &mut Openings,
) -> Result<(Entry, Option<Hash>)> {
    let path = openings.next_prefix().ok_or(Error::InvalidProof)?;
    let [tag] = field(input).await?;
    let (id, value, key, predecessor) = match tag {
        0 => (
            Identity::from_bytes(field(input).await?),
            Value::Absent,
            None,
            None,
        ),
        1 | 2 => {
            let mut raw = Vec::with_capacity(Event::MAX_SIZE);
            raw.push(tag);
            let len = if tag == 1 {
                let header = Event::SIZES[1] - VerifyingKey87::SIGNATURE_SIZE;
                raw.extend_from_slice(&input.take(header - 1).await?);
                match raw[header - 1] {
                    0 => Event::SIZES[1],
                    1 => Event::SIZES[2],
                    _ => return Err(Error::InvalidEvent),
                }
            } else {
                Event::SIZES[0]
            };
            raw.extend_from_slice(&input.take(len - raw.len()).await?);
            // No read, even of the index, may delay a verified revocation.
            let event = Event::parse(&raw)?;
            let verified = store.verify_event(event)?;
            let index = u64::from_be_bytes(field(input).await?);
            let id = event.identity();
            let hash = leaf_hash(&raw);
            if let Some((seq, previous)) = event.publication() {
                let key = verified.encapsulation_key();
                let value = Value::Active {
                    index,
                    seq,
                    hash,
                    ek_hash: key.map(pkh_kem),
                };
                (id, value, key.cloned().map(Box::new), Some(*previous))
            } else {
                let count = u64::from_be_bytes(field(input).await?);
                (id, Value::Revoked { index, count, hash }, None, None)
            }
        }
        _ => return Err(Error::InvalidResponse),
    };
    let leaf = Leaf {
        id,
        value,
        modified: openings.newest_remaining(),
        head: field(input).await?,
    };
    let proof = read_opening(input, path.depth()).await?;
    store.open_leaf(openings, &leaf, &proof)?;
    Ok((Entry { leaf, key }, predecessor))
}

fn omissions(
    profile: &Profile,
    path: Prefix,
    covered: u64,
    exhausted: bool,
    entries: &mut BTreeMap<Identity, Entry>,
) -> Result<()> {
    for (&id, prior) in &profile.contacts {
        if path.contains(id)
            && let std::collections::btree_map::Entry::Vacant(slot) = entries.entry(id)
        {
            let index = prior.entry.as_ref().and_then(|e| e.leaf.value.index());
            if index.is_some_and(|i| exhausted || i >= covered) {
                return Err(Error::InvalidProof);
            }
            if exhausted {
                slot.insert(Entry::empty(id));
            }
        }
    }
    if exhausted {
        for &id in profile.owners.keys().filter(|id| path.contains(**id)) {
            entries.entry(id).or_insert_with(|| Entry::empty(id));
        }
    }
    Ok(())
}

/// Return relevant openings and authenticated absences. On a partial
/// traversal each omitted contact or owner retains its own prior coverage.
pub(super) async fn lookup(
    store: &mut ClientStore<'_>,
    session: &Session<'_>,
    bucket: Bucket,
) -> Result<BTreeMap<Identity, Entry>> {
    let path = bucket.prefix();
    let covered = cutoff(&store.profile, path)?;
    let root = Identity::from_bytes(bucket.summary().digest);
    let base = format!("/bucket/{}/{root}", prefix(path));
    let mut entries = BTreeMap::new();
    let mut openings = bucket.openings();
    // §10.3. Only the first round can overlap. Queue just the requests
    // justified by distinct histories above the shared cutoff. Stream
    // each body in rank order, even if a later response arrives first.
    let mut first = FuturesOrdered::new();
    for (end, position) in [1, 2, 4].into_iter().zip(bucket.positions()) {
        if position <= covered {
            break;
        }
        let url = format!("{base}/{end}");
        first.push_back(async move { start(session, &url).await });
    }
    let mut end = 1u128;
    while openings.newest_remaining() > covered {
        if end > 1u128 << 64 {
            return Err(Error::InvalidProof);
        }
        let transfer = match first.next().await {
            Some(result) => result?,
            None => start(session, &format!("{base}/{end}")).await?,
        };
        stream(transfer, async |input| {
            for _ in end / 2..end {
                if openings.newest_remaining() == 0 {
                    break;
                }
                let (entry, predecessor) = record(store, input, &mut openings).await?;
                let id = entry.leaf.id;
                if let Some(prior) = store.profile.contacts.get(&id) {
                    continuity(prior, &entry, predecessor)?;
                } else if !store.profile.owners.contains_key(&id) {
                    continue;
                }
                entries.insert(id, entry);
            }
            Ok(())
        })
        .await?;
        end *= 2;
    }
    omissions(
        &store.profile,
        path,
        covered,
        openings.newest_remaining() == 0,
        &mut entries,
    )?;
    Ok(entries)
}

#[cfg(test)]
mod tests;
