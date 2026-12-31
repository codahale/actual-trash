//! Versioned leaves and compressed forks. Every write runs inside the
//! transaction that advances the replay frontier and its root pointer.

use crate::{Error, Result};
use actual_trash_keys::{
    Identity,
    certificate::Body,
    directory::{Fork, Leaf, PathSource, PathView, Prefix, Summary},
};
use redb::{ReadOnlyTable, ReadTransaction, ReadableTable, TableDefinition, WriteTransaction};
use std::ops::Bound::{Excluded, Unbounded};

type NodeKey = (&'static [u8; 66], u64);
pub(super) const NODES: TableDefinition<NodeKey, &[u8]> = TableDefinition::new("map_nodes");
pub(super) const RANKS: TableDefinition<u64, [u64; 2]> = TableDefinition::new("map_ranks");

// Each change names the version it superseded, or zero for a new path.
// Index by version so both pruning and abandoning a private suffix visit
// only affected rows. Discard this index through the oldest retained size.
pub(super) const CHANGES: TableDefinition<(u64, &[u8; 66]), u64> =
    TableDefinition::new("map_changes");

pub(super) fn init(db: &WriteTransaction) -> Result<()> {
    db.open_table(NODES)?;
    db.open_table(RANKS)?;
    db.open_table(CHANGES)?;
    Ok(())
}

pub(super) fn encode(path: Prefix) -> [u8; 66] {
    let mut bytes = [0; 66];
    bytes[..2].copy_from_slice(&path.depth().to_be_bytes());
    bytes[2..].copy_from_slice(path.key().as_bytes());
    bytes
}

pub(super) fn decode(bytes: &[u8]) -> Result<Prefix> {
    let (depth, key) = bytes.split_first_chunk().ok_or(Error::Corrupt)?;
    let key = Identity::from_bytes(key.try_into().map_err(|_| Error::Corrupt)?);
    let path = Prefix::new(key, u16::from_be_bytes(*depth))?;
    if path.key() != key {
        return Err(Error::Corrupt);
    }
    Ok(path)
}

struct Source {
    nodes: ReadOnlyTable<NodeKey, &'static [u8]>,
    ranks: ReadOnlyTable<u64, [u64; 2]>,
    size: u64,
}

impl Source {
    fn new(db: &ReadTransaction, size: u64) -> Result<Self> {
        Ok(Self {
            nodes: db.open_table(NODES)?,
            ranks: db.open_table(RANKS)?,
            size,
        })
    }

    fn read<T>(&self, path: Prefix, parse: impl FnOnce(u64, &[u8]) -> Result<T>) -> Result<T> {
        let key = encode(path);
        let mut rows = self.nodes.range((&key, 0)..=(&key, self.size))?;
        let (version, data) = rows.next_back().ok_or(Error::Corrupt)??;
        parse(version.value().1, data.value())
    }
}

impl PathSource for Source {
    type Error = Error;

    fn leaf(&mut self, id: Identity) -> Result<Leaf> {
        self.read(Prefix::new(id, 512)?, |version, mut data| {
            let leaf = Leaf::decode_prior(id, version, &mut data)?;
            if !data.is_empty() || leaf.modified == 0 {
                return Err(Error::Corrupt);
            }
            Ok(leaf)
        })
    }

    fn fork(&mut self, path: Prefix) -> Result<Fork> {
        self.read(path, |version, data| {
            let (summary, children) = data.split_first_chunk::<72>().ok_or(Error::Corrupt)?;
            let modified = u64::from_be_bytes(*summary.first_chunk().unwrap());
            if modified == 0 || modified > version {
                return Err(Error::Corrupt);
            }
            let (left, right) = children.split_at_checked(66).ok_or(Error::Corrupt)?;
            Ok(Fork {
                summary: Summary {
                    modified,
                    digest: *summary.last_chunk().unwrap(),
                },
                children: [decode(left)?, decode(right)?],
            })
        })
    }

    fn ranks(&mut self, modified: u64) -> Result<[u64; 2]> {
        if modified == 0 || modified > self.size {
            return Err(Error::Corrupt);
        }
        Ok(self.ranks.get(modified)?.ok_or(Error::Corrupt)?.value())
    }
}

pub(super) fn load(
    db: &ReadTransaction,
    body: &Body,
    first: Option<Prefix>,
    ids: &[Identity],
) -> Result<PathView> {
    let size = body.tree_size();
    PathView::load(
        &mut Source::new(db, size)?,
        size,
        body.directory_root(),
        body.population().clone(),
        first,
        ids,
    )
}

pub(super) fn save(db: &WriteTransaction, view: &PathView) -> Result<()> {
    let version = view.size();
    let mut nodes = db.open_table(NODES)?;
    let mut changes = db.open_table(CHANGES)?;
    let mut save_node = |path, data: &[u8]| -> Result<()> {
        let key = encode(path);
        let previous = nodes
            .range((&key, 0)..=(&key, u64::MAX))?
            .next_back()
            .transpose()?
            .map_or(0, |(k, _)| k.value().1);
        if previous >= version || changes.insert((version, &key), previous)?.is_some() {
            return Err(Error::Corrupt);
        }
        nodes.insert((&key, version), data)?;
        Ok(())
    };
    let mut data = Vec::with_capacity(217);
    for leaf in view.changed_leaves() {
        data.clear();
        leaf.encode_prior(&mut data);
        save_node(Prefix::new(leaf.id, 512)?, &data)?;
    }
    for (path, fork) in view.changed_forks() {
        data.clear();
        fork.summary.encode(&mut data);
        for child in fork.children {
            data.extend_from_slice(&encode(child));
        }
        save_node(path, &data)?;
    }
    let mut ranks = db.open_table(RANKS)?;
    for (modified, pair) in view.changed_ranks() {
        if ranks.insert(modified, pair)?.is_some() {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Keep the version visible at the oldest retained size and all successors.
pub(super) fn prune(db: &WriteTransaction, through: u64) -> Result<()> {
    let mut changes = db.open_table(CHANGES)?;
    let mut nodes = db.open_table(NODES)?;
    for change in changes.extract_if(..=(through, &[0xff; 66]), |_, _| true)? {
        let (key, previous) = change?;
        let version = previous.value();
        if version != 0 && nodes.remove((key.value().1, version))?.is_none() {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Reset to the serving size after abandoning private replay.
pub(super) fn discard_after(db: &WriteTransaction, size: u64) -> Result<()> {
    let mut changes = db.open_table(CHANGES)?;
    let mut nodes = db.open_table(NODES)?;
    let suffix = (Excluded((size, &[0xff; 66])), Unbounded);
    for change in changes.extract_if(suffix, |_, _| true)? {
        let (key, _) = change?;
        let (version, path) = key.value();
        if nodes.remove((path, version))?.is_none() {
            return Err(Error::Corrupt);
        }
    }
    db.open_table(RANKS)?
        .retain_in((Excluded(size), Unbounded), |_, _| false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use actual_trash_keys::{
        Event, SigningRequest, directory::Directory, leaf_hash, tlog::Frontier,
    };
    use redb::{Database, ReadableDatabase};
    use verified_garbage::mldsa87::SigningKey87;

    #[test]
    fn canonical_paths() {
        let key = Identity::from_bytes([0xff; 64]);
        for depth in 0..=512 {
            let path = Prefix::new(key, depth).unwrap();
            let mut bytes = encode(path);
            assert_eq!(decode(&bytes).unwrap(), path);
            assert!(decode(&bytes[..65]).is_err());
            if depth < 512 {
                bytes[65] |= 1;
                assert!(decode(&bytes).is_err());
            }
        }
        assert!(decode(&[0xff; 66]).is_err());
    }

    #[test]
    fn retained_predecessors_and_private_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("map.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        init(&tx).unwrap();
        tx.commit().unwrap();
        let log = SigningKey87::from_seed(&[5; 32]).unwrap();
        let raw = [1, 2].map(|i| {
            let key = SigningKey87::from_seed(&[i; 32]).unwrap();
            let request = SigningRequest::publish(key.verifying_key(), None, None).unwrap();
            let sig = key.sign(request.message(), request.context()).unwrap();
            request.finish(&sig).unwrap()
        });
        let [a, b] = raw
            .each_ref()
            .map(|r| Event::parse(r).unwrap().verify().unwrap());
        let [alice, bob] = [&a, &b].map(|event| event.event().identity());
        let mut ids = [alice, bob];
        ids.sort();

        let mut tree = Directory::default();
        let mut frontier = Frontier::default();
        let mut body = Body::genesis(log.verifying_key());
        let mut first = None;
        let mut snapshots = Vec::new();
        for event in [&a, &b, &a, &a] {
            let mut view = load(
                &db.begin_read().unwrap(),
                &body,
                first,
                &[event.event().identity()],
            )
            .unwrap();
            view.append(event).unwrap();
            let tx = db.begin_write().unwrap();
            save(&tx, &view).unwrap();
            tx.commit().unwrap();
            tree.append(event).unwrap();
            frontier
                .append(leaf_hash(event.event().as_bytes()))
                .unwrap();
            body = Body::from_replay(body.log_id(), &frontier, &tree).unwrap();
            first = view.first();
            snapshots.push((body.clone(), first, tree.witness_proof(&ids).unwrap()));
        }

        let check = |db: &ReadTransaction, i: usize| {
            let (body, first, proof) = &snapshots[i];
            let view = load(db, body, *first, &ids).unwrap();
            assert_eq!(&view.witness_proof(&ids).unwrap(), proof);
        };
        let pinned = db.begin_read().unwrap();
        for i in 0..4 {
            check(&pinned, i);
        }
        // At size 2 Alice's unchanged row from size 1 must remain visible.
        let tx = db.begin_write().unwrap();
        prune(&tx, 2).unwrap();
        tx.commit().unwrap();
        check(&db.begin_read().unwrap(), 1);
        let tx = db.begin_write().unwrap();
        prune(&tx, 3).unwrap();
        tx.commit().unwrap();
        let read = db.begin_read().unwrap();
        check(&read, 2);
        check(&read, 3);
        assert!(Source::new(&read, 2).unwrap().leaf(alice).is_err());

        let tx = db.begin_write().unwrap();
        discard_after(&tx, 3).unwrap();
        tx.commit().unwrap();
        let read = db.begin_read().unwrap();
        check(&read, 2);
        let mut source = Source::new(&read, 4).unwrap();
        assert_eq!(source.leaf(alice).unwrap().modified, 3);
        assert_eq!(source.leaf(bob).unwrap().modified, 2);
        assert!(source.ranks(4).is_err());
        assert!(load(&read, &body, first, &ids).is_err());

        let tx = db.begin_write().unwrap();
        let path = encode(Prefix::new(alice, 512).unwrap());
        tx.open_table(NODES)
            .unwrap()
            .insert((&path, 3), &[0][..])
            .unwrap();
        tx.commit().unwrap();
        assert!(
            load(
                &db.begin_read().unwrap(),
                &snapshots[2].0,
                snapshots[2].1,
                &ids
            )
            .is_err()
        );
        for i in 0..4 {
            check(&pinned, i);
        }
    }
}
