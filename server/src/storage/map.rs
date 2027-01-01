//! Versioned leaves and compressed forks. Every write runs inside the
//! transaction that advances the replay frontier and its root pointer.

use super::sql::{key, number};
use crate::{Error, Result};
use actual_trash_keys::{
    Identity,
    certificate::Body,
    directory::{Fork, Leaf, PathSource, PathView, Prefix, Summary},
};
use rusqlite::{CachedStatement, Connection, OptionalExtension, params};

// Each change names the version it superseded, or zero for a new path.
// Index by version so both pruning and abandoning a private suffix visit
// only affected rows. Discard this index through the oldest retained size.
pub(super) fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE map_nodes (
            path BLOB NOT NULL CHECK(length(path) = 66),
            version INTEGER NOT NULL,
            data BLOB NOT NULL,
            PRIMARY KEY(path, version)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE map_changes (
            version INTEGER NOT NULL,
            path BLOB NOT NULL CHECK(length(path) = 66),
            previous INTEGER NOT NULL CHECK(previous < version),
            PRIMARY KEY(version, path)
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE map_ranks (
            modified INTEGER PRIMARY KEY,
            left_rank INTEGER NOT NULL,
            right_rank INTEGER NOT NULL
        ) STRICT;",
    )?;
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

struct Source<'a> {
    nodes: CachedStatement<'a>,
    ranks: CachedStatement<'a>,
    size: u64,
}

impl<'a> Source<'a> {
    fn new(db: &'a Connection, size: u64) -> Result<Self> {
        Ok(Self {
            nodes: db.prepare_cached(
                "SELECT version, data FROM map_nodes
                 WHERE path = ? AND version <= ? ORDER BY version DESC LIMIT 1",
            )?,
            ranks: db
                .prepare_cached("SELECT left_rank, right_rank FROM map_ranks WHERE modified = ?")?,
            size,
        })
    }

    fn read<T>(&mut self, path: Prefix, parse: impl FnOnce(u64, &[u8]) -> Result<T>) -> Result<T> {
        let mut rows = self.nodes.query(params![encode(path), key(self.size)])?;
        let row = rows.next()?.ok_or(Error::Corrupt)?;
        parse(
            number(row.get(0)?),
            row.get_ref(1)?.as_blob().map_err(|_| Error::Corrupt)?,
        )
    }
}

impl PathSource for Source<'_> {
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
        self.ranks
            .query_row([key(modified)], |r| {
                Ok([number(r.get(0)?), number(r.get(1)?)])
            })
            .optional()?
            .ok_or(Error::Corrupt)
    }
}

pub(super) fn load(
    db: &Connection,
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

pub(super) fn save(db: &Connection, view: &PathView) -> Result<()> {
    save_rows(
        db,
        view.size(),
        view.changed_leaves(),
        view.changed_forks(),
        view.changed_ranks(),
    )
}

/// Directory replay streams these rows from a live view. A log advance
/// saves just the changed rows until quorum and drops the view immediately.
pub(super) fn save_rows(
    db: &Connection,
    size: u64,
    leaves: impl Iterator<Item = Leaf>,
    forks: impl Iterator<Item = (Prefix, Fork)>,
    ranks: impl Iterator<Item = (u64, [u64; 2])>,
) -> Result<()> {
    let version = key(size);
    let mut change = db.prepare_cached(
        "INSERT OR IGNORE INTO map_changes(version, path, previous)
         VALUES (?1, ?2, coalesce((SELECT max(version) FROM map_nodes WHERE path = ?2), ?3))",
    )?;
    let mut node =
        db.prepare_cached("INSERT INTO map_nodes(path, version, data) VALUES (?, ?, ?)")?;
    let mut save_node = |path, data: &[u8]| -> Result<()> {
        let path = encode(path);
        // The predecessor constraint also rejects a second write at the
        // same size or a stale write below the latest version.
        if change.execute(params![version, path, key(0)])? != 1 {
            return Err(Error::Corrupt);
        }
        node.execute(params![path, version, data])?;
        Ok(())
    };
    let mut data = Vec::with_capacity(217);
    for leaf in leaves {
        data.clear();
        leaf.encode_prior(&mut data);
        save_node(Prefix::new(leaf.id, 512)?, &data)?;
    }
    for (path, fork) in forks {
        data.clear();
        fork.summary.encode(&mut data);
        for child in fork.children {
            data.extend_from_slice(&encode(child));
        }
        save_node(path, &data)?;
    }
    let mut rank = db.prepare_cached(
        "INSERT OR IGNORE INTO map_ranks(modified, left_rank, right_rank) VALUES (?, ?, ?)",
    )?;
    for (modified, [left, right]) in ranks {
        if rank.execute([key(modified), key(left), key(right)])? != 1 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

/// Keep the version visible at the oldest retained size and all successors.
pub(super) fn prune(db: &Connection, through: u64) -> Result<()> {
    let through = key(through);
    let mut changes = db.prepare_cached(
        "SELECT path, previous FROM map_changes WHERE version <= ? AND previous != ?",
    )?;
    remove_nodes(db, changes.query([through, key(0)])?)?;
    db.execute("DELETE FROM map_changes WHERE version <= ?", [through])?;
    Ok(())
}

/// Reset to the serving size after abandoning private replay.
pub(super) fn discard_after(db: &Connection, size: u64) -> Result<()> {
    let size = key(size);
    let mut changes =
        db.prepare_cached("SELECT path, version FROM map_changes WHERE version > ?")?;
    remove_nodes(db, changes.query([size])?)?;
    db.execute("DELETE FROM map_changes WHERE version > ?", [size])?;
    db.execute("DELETE FROM map_ranks WHERE modified > ?", [size])?;
    Ok(())
}

fn remove_nodes(db: &Connection, mut changes: rusqlite::Rows<'_>) -> Result<()> {
    let mut delete = db.prepare_cached("DELETE FROM map_nodes WHERE path = ? AND version = ?")?;
    while let Some(row) = changes.next()? {
        if delete.execute([row.get_ref(0)?, row.get_ref(1)?])? != 1 {
            return Err(Error::Corrupt);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::sql::Database;
    use super::*;
    use actual_trash_keys::{
        Event, SigningRequest, directory::Directory, leaf_hash, tlog::Frontier,
    };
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
        let path = dir.path().join("map.sqlite");
        std::fs::File::create_new(&path).unwrap();
        let db = Database::open(&path).unwrap();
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

        let check = |db: &Connection, i: usize| {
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
        drop(read);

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
        drop(source);
        drop(read);

        let tx = db.begin_write().unwrap();
        let path = encode(Prefix::new(alice, 512).unwrap());
        assert_eq!(
            tx.execute(
                "UPDATE map_nodes SET data = x'00' WHERE path = ? AND version = ?",
                params![path, key(3)],
            )
            .unwrap(),
            1
        );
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
