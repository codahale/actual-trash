//! In-memory tile store for integration tests and fuzzing.

use actual_trash_keys::tlog::{
    EventTile, Frontier, Hash, HashTile, MAX_TILE_LEVEL, ProofPlan, TILE_WIDTH, leaf_hash,
};
use verified_garbage::hashes::sha512::Sha512;

#[derive(Default)]
pub struct Log {
    pub frontier: Frontier,
    entries: Vec<Vec<u8>>,
    levels: [Vec<Hash>; MAX_TILE_LEVEL as usize + 1],
}

impl Log {
    pub fn append(&mut self, raw: &[u8]) {
        self.frontier
            .append_with(leaf_hash(raw), |tile, hash| {
                let nodes = &mut self.levels[tile.level() as usize];
                assert_eq!(tile.index() as usize, nodes.len() / TILE_WIDTH);
                assert_eq!(tile.width(), nodes.len() % TILE_WIDTH + 1);
                nodes.push(hash);
            })
            .unwrap();
        self.entries.push(raw.to_vec());
    }

    pub fn grow_to(&mut self, size: u64) {
        for i in self.frontier.size()..size {
            self.append(&i.to_be_bytes());
        }
    }

    pub fn hash_tile(&self, tile: HashTile) -> Option<&[u8]> {
        let current = HashTile::for_size(self.frontier.size(), tile.level(), tile.index())?;
        let start = tile.index() as usize * TILE_WIDTH;
        let nodes = &self.levels[tile.level() as usize][start..start + current.width()];
        current
            .prefix(current.encode(nodes).unwrap(), tile.width())
            .ok()
    }

    pub fn event_tile(&self, tile: EventTile) -> Vec<u8> {
        let current = EventTile::for_size(self.frontier.size(), tile.index()).unwrap();
        let start = tile.index() as usize * TILE_WIDTH;
        let entries = &self.entries[start..start + current.width()];
        let bytes = current.encode(entries.iter().map(Vec::as_slice)).unwrap();
        current.prefix(&bytes, tile.width()).unwrap().to_vec()
    }

    pub fn proof(&self, old: u64, new: u64) -> Vec<Hash> {
        let plan = ProofPlan::new(old, new).unwrap();
        let mut requests = Vec::new();
        let proof = plan
            .build(|tile| {
                requests.push(tile);
                self.hash_tile(tile)
            })
            .unwrap();
        assert_eq!(requests, plan.tiles());
        assert!(requests.windows(2).all(|w| w[0] < w[1]));
        proof
    }

    // Resume using only event tiles, even when the server has grown beyond new.
    pub fn resume(&self, old: &Frontier, new: u64, chunk: usize) -> Frontier {
        let mut next = Frontier::restore(old.size(), old.roots()).unwrap();
        while next.size() < new {
            let tile = EventTile::for_size(new, next.size() / TILE_WIDTH as u64).unwrap();
            let mut decoder = tile.resume(&next).unwrap();
            for part in self.event_tile(tile).chunks(chunk) {
                decoder
                    .feed(part, |raw| next.append(leaf_hash(raw)).unwrap())
                    .unwrap();
            }
            decoder.finish().unwrap();
        }
        assert_eq!(next.size(), new);
        next
    }
}

pub fn parent(left: &Hash, right: &Hash) -> Hash {
    let mut hash = Sha512::default();
    hash.update(b"actual-trash-v1 hash:tlog:node");
    hash.update(left);
    hash.update(right);
    hash.finalize()
}

/// Virtual log of identical empty entries. Only one distinct hash per height.
pub struct UniformLog {
    roots: Vec<Hash>,
    tiles: Vec<Vec<Hash>>,
}

impl Default for UniformLog {
    fn default() -> Self {
        let mut roots = vec![leaf_hash(&[])];
        for height in 1..64 {
            let child = &roots[height - 1];
            roots.push(parent(child, child));
        }
        let tiles = roots
            .iter()
            .step_by(8)
            .map(|h| vec![*h; TILE_WIDTH])
            .collect();
        Self { roots, tiles }
    }
}

impl UniformLog {
    pub fn frontier(&self, size: u64) -> Frontier {
        let roots: Vec<_> = (0..64)
            .rev()
            .filter(|height| size & (1 << height) != 0)
            .map(|height| self.roots[height])
            .collect();
        Frontier::restore(size, &roots).unwrap()
    }

    pub fn hash_tile(&self, tile: HashTile) -> &[u8] {
        self.tiles[tile.level() as usize][..tile.width()].as_flattened()
    }
}
