// Model the wire format from DESIGN.md independently of the library.
pub const CHUNK: usize = 1 << 24;
pub const SEGMENT: usize = 1 << 20;
pub const NODE: usize = 128;

pub const COMMITMENT: usize = 64;
pub const PREFIX: usize = 4850;
pub const ENTRY: usize = 2104;
pub const CHUNK_HEADER: usize = 4656;
pub const TRAILER: usize = 4659;

pub fn header_len(entries: usize) -> usize {
    PREFIX + entries * ENTRY
}

pub fn trailer_len(payload: usize) -> usize {
    if payload > CHUNK { TRAILER } else { 0 }
}

// Chunk 0 immediately follows the header; chunks i >= 1 are each preceded by a
// 4656-byte chunk header.
pub fn ciphertext_chunks(
    entries: usize,
    payload: usize,
) -> impl Iterator<Item = std::ops::Range<usize>> {
    let header = header_len(entries);
    (0..payload)
        .step_by(CHUNK)
        .enumerate()
        .map(move |(i, start)| {
            let first = if i == 0 {
                header
            } else {
                header + CHUNK + (i - 1) * (CHUNK_HEADER + CHUNK) + CHUNK_HEADER
            };
            let end = first + CHUNK.min(payload - start);
            first..end
        })
}

pub fn body_end(entries: usize, payload: usize) -> usize {
    ciphertext_chunks(entries, payload)
        .last()
        .map_or(header_len(entries), |chunk| chunk.end)
}

pub fn message_len(entries: usize, payload: usize) -> usize {
    body_end(entries, payload) + trailer_len(payload)
}

// A failure immediately after a chunk still permits that entire chunk to be written.
pub fn verified_prefix(body: &[u8], entries: usize, at: usize) -> &[u8] {
    let bytes: usize = ciphertext_chunks(entries, body.len())
        .take_while(|chunk| chunk.end <= at)
        .map(|chunk| chunk.len())
        .sum();
    &body[..bytes]
}

pub const PKH: usize = 64;
pub const SALT: usize = 32;
pub const FLAT: usize = 4723;
pub const INDEX_ROOT: usize = FLAT + 8;
pub const OUTBOARD: usize = INDEX_ROOT + 64;

pub fn indexed_len(file_len: usize) -> usize {
    OUTBOARD + file_len.div_ceil(SEGMENT).saturating_sub(1) * NODE
}

// Compute the leaf range [start..end) covered by preorder node `node` in a tree with `leaves` leaves.
pub fn node_leaf_range(mut leaves: usize, mut node: usize) -> std::ops::Range<usize> {
    let mut first = 0;
    while node > 0 {
        let left = leaves.next_power_of_two() / 2;
        if node < left {
            node -= 1;
            leaves = left;
        } else {
            first += left;
            leaves -= left;
            node -= left;
        }
    }
    first..first + leaves
}
