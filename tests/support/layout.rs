#![allow(dead_code)]

// Model the wire format from MESSAGES.md independently of the library.
pub const CHUNK: usize = 1 << 24;
pub const SEGMENT: usize = 1 << 20;
pub const NODE: usize = 128;

pub const MIN_PADDED_RECIPIENTS: usize = 8;
pub const COMMITMENT: usize = 64;
pub const PREFIX: usize = 30_066;
pub const ENTRY: usize = 2_104;
pub const SUBTREE_CERT: usize = 2_384;
pub const CHUNK_HEADER: usize = 2_357;
pub const TRAILER: usize = 2_232;

pub const fn padme(x: usize) -> usize {
    if x < 8 {
        return x;
    }
    let e = x.ilog2();
    let b = e.ilog2() + 1;
    let mask = (1usize << (e - b)) - 1;
    (x + mask) & !mask
}

pub const fn padded_recipient_count(real: usize) -> usize {
    let p = padme(real);
    if p < MIN_PADDED_RECIPIENTS {
        MIN_PADDED_RECIPIENTS
    } else {
        p
    }
}

pub const fn header_len(entries: usize) -> usize {
    PREFIX + entries * ENTRY
}

pub fn certs_at(chunk_index: usize) -> usize {
    usize::from(chunk_index.is_multiple_of(64))
        + usize::from(chunk_index.is_multiple_of(4_096))
        + usize::from(chunk_index.is_multiple_of(262_144))
}

pub fn total_certs(chunks: usize) -> usize {
    chunks.div_ceil(64) + chunks.div_ceil(4_096) + chunks.div_ceil(262_144)
}

// Every chunk i >= 0 is preceded by any subtree boundary certificates for
// leaf i and a 2,357-byte chunk header.
pub fn ciphertext_chunks(
    entries: usize,
    payload: usize,
) -> impl Iterator<Item = std::ops::Range<usize>> {
    let header = header_len(entries);
    (0..payload)
        .step_by(CHUNK)
        .enumerate()
        .map(move |(i, start)| {
            let first = header
                + i * (CHUNK_HEADER + CHUNK)
                + total_certs(i + 1) * SUBTREE_CERT
                + CHUNK_HEADER;
            let end = first + CHUNK.min(payload - start);
            first..end
        })
}

pub fn body_end(entries: usize, payload: usize) -> usize {
    let n = payload.div_ceil(CHUNK).max(1);
    header_len(entries) + payload + n * CHUNK_HEADER + total_certs(n) * SUBTREE_CERT
}

pub fn unpadded_message_len(entries: usize, payload: usize) -> usize {
    body_end(entries, payload) + TRAILER
}

pub fn message_len(entries: usize, payload: usize) -> usize {
    padme(unpadded_message_len(entries, payload))
}

pub fn padding_len(entries: usize, payload: usize) -> usize {
    message_len(entries, payload) - unpadded_message_len(entries, payload)
}

// A failure immediately after a chunk still permits that entire chunk to be written.
pub fn verified_prefix(body: &[u8], entries: usize, at: usize) -> &[u8] {
    let bytes: usize = ciphertext_chunks(entries, body.len())
        .take_while(|chunk| chunk.end <= at)
        .map(|chunk| chunk.len())
        .sum();
    &body[..bytes]
}

pub const TAG: usize = 1;
pub const VK: usize = 64;
pub const SALT: usize = 32;
pub const FLAT: usize = 29_889;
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
