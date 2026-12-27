#![allow(dead_code)]

// Model the wire format from MESSAGES.md independently of the library.
pub const CHUNK: usize = 1 << 24;
pub const SEGMENT: usize = 1 << 20;
pub const NODE: usize = 128;

pub const MIN_PADDED_RECIPIENTS: usize = 8;
pub const COMMITMENT: usize = 64;
pub const PREFIX: usize = 30_137;
pub const ENTRY: usize = 2_104;
pub const SUBTREE_CERT: usize = 2_384;
pub const CHUNK_HEADER: usize = 2_389;
pub const TRAILER: usize = 2_168;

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

pub fn trailer_len(payload: usize) -> usize {
    if payload > CHUNK { TRAILER } else { 0 }
}

pub fn certs_at(chunk_index: usize) -> usize {
    if chunk_index == 0 {
        return 0;
    }
    let j = chunk_index - 1;
    usize::from(j.is_multiple_of(64))
        + usize::from(j.is_multiple_of(4_096))
        + usize::from(j.is_multiple_of(262_144))
}

pub fn certs_before(chunk_index: usize) -> usize {
    if chunk_index == 0 {
        return 0;
    }
    let j = chunk_index - 1;
    3 + j / 64 + j / 4_096 + j / 262_144
}

// Chunk 0 immediately follows the header; chunks i >= 1 are preceded by any
// subtree boundary certificates for leaf j = i - 1 and a 2,389-byte chunk header.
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
                header
                    + CHUNK
                    + (i - 1) * (CHUNK_HEADER + CHUNK)
                    + certs_before(i) * SUBTREE_CERT
                    + CHUNK_HEADER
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

pub fn unpadded_message_len(entries: usize, payload: usize) -> usize {
    body_end(entries, payload) + trailer_len(payload)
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
