#![allow(dead_code)]

// Model the wire format from MESSAGES.md independently of the library.
pub const CHUNK: usize = 1 << 20;
pub const NODE: usize = 128;

pub const MIN_PADDED_RECIPIENTS: usize = 8;
pub const COMMITMENT: usize = 64;
pub const PREFIX: usize = 2_738;
pub const ENTRY: usize = 2_104;
pub const CHUNK_HEADER: usize = 21;
pub const TRAILER: usize = 4_779;
pub const MIN_MESSAGE: usize = 24_576;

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

// Every chunk i >= 0 is preceded by a 21-byte chunk header and (i - popcount(i))
// inline postorder Merkle tree nodes.
pub fn ciphertext_chunks(
    entries: usize,
    payload: usize,
) -> impl Iterator<Item = std::ops::Range<usize>> {
    let header = header_len(entries);
    (0..payload)
        .step_by(CHUNK)
        .enumerate()
        .map(move |(i, start)| {
            let prior_nodes = i - i.count_ones() as usize;
            let first = header + i * (CHUNK_HEADER + CHUNK) + prior_nodes * NODE + CHUNK_HEADER;
            let end = first + CHUNK.min(payload - start);
            first..end
        })
}

// Return `(byte_range, leaf_range)` for every inline postorder Merkle tree node.
pub fn inline_node_ranges(
    entries: usize,
    payload: usize,
) -> Vec<(std::ops::Range<usize>, std::ops::Range<usize>)> {
    let leaves = payload.div_ceil(CHUNK);
    if leaves <= 1 {
        return Vec::new();
    }
    let mut pos = header_len(entries);
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut out = Vec::with_capacity(leaves - 1);
    for i in 0..leaves {
        let clen = CHUNK.min(payload - i * CHUNK);
        pos += CHUNK_HEADER + clen;
        stack.push((i, 1));
        let mut tz = (i + 1).trailing_zeros();
        while tz > 0 {
            let (r_start, r_cnt) = stack.pop().unwrap();
            let (l_start, l_cnt) = stack.pop().unwrap();
            debug_assert_eq!(l_start + l_cnt, r_start);
            let merged = (l_start, l_cnt + r_cnt);
            out.push((pos..pos + NODE, merged.0..merged.0 + merged.1));
            pos += NODE;
            stack.push(merged);
            tz -= 1;
        }
    }
    while stack.len() > 1 {
        let (r_start, r_cnt) = stack.pop().unwrap();
        let (l_start, l_cnt) = stack.pop().unwrap();
        debug_assert_eq!(l_start + l_cnt, r_start);
        let merged = (l_start, l_cnt + r_cnt);
        out.push((pos..pos + NODE, merged.0..merged.0 + merged.1));
        pos += NODE;
        stack.push(merged);
    }
    out
}

pub fn body_end(entries: usize, payload: usize) -> usize {
    let n_chunks = payload.div_ceil(CHUNK).max(1);
    let n_nodes = payload.div_ceil(CHUNK).saturating_sub(1);
    header_len(entries) + payload + n_chunks * CHUNK_HEADER + n_nodes * NODE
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

pub const TAG: usize = 1;
pub const VK: usize = 2_592;
pub const SALT: usize = 32;
pub const FLAT: usize = 7_252;
pub const INDEX_ROOT: usize = FLAT + 8;
pub const OUTBOARD: usize = INDEX_ROOT + 64;

pub fn indexed_len(file_len: usize) -> usize {
    OUTBOARD + file_len.div_ceil(CHUNK).saturating_sub(1) * NODE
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
