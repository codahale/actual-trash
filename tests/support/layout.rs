// Model the wire format from DESIGN.md independently of the library.
pub const SEGMENT: usize = 1 << 20;
pub const NODE: usize = 128;

pub const COMMITMENT: usize = 64;
pub const PREFIX: usize = 4725;
pub const ENTRY: usize = 2032;
const DEPTH: usize = 28;
pub const PATH_BYTES: usize = DEPTH * NODE;

pub fn header_len(slots: usize) -> usize {
    PREFIX + slots * ENTRY
}

// The first leaf needs a full path. Each subsequent leaf adds only the
// internal nodes first visited on the way to that leaf.
pub fn ciphertext_leaves(
    slots: usize,
    payload: usize,
) -> impl Iterator<Item = std::ops::Range<usize>> {
    let mut offset = header_len(slots);
    (0..payload)
        .step_by(SEGMENT)
        .enumerate()
        .map(move |(i, start)| {
            let nodes = if i == 0 {
                DEPTH
            } else {
                i.trailing_zeros() as usize
            };
            let first = offset + nodes * NODE;
            offset = first + SEGMENT.min(payload - start);
            first..offset
        })
}

pub fn message_len(slots: usize, payload: usize) -> usize {
    ciphertext_leaves(slots, payload)
        .last()
        .map_or(header_len(slots), |leaf| leaf.end)
}

// A failure immediately after a leaf still permits that entire leaf to be written.
pub fn verified_prefix(body: &[u8], slots: usize, at: usize) -> &[u8] {
    let bytes: usize = ciphertext_leaves(slots, body.len())
        .take_while(|leaf| leaf.end <= at)
        .map(|leaf| leaf.len())
        .sum();
    &body[..bytes]
}

pub const SALT: usize = 32;
pub const FLAT: usize = 4659;
pub const INDEX_ROOT: usize = FLAT + 8;
pub const OUTBOARD: usize = INDEX_ROOT + 64;

pub fn indexed_len(file_len: usize) -> usize {
    OUTBOARD + file_len.div_ceil(SEGMENT).saturating_sub(1) * NODE
}
