//! Message lengths and preorder positions (§§5.1, 5.3).
use crate::{Error, MAX_PAYLOAD_LEN, MAX_RECIPIENTS, SEGMENT_SIZE, kemeleon};

pub(crate) const PREFIX: usize = 4725;
pub(crate) const RECIPIENT_ENTRY_SIZE: usize = kemeleon::ENCODED_SIZE + 64 + 48;
pub(crate) const MAX_MESSAGE: u64 = 1 << 49;
pub(crate) const DEPTH: u32 = 28;
pub(crate) const NODE_SIZE: usize = 128;
const S: u64 = SEGMENT_SIZE as u64;

pub(crate) fn header_len(padded_recipient_count: usize) -> Result<u64, Error> {
    if !(1..=MAX_RECIPIENTS).contains(&padded_recipient_count) {
        return Err(Error::InvalidRecipients);
    }
    Ok((PREFIX + padded_recipient_count * RECIPIENT_ENTRY_SIZE) as u64)
}

#[derive(Clone, Copy)]
pub(crate) struct Body(u64);

impl Body {
    pub(crate) fn new(length: u64) -> Result<Self, Error> {
        if length > MAX_PAYLOAD_LEN {
            return Err(Error::InvalidLength);
        }
        Ok(Self(length))
    }

    pub(crate) fn plaintext_len(self) -> u64 {
        self.0
    }

    pub(crate) fn leaves(self) -> u64 {
        self.0.div_ceil(S)
    }

    pub(crate) fn leaf_len(self, i: u64) -> Result<usize, Error> {
        if i >= self.leaves() {
            return Err(Error::InvalidLength);
        }
        Ok((self.0 - i * S).min(S) as usize)
    }

    pub(crate) fn len(self) -> u64 {
        self.0 + NODE_SIZE as u64 * node_count(self.leaves())
    }

    pub(crate) fn minimum_message_len(self, padded_recipient_count: usize) -> Result<u64, Error> {
        Ok(header_len(padded_recipient_count)? + self.len())
    }
}

pub(crate) fn padding_len(minimum: u64, total: u64) -> Result<u64, Error> {
    if !(minimum..=MAX_MESSAGE).contains(&total) {
        return Err(Error::InvalidLength);
    }
    Ok(total - minimum)
}

fn node_count(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    u64::from(DEPTH) + (n - 1) - u64::from((n - 1).count_ones())
}

// Offsets are relative to the tree start. Only the leaf index is needed,
// so the writer can reserve the preceding nodes before it knows L.
pub(crate) fn leaf_offset(i: u64) -> u64 {
    debug_assert!(i < 1 << DEPTH);
    i * S + NODE_SIZE as u64 * node_count(i + 1)
}

#[derive(Clone, Copy)]
pub(crate) struct Node {
    first: u64,
    height: u32,
}

impl Node {
    pub(crate) fn ancestor(i: u64, height: u32) -> Self {
        debug_assert!(i < 1 << DEPTH && (1..=DEPTH).contains(&height));
        Self {
            first: (i >> height) << height,
            height,
        }
    }

    pub(crate) fn right(self) -> u64 {
        self.first + (1 << (self.height - 1))
    }

    pub(crate) fn index(self) -> u64 {
        node_count(self.first + 1) - u64::from(self.height)
    }

    pub(crate) fn offset(self) -> u64 {
        self.first * S + NODE_SIZE as u64 * self.index()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::ENCRYPTION;

    #[test]
    fn reference_layouts() {
        for v in ENCRYPTION {
            let padded_recipient_count =
                usize::from(u16::from_be_bytes(v.bytes_at("metadata", 16)));
            let total = u64::from_be_bytes(v.bytes_at("metadata", 0));
            let body = Body::new(u64::from_be_bytes(v.bytes("length"))).unwrap();
            let header = header_len(padded_recipient_count).unwrap();
            assert_eq!(header, u64::from_be_bytes(v.bytes("body_offset")));
            let minimum = body.minimum_message_len(padded_recipient_count).unwrap();
            assert_eq!(
                padding_len(minimum, total).unwrap(),
                u64::from_be_bytes(v.bytes("padding_length"))
            );
            let mut j = 0;
            for i in 0..body.leaves() {
                let count = if i == 0 { DEPTH } else { i.trailing_zeros() };
                for height in (1..=count).rev() {
                    let node = Node::ancestor(i, height);
                    assert_eq!(node.index(), j);
                    assert_eq!(
                        header + node.offset(),
                        u64::from_be_bytes(v.bytes(&format!("node_offset_{j}")))
                    );
                    j += 1;
                }
                assert_eq!(
                    header + leaf_offset(i),
                    u64::from_be_bytes(v.bytes(&format!("leaf_offset_{i}")))
                );
            }
            assert_eq!(j, u64::from_be_bytes(v.bytes("nodes")));
        }
    }

    #[test]
    fn limits() {
        let body = Body::new(MAX_PAYLOAD_LEN).unwrap();
        assert_eq!(header_len(1024).unwrap(), 2_085_493);
        assert_eq!(body.leaves(), 268_435_456);
        assert_eq!(node_count(body.leaves()), 268_435_455);
        assert_eq!(body.len(), 281_509_336_448_896);
        assert_eq!(leaf_offset(body.leaves() - 1) + S, body.len());
        let minimum = body.minimum_message_len(1024).unwrap();
        assert_eq!(
            padding_len(minimum, MAX_MESSAGE).unwrap(),
            281_440_614_886_923
        );
        assert!(body.leaf_len(u64::MAX).is_err());
        assert!(padding_len(minimum, MAX_MESSAGE + 1).is_err());
        assert!(padding_len(body.minimum_message_len(1).unwrap(), body.len() + 6756).is_err());
        assert!(Body::new(MAX_PAYLOAD_LEN + 1).is_err());
        assert!(header_len(0).is_err());
        assert!(header_len(1025).is_err());
    }
}
