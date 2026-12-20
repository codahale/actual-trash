//! Streaming construction and authenticated traversal of the v2 tree (§§5.3, 6).
use std::io::{Read, Seek, SeekFrom, Write};

use verified_garbage::hashes::sha512::Sha512;
use zeroize::Zeroizing;

use crate::{
    Error, MAX_PAYLOAD_LEN, SEGMENT_SIZE,
    dem::Dem,
    layout::{Body, DEPTH, NODE_SIZE, Node, leaf_offset},
    signcryption::read_exact,
};

type Hash = [u8; 64];

pub(crate) fn empty() -> Hash {
    Sha512::digest(b"actual-trash-v2 empty")
}

pub(crate) fn node_hash(bytes: &[u8; NODE_SIZE]) -> Hash {
    let mut h = Sha512::default();
    h.update(b"actual-trash-v2 node");
    h.update(bytes);
    h.finalize()
}

fn leaf_hash(i: u64, bytes: &[u8]) -> Hash {
    let mut h = Sha512::default();
    h.update(b"actual-trash-v2 leaf");
    h.update(&i.to_be_bytes());
    h.update(&(bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize()
}

fn seek(stream: &mut impl Seek, base: u64, offset: u64) -> Result<(), Error> {
    let pos = base.checked_add(offset).ok_or(Error::InvalidLength)?;
    stream.seek(SeekFrom::Start(pos))?;
    Ok(())
}

fn write_node(
    output: &mut (impl Write + Seek),
    base: u64,
    dem: &Dem,
    node: Node,
    left: Hash,
    right: Hash,
) -> Result<Hash, Error> {
    let mut children = [left, right];
    let bytes: &mut [u8; NODE_SIZE] = children.as_flattened_mut().try_into().unwrap();
    dem.node(node.index(), bytes);
    seek(output, base, node.offset())?;
    output.write_all(bytes)?;
    Ok(node_hash(bytes))
}

/// Start at the body offset and leave the cursor at the start of padding.
pub(crate) fn write(
    input: impl Read,
    output: &mut (impl Write + Seek),
    dem: &Dem,
) -> Result<(u64, Hash), Error> {
    let base = output.stream_position()?;
    let mut input = input.take(MAX_PAYLOAD_LEN + 1);
    let mut leaf = Zeroizing::new(Vec::with_capacity(SEGMENT_SIZE));
    let mut stack = Vec::with_capacity(DEPTH as usize);
    let mut length = 0;
    let mut root = empty();

    loop {
        leaf.clear();
        let size = (&mut input)
            .take(SEGMENT_SIZE as u64)
            .read_to_end(&mut leaf)?;
        if size == 0 {
            break;
        }
        let i = length / SEGMENT_SIZE as u64;
        length += size as u64;
        if length > MAX_PAYLOAD_LEN {
            return Err(Error::InvalidLength);
        }

        // Keep only completed left subtrees. The next leaf's index determines
        // all open ancestors and the space to reserve for them.
        if i != 0 {
            stack.push(root);
        }
        let offset = leaf_offset(i);
        base.checked_add(offset + size as u64)
            .ok_or(Error::InvalidLength)?;
        dem.leaf(i, &mut leaf);
        seek(output, base, offset)?;
        output.write_all(&leaf)?;
        root = leaf_hash(i, &leaf);
        for height in 1..=(i + 1).trailing_zeros() {
            let node = Node::ancestor(i, height);
            root = write_node(output, base, dem, node, stack.pop().unwrap(), root)?;
        }
        if size < SEGMENT_SIZE {
            break;
        }
    }

    let body = Body::new(length)?;
    let n = body.leaves();
    if n != 0 {
        // The last completed subtree has height ctz(n). Finish its ancestors
        // bottom up now that the absent right children are known.
        for height in n.trailing_zeros() + 1..=DEPTH {
            let node = Node::ancestor(n - 1, height);
            let (left, right) = if node.right() < n {
                (stack.pop().unwrap(), root)
            } else {
                (root, [0; 64])
            };
            root = write_node(output, base, dem, node, left, right)?;
        }
        debug_assert!(stack.is_empty());
        seek(output, base, body.len())?;
    }
    Ok((length, root))
}

/// The caller authenticates the root and lengths before traversal.
pub(crate) struct Tree<'a> {
    pub(crate) body: Body,
    pub(crate) dem: &'a Dem,
    pub(crate) root: Hash,
}

impl Tree<'_> {
    fn read_node(
        &self,
        input: &mut impl Read,
        node: Node,
        expected: Hash,
    ) -> Result<[Hash; 2], Error> {
        let mut children = [[0; 64]; 2];
        let bytes: &mut [u8; NODE_SIZE] = children.as_flattened_mut().try_into().unwrap();
        read_exact(input, bytes)?;
        if node_hash(bytes) != expected {
            return Err(Error::InvalidMessage);
        }
        self.dem.node(node.index(), bytes);
        if node.right() >= self.body.leaves() && children[1] != [0; 64] {
            return Err(Error::InvalidMessage);
        }
        Ok(children)
    }

    fn read_leaf(
        input: &mut impl Read,
        i: u64,
        expected: Hash,
        leaf: &mut [u8],
    ) -> Result<(), Error> {
        read_exact(input, leaf)?;
        if leaf_hash(i, leaf) != expected {
            return Err(Error::InvalidMessage);
        }
        Ok(())
    }

    /// Read exactly the tree, including the retained root bytes. With no
    /// output, authenticate the leaf ciphertexts without decrypting them.
    pub(crate) fn verify(
        &self,
        input: &mut impl Read,
        mut output: Option<&mut dyn Write>,
    ) -> Result<(), Error> {
        let n = self.body.leaves();
        if n == 0 {
            return if self.root == empty() {
                Ok(())
            } else {
                Err(Error::InvalidMessage)
            };
        }
        let mut leaf = Zeroizing::new(vec![0; self.body.leaf_len(0)?]);
        let mut stack = Vec::with_capacity(DEPTH as usize + 1);
        stack.push((0, DEPTH, self.root));
        while let Some((i, height, expected)) = stack.pop() {
            if height == 0 {
                let bytes = &mut leaf[..self.body.leaf_len(i)?];
                Self::read_leaf(input, i, expected, bytes)?;
                if let Some(out) = &mut output {
                    self.dem.leaf(i, bytes);
                    out.write_all(bytes)?;
                }
            } else {
                let node = Node::ancestor(i, height);
                let [left, right] = self.read_node(input, node, expected)?;
                if node.right() < n {
                    stack.push((node.right(), height - 1, right));
                }
                stack.push((i, height - 1, left));
            }
        }
        Ok(())
    }

    /// Authenticate the entire path from the signed root to leaf i. The
    /// caller supplies the absolute tree start and a full leaf buffer.
    pub(crate) fn read_path(
        &self,
        input: &mut (impl Read + Seek),
        base: u64,
        i: u64,
        leaf: &mut [u8],
    ) -> Result<(), Error> {
        if self.body.leaf_len(i)? != leaf.len() {
            return Err(Error::InvalidLength);
        }
        let mut expected = self.root;
        for height in (1..=DEPTH).rev() {
            let node = Node::ancestor(i, height);
            seek(input, base, node.offset())?;
            let children = self.read_node(input, node, expected)?;
            expected = children[usize::from(i >= node.right())];
        }
        seek(input, base, leaf_offset(i))?;
        Self::read_leaf(input, i, expected, leaf)?;
        self.dem.leaf(i, leaf);
        Ok(())
    }
}

pub(crate) fn write_padding(output: &mut impl Write, dem: &Dem, length: u64) -> Result<(), Error> {
    let mut buffer = vec![0; length.min(SEGMENT_SIZE as u64) as usize];
    for (b, start) in (0..length).step_by(SEGMENT_SIZE).enumerate() {
        let bytes = &mut buffer[..(length - start).min(SEGMENT_SIZE as u64) as usize];
        bytes.fill(0);
        dem.padding(b as u64, bytes);
        output.write_all(bytes)?;
    }
    Ok(())
}

pub(crate) fn verify_padding(input: &mut impl Read, dem: &Dem, length: u64) -> Result<(), Error> {
    let mut buffer = vec![0; length.min(SEGMENT_SIZE as u64) as usize];
    for (b, start) in (0..length).step_by(SEGMENT_SIZE).enumerate() {
        let bytes = &mut buffer[..(length - start).min(SEGMENT_SIZE as u64) as usize];
        read_exact(input, bytes)?;
        dem.padding(b as u64, bytes);
        if bytes.iter().any(|&byte| byte != 0) {
            return Err(Error::InvalidMessage);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vectors::{ENCRYPTION, contents};
    use std::io::{self, Cursor};

    #[test]
    fn leaf_end_must_fit_before_writing() {
        struct Output(u64);
        impl Seek for Output {
            fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
                match pos {
                    SeekFrom::Start(n) => self.0 = n,
                    SeekFrom::Current(0) => (),
                    _ => unreachable!(),
                }
                Ok(self.0)
            }
        }
        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 = self
                    .0
                    .checked_add(bytes.len() as u64)
                    .expect("write past u64");
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut output = Output(u64::MAX - leaf_offset(0));
        let dem = Dem::new(&[0; 32]);
        assert!(matches!(
            write(&[1][..], &mut output, &dem),
            Err(Error::InvalidLength)
        ));
        let mut output = Output(u64::MAX - leaf_offset(0) - 1);
        write(&[1][..], &mut output, &dem).unwrap();
        assert_eq!(output.0, u64::MAX);
    }

    #[test]
    fn reference_trees() {
        for v in ENCRYPTION {
            let dem = Dem::new(&v.bytes("k"));
            let plain = v.file();
            let base = u64::from_be_bytes(v.bytes("body_offset"));
            let mut message = Cursor::new(vec![0; base as usize]);
            message.set_position(base);
            let (first, rest) = plain.split_at(plain.len().min(13));
            let (length, root) = write(first.chain(rest), &mut message, &dem).unwrap();
            assert_eq!(length, plain.len() as u64);
            assert_eq!(root, v.bytes("root"));
            let body = Body::new(length).unwrap();
            let end = base + body.len();
            assert_eq!(message.position(), end);
            let padding = u64::from_be_bytes(v.bytes("padding_length"));
            write_padding(&mut message, &dem, padding).unwrap();
            assert_eq!(
                message.position(),
                u64::from_be_bytes(v.bytes_at("metadata", 0))
            );
            let data = &message.get_ref()[base as usize..];
            let (ciphertext, suffix) = data.split_at(body.len() as usize);
            assert_eq!(Sha512::digest(ciphertext), v.bytes("ciphertext_sha512"));
            assert_eq!(Sha512::digest(suffix), v.bytes("padding_sha512"));

            let tree = Tree {
                body,
                dem: &dem,
                root,
            };
            // The opener has already consumed and retained the root node.
            let (retained, rest) = data.split_at(ciphertext.len().min(NODE_SIZE));
            let mut input = retained.chain(rest);
            let mut output = Vec::new();
            tree.verify(&mut input, Some(&mut output)).unwrap();
            assert_eq!(output, plain);
            assert_eq!(*input.get_ref().1, suffix);
            verify_padding(&mut input, &dem, padding).unwrap();
            assert!(input.get_ref().1.is_empty());
            tree.verify(&mut &*ciphertext, None).unwrap();

            for (i, expected) in plain.chunks(SEGMENT_SIZE).enumerate() {
                let mut leaf = vec![0; expected.len()];
                tree.read_path(&mut message, base, i as u64, &mut leaf)
                    .unwrap();
                assert_eq!(leaf, expected);
            }
        }
    }

    #[test]
    fn only_authenticated_leaves_are_released() {
        let dem = Dem::new(&[1; 32]);
        let plain = contents(2 * SEGMENT_SIZE + 1);
        let mut message = Cursor::new(Vec::new());
        let (length, root) = write(plain.as_slice(), &mut message, &dem).unwrap();
        let tree = Tree {
            body: Body::new(length).unwrap(),
            dem: &dem,
            root,
        };
        let mut output = Vec::new();
        tree.verify(&mut message.get_ref().as_slice(), Some(&mut output))
            .unwrap();
        assert_eq!(output, plain);

        message.get_mut()[leaf_offset(1) as usize] ^= 1;
        output.clear();
        assert!(matches!(
            tree.verify(&mut message.get_ref().as_slice(), Some(&mut output)),
            Err(Error::InvalidMessage)
        ));
        assert_eq!(output, plain[..SEGMENT_SIZE]);
        assert!(matches!(
            tree.read_path(&mut message, 0, 1, &mut vec![0; SEGMENT_SIZE]),
            Err(Error::InvalidMessage)
        ));
        let mut last = [0];
        tree.read_path(&mut message, 0, 2, &mut last).unwrap();
        assert_eq!(last[0], plain[2 * SEGMENT_SIZE]);
        message.get_mut()[0] ^= 1;
        assert!(matches!(
            tree.read_path(&mut message, 0, 2, &mut last),
            Err(Error::InvalidMessage)
        ));
    }

    #[test]
    fn absent_children_must_be_zero_even_with_a_matching_root() {
        let dem = Dem::new(&[2; 32]);
        let mut node = [1; NODE_SIZE];
        dem.node(0, &mut node);
        let tree = Tree {
            body: Body::new(1).unwrap(),
            dem: &dem,
            root: node_hash(&node),
        };
        assert!(matches!(
            tree.read_node(&mut node.as_slice(), Node::ancestor(0, DEPTH), tree.root),
            Err(Error::InvalidMessage)
        ));
    }

    #[test]
    fn truncated_tree_and_invalid_padding() {
        let dem = Dem::new(&[3; 32]);
        let mut message = Cursor::new(Vec::new());
        let (length, root) = write(&b"hello"[..], &mut message, &dem).unwrap();
        let tree = Tree {
            body: Body::new(length).unwrap(),
            dem: &dem,
            root,
        };
        let mut truncated = message.get_ref().split_last().unwrap().1;
        let mut output = Vec::new();
        assert!(matches!(
            tree.verify(&mut truncated, Some(&mut output)),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());
        let mut padding = Vec::new();
        write_padding(&mut padding, &dem, 17).unwrap();
        assert!(matches!(
            verify_padding(&mut &padding[..16], &dem, 17),
            Err(Error::InvalidMessage)
        ));
        padding[16] ^= 1;
        assert!(matches!(
            verify_padding(&mut padding.as_slice(), &dem, 17),
            Err(Error::InvalidMessage)
        ));
    }
}
