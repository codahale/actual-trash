//! Internal white-box hooks for `fuzz/` targets (`--features fuzzing`).
//!
//! Hidden from documentation and disabled by default. Exposes thin wrappers
//! over crate-internal primitives without altering production behavior.

pub mod kemeleon {
    use crate::Error;

    pub const Q: u32 = crate::kemeleon::Q;
    pub const VECTOR_SIZE: usize = crate::kemeleon::VECTOR_SIZE;
    pub const MULTIPLIER_BYTES: usize = crate::kemeleon::MULTIPLIER_BYTES;
    pub const CT_SIZE: usize = crate::kemeleon::CT_SIZE;
    pub const ENCODED_SIZE: usize = crate::kemeleon::ENCODED_SIZE;

    pub fn encode(ct: &[u8; CT_SIZE]) -> Result<[u8; ENCODED_SIZE], Error> {
        crate::kemeleon::encode(ct)
    }

    pub fn decode(encoded: &[u8; ENCODED_SIZE]) -> [u8; CT_SIZE] {
        crate::kemeleon::decode(encoded)
    }

    pub fn encode_digits(
        digits_q2: &[u32; 128],
        out: &mut [u8; VECTOR_SIZE],
        byte: &mut impl FnMut() -> Result<u8, Error>,
    ) -> Result<(), Error> {
        crate::kemeleon::encode_digits(digits_q2, out, byte)
    }

    pub fn encode_with(
        ct: &[u8; CT_SIZE],
        byte: impl FnMut() -> Result<u8, Error>,
    ) -> Result<[u8; ENCODED_SIZE], Error> {
        crate::kemeleon::encode_with(ct, byte)
    }
}

pub mod layout {
    use crate::Error;

    pub const MIN_PADDED_RECIPIENTS: usize = crate::layout::MIN_PADDED_RECIPIENTS;
    pub const PREFIX: usize = crate::layout::PREFIX;
    pub const RECIPIENT_ENTRY_SIZE: usize = crate::layout::RECIPIENT_ENTRY_SIZE;
    pub const CHUNK_HEADER_SIZE: usize = crate::layout::CHUNK_HEADER_SIZE;
    pub const TRAILER_SIZE: usize = crate::layout::TRAILER_SIZE;
    pub const MIN_MESSAGE_LEN: u64 = crate::layout::MIN_MESSAGE_LEN;

    pub const fn padme(len: u64) -> u64 {
        crate::layout::padme(len)
    }

    pub const fn is_valid_padded_recipient_count(s: usize) -> bool {
        crate::layout::is_valid_padded_recipient_count(s)
    }

    pub fn header_len(s: usize) -> Result<u64, Error> {
        crate::layout::header_len(s)
    }

    pub fn body_len(plaintext_len: u64) -> Result<u64, Error> {
        crate::layout::body_len(plaintext_len)
    }

    pub const fn min_frame_len(header: u64) -> u64 {
        crate::layout::min_frame_len(header)
    }

    pub const fn max_padded_recipients_for_frame(frame_len: u64) -> usize {
        crate::layout::max_padded_recipients_for_frame(frame_len)
    }

    pub const fn chunk_offset(header: u64, i: u64) -> u64 {
        crate::layout::chunk_offset(header, i)
    }

    pub fn node_location(header: u64, plaintext_len: u64, base: u64, leaves: u64) -> (u64, u64) {
        crate::layout::node_location(header, plaintext_len, base, leaves)
    }
}

pub mod header {
    use std::io::Read;

    use crate::{
        DecapsulationKey1024, EncapsulationKey1024, Error, Identities, Identity, VerifyingKey87,
        header::{MANIFEST_SIZE, MessageKeys, region_hasher, seal_manifest},
        layout::RECIPIENT_ENTRY_SIZE,
    };

    pub struct DerivedKeys {
        inner: MessageKeys,
    }

    impl DerivedKeys {
        pub fn derive(z: &[u8; 64], sender_id: &Identity) -> Self {
            Self {
                inner: MessageKeys::derive(z, sender_id),
            }
        }

        pub fn cm(&self) -> [u8; 64] {
            self.inner.cm
        }

        pub fn stream_key(&self) -> [u8; 32] {
            *self.inner.stream
        }

        pub fn seal_manifest(
            &self,
            vk_s: &VerifyingKey87,
            padded_recipient_count: u16,
            h_r: &[u8; 64],
        ) -> Box<[u8; MANIFEST_SIZE]> {
            seal_manifest(&self.inner, vk_s, padded_recipient_count, h_r)
        }
    }

    pub fn generate_recipient_entry(
        id: &Identity,
        ek: &EncapsulationKey1024,
        cm: &[u8; 64],
        z: &[u8; 64],
    ) -> Result<[u8; RECIPIENT_ENTRY_SIZE], Error> {
        crate::header::recipients::generate_real(id, ek, cm, z)
    }

    pub fn hash_region(region: &[u8]) -> [u8; 64] {
        let mut h = region_hasher();
        h.update(region);
        h.finalize()
    }

    pub struct OpenedHeader {
        pub identities: Identities,
        pub padded_recipient_count: u16,
        pub region_digest: [u8; 64],
        pub header_len: u64,
        pub retained: Vec<u8>,
    }

    pub fn read_capped(
        input: &mut impl Read,
        receivers: &[(Identity, &DecapsulationKey1024)],
        senders: &[Identity],
        max_candidates: usize,
    ) -> Result<OpenedHeader, Error> {
        let opened = crate::header::read_capped(input, receivers, senders, max_candidates)?;
        Ok(OpenedHeader {
            identities: opened.identities,
            padded_recipient_count: opened.padded_recipient_count,
            region_digest: opened.region_digest,
            header_len: opened.header_len,
            retained: opened.retained,
        })
    }
}

pub mod chunks {
    use std::io::{Read, Seek};

    use crate::{
        EncapsulationKey1024, Error, Identities, Identity, SigningKey87, VerifyingKey87,
        chunks::{
            ChunkBuf, MESSAGE_SIG_CTX, SeekableState, chunk_meta, message_sign_message, read_chunk,
            seal_chunk_header, seal_trailer,
        },
        dem::{Dem, TreeCipher},
        digest::{Hash, TreeDomain},
        header::Opened,
        keys::sign_bytes,
        layout::{CHUNK_HEADER_SIZE, TRAILER_SIZE},
    };

    pub fn body_empty_hash(cm: &[u8; 64]) -> Hash {
        TreeDomain::BODY.empty(cm)
    }

    pub fn body_leaf_hash(cm: &[u8; 64], i: u64, bytes: &[u8]) -> Hash {
        TreeDomain::BODY.leaf(cm, i, bytes)
    }

    pub fn body_node_hash(cm: &[u8; 64], pair: &[Hash; 2]) -> Hash {
        TreeDomain::BODY.node(cm, pair)
    }

    pub fn apply_chunk(stream_key: &[u8; 32], i: u64, bytes: &mut [u8]) {
        Dem::new(stream_key).apply_chunk(i, bytes);
    }

    pub fn apply_tree_node(stream_key: &[u8; 32], node_idx: u64, pair: &mut [Hash; 2]) {
        TreeCipher::default().apply_node(&Dem::new(stream_key), node_idx, pair);
    }

    pub fn seal_forged_chunk_header(
        stream_key: &[u8; 32],
        cm: &[u8; 64],
        i: u64,
        len_i: u32,
        is_final_byte: u8,
    ) -> [u8; CHUNK_HEADER_SIZE] {
        let mut meta = chunk_meta(len_i, false);
        meta[4] = is_final_byte;
        seal_chunk_header(&Dem::new(stream_key), cm, i, &meta)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn seal_signed_trailer(
        sender: &SigningKey87,
        stream_key: &[u8; 32],
        cm: &[u8; 64],
        padded_recipient_count: u16,
        region_digest: &[u8; 64],
        payload_len: u64,
        body_root: &Hash,
        h_pad: &[u8; 64],
        corrupt_sig: bool,
    ) -> Box<[u8; TRAILER_SIZE]> {
        let sender_id = Identity::from_verifying_key(sender.verifying_key());
        let msg = message_sign_message(
            cm,
            sender_id.as_bytes(),
            padded_recipient_count,
            region_digest,
            payload_len,
            body_root,
            h_pad,
        );
        let mut sig = sign_bytes(sender, &msg, MESSAGE_SIG_CTX).unwrap();
        if corrupt_sig {
            sig[0] ^= 1;
        }
        seal_trailer(
            &Dem::new(stream_key),
            cm,
            payload_len,
            body_root,
            h_pad,
            &sig,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_opened(
        sender_vk: VerifyingKey87,
        recipient: (Identity, EncapsulationKey1024),
        cm: [u8; 64],
        stream_key: &[u8; 32],
        padded_recipient_count: u16,
        region_digest: [u8; 64],
        header_len: u64,
    ) -> Opened {
        Opened {
            identities: Identities {
                sender: sender_vk,
                recipient,
            },
            cm,
            padded_recipient_count,
            region_digest,
            dem: Dem::new(stream_key),
            header_len,
            retained: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn check_read_chunk(
        sender_vk: VerifyingKey87,
        recipient: (Identity, EncapsulationKey1024),
        cm: [u8; 64],
        stream_key: &[u8; 32],
        padded_recipient_count: u16,
        region_digest: [u8; 64],
        header_len: u64,
        input: &mut impl Read,
        i: u64,
        l_seen: &mut u64,
    ) -> Result<(bool, Vec<u8>), Error> {
        let opened = make_opened(
            sender_vk,
            recipient,
            cm,
            stream_key,
            padded_recipient_count,
            region_digest,
            header_len,
        );
        let mut data = ChunkBuf::new(Vec::new(), false);
        let (is_final, _) = read_chunk(&opened, input, i, l_seen, &mut data)?;
        Ok((is_final, data.to_vec()))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_seekable<R: Read + Seek>(
        sender_vk: VerifyingKey87,
        recipient: (Identity, EncapsulationKey1024),
        cm: [u8; 64],
        stream_key: &[u8; 32],
        padded_recipient_count: u16,
        region_digest: [u8; 64],
        header_len: u64,
        base: u64,
        frame_len: u64,
        input: &mut R,
    ) -> Result<u64, Error> {
        let opened = make_opened(
            sender_vk,
            recipient,
            cm,
            stream_key,
            padded_recipient_count,
            region_digest,
            header_len,
        );
        let (_, state) = SeekableState::open(opened, base, frame_len, input)?;
        Ok(state.payload_len)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_and_read_seekable_chunk<R: Read + Seek>(
        sender_vk: VerifyingKey87,
        recipient: (Identity, EncapsulationKey1024),
        cm: [u8; 64],
        stream_key: &[u8; 32],
        padded_recipient_count: u16,
        region_digest: [u8; 64],
        header_len: u64,
        base: u64,
        frame_len: u64,
        chunk_index: u64,
        input: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let opened = make_opened(
            sender_vk,
            recipient,
            cm,
            stream_key,
            padded_recipient_count,
            region_digest,
            header_len,
        );
        let (_, mut state) = SeekableState::open(opened, base, frame_len, input)?;
        let mut out = ChunkBuf::new(Vec::new(), false);
        state.read_chunk(input, chunk_index, &mut out)?;
        Ok(out.to_vec())
    }
}

pub mod index {
    use std::io::{self, Read, Seek, Write};

    pub const NODE_SIZE: u64 = crate::digest::NODE_SIZE;

    pub const fn left_count(leaves: u64) -> u64 {
        crate::digest::left_count(leaves)
    }

    pub fn emit_preorder(
        scratch: &mut (impl Read + Seek),
        output: &mut impl Write,
        leaves: u64,
    ) -> io::Result<()> {
        crate::signature::index::emit(scratch, output, 0, leaves, None)
    }
}

pub mod digest {
    use std::io::{Read, Write};

    use crate::{
        Error,
        digest::{Hash, Salt},
    };

    pub fn build_detached(
        salt: &Salt,
        file: &mut dyn Read,
        scratch: &mut dyn Write,
        staging: &mut dyn Write,
    ) -> Result<(u64, Hash), Error> {
        crate::digest::build_detached(salt, file, scratch, staging)
    }
}
