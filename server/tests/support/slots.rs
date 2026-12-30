use actual_trash_keys::{Identity, checkpoint::CheckpointBody, tlog::Hash};
use verified_garbage::hashes::sha512::Sha512;

// Preserve a valid checksum while testing rejection of malformed slot contents.
pub fn rechecksum_first(file: &mut [u8]) {
    let (first, _) = file.split_at_mut(file.len() / 2);
    let (data, digest) = first
        .split_last_chunk_mut::<{ size_of::<Hash>() }>()
        .unwrap();
    *digest = Sha512::digest(data);
}

// Alter the first independent checkpoint root without changing its primary digest.
pub fn conflict_first_record(file: &mut [u8]) {
    const HEADER: usize = 16 + 2 * Identity::SIZE;
    file[HEADER + CheckpointBody::SIZE - 1] ^= 1;
    rechecksum_first(file);
}
