//! Local backup of the exact authorized Publish leaves (§10.4).
//! Trust the source independently. The checksum detects accidental damage
//! and provides no authentication. Never restore from a peer or the log.

use super::{Client, Error};
use crate::{Identity, tlog::Hash};
use verified_garbage::hashes::sha512::Sha512;

// Versioned local format, followed by log ID, owner ID, sorted leaf hashes
// and a SHA-512 checksum of all preceding bytes.
const MAGIC: &[u8] = b"ATKA\x01";

impl Client<'_> {
    /// Export the append-only authorizations, including pending and
    /// superseded publications. No private keys or review decisions appear.
    pub fn export_authorizations(&self, id: Identity) -> Result<Vec<u8>, Error> {
        let own = self.state.own.get(&id).ok_or(Error::UnknownOwner)?;
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(self.log_id().as_bytes());
        out.extend_from_slice(id.as_bytes());
        for hash in &own.authorized {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&Sha512::digest(&out));
        Ok(out)
    }

    /// Merge a trusted local backup before replaying any events. Persist
    /// the new leaves atomically. Never replace existing authorizations or
    /// clear alerts, and never treat a restored hash as a pending event.
    pub fn import_authorizations(
        &mut self,
        id: Identity,
        backup: &[u8],
        persist: impl FnOnce(&[Hash]) -> bool,
    ) -> Result<usize, Error> {
        if self.state.frontier.size() != 0 {
            return Err(Error::AlreadyIngested);
        }
        let log = self.log_id();
        let own = self.state.own.get_mut(&id).ok_or(Error::UnknownOwner)?;
        let (body, checksum) = backup
            .split_last_chunk::<64>()
            .ok_or(Error::InvalidBackup)?;
        let bytes = body
            .strip_prefix(MAGIC)
            .and_then(|b| b.strip_prefix(log.as_bytes()))
            .and_then(|b| b.strip_prefix(id.as_bytes()))
            .ok_or(Error::InvalidBackup)?;
        let (hashes, rest) = bytes.as_chunks::<64>();
        if !rest.is_empty()
            || &Sha512::digest(body) != checksum
            || hashes.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::InvalidBackup);
        }
        let additions: Vec<_> = hashes
            .iter()
            .copied()
            .filter(|hash| !own.authorized.contains(hash))
            .collect();
        let count = additions.len();
        if count != 0 && !persist(&additions) {
            return Err(Error::CommitFailed);
        }
        own.authorized.extend(additions);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VerifyingKey87, checkpoint::WitnessPolicy, client::Pending};

    #[test]
    fn merge_preserves_local_authorizations_and_pending_state() {
        let log = VerifyingKey87::from_bytes(&[1; VerifyingKey87::SIZE]);
        let mut client = Client::new(&log, WitnessPolicy::new([], 0, 0).unwrap());
        let id = Identity::from_bytes([2; 64]);
        assert_eq!(client.export_authorizations(id), Err(Error::UnknownOwner));
        client.register_own(id, None);
        client
            .state
            .own
            .get_mut(&id)
            .unwrap()
            .authorized
            .extend([[3; 64], [4; 64]]);
        let backup = client.export_authorizations(id).unwrap();
        let own = client.state.own.get_mut(&id).unwrap();
        own.authorized = [[4; 64], [5; 64]].into();
        own.pending = Some(Pending {
            leaf_hash: [5; 64],
            ek: None,
        });
        let mut expected = client.state.clone();
        expected
            .own
            .get_mut(&id)
            .unwrap()
            .authorized
            .insert([3; 64]);
        assert_eq!(
            client.import_authorizations(id, &backup, |hashes| {
                assert_eq!(hashes, &[[3; 64]]);
                true
            }),
            Ok(1)
        );
        assert_eq!(client.state, expected);
    }
}
