//! Canonical binary codec for the encrypted keyring payload (`KEYS.md §6.1`).
use std::collections::HashSet;

use zeroize::Zeroizing;

use super::{Error, Nickname, Result};
use crate::{
    Identity, MAX_KEM_KEYS, Recipient, SecretKey,
    keys::{KEM_SEED_SIZE, SLH_SECRET_KEY_SIZE},
};

const PAYLOAD_VERSION: u8 = 1;
const MIN_SECRET_RECORD_SIZE: usize = SLH_SECRET_KEY_SIZE + 8 + 1;
const SECRET_KEM_RECORD_SIZE: usize = KEM_SEED_SIZE + 8 + 8;
const MIN_PEER_RECORD_SIZE: usize = Identity::SIZE + 8 + 4;
const PEER_KEM_RECORD_SIZE: usize = Recipient::ENCAPSULATION_KEY_SIZE + 8 + 8;
const MIN_NICKNAME_RECORD_SIZE: usize = 1 + 1 + Identity::SIZE;

#[derive(Clone)]
pub(super) struct SecretKemRecord {
    pub(super) seed: Zeroizing<[u8; KEM_SEED_SIZE]>,
    pub(super) not_before: u64,
    pub(super) not_after: u64,
}

#[derive(Clone)]
pub(super) struct SecretIdentityRecord {
    pub(super) identity: Identity,
    pub(super) sk: Zeroizing<[u8; SLH_SECRET_KEY_SIZE]>,
    pub(super) created_at: u64,
    pub(super) kem_keys: Vec<SecretKemRecord>,
}

impl SecretIdentityRecord {
    pub(super) fn from_secret_key(key: &SecretKey, created_at: u64) -> Self {
        let mut sk = Zeroizing::new([0u8; SLH_SECRET_KEY_SIZE]);
        sk.copy_from_slice(key.slh_secret_key_bytes());
        let kem_keys = key
            .kem_key_records()
            .map(|(seed, not_before, not_after)| {
                let mut stored = Zeroizing::new([0u8; KEM_SEED_SIZE]);
                stored.copy_from_slice(seed);
                SecretKemRecord {
                    seed: stored,
                    not_before,
                    not_after,
                }
            })
            .collect();
        Self {
            identity: key.identity(),
            sk,
            created_at,
            kem_keys,
        }
    }

    pub(super) fn to_secret_key(&self) -> Result<SecretKey> {
        let mut records = Zeroizing::new(Vec::with_capacity(self.kem_keys.len()));
        for kem in &self.kem_keys {
            records.push(([0u8; KEM_SEED_SIZE], kem.not_before, kem.not_after));
            records.last_mut().unwrap().0.copy_from_slice(&*kem.seed);
        }
        let key = SecretKey::from_trusted_parts(&self.sk, &records)
            .map_err(|_| Error::Corrupt("invalid secret key record"))?;
        if key.identity() != self.identity {
            return Err(Error::Corrupt("secret key does not match identity"));
        }
        Ok(key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeerKemRecord {
    pub(super) recipient: Recipient,
    pub(super) not_before: u64,
    pub(super) not_after: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PeerIdentityRecord {
    pub(super) identity: Identity,
    pub(super) created_at: u64,
    pub(super) kem_keys: Vec<PeerKemRecord>,
}

#[derive(Clone, Default)]
pub(super) struct KeyringState {
    pub(super) default_identity: Option<Identity>,
    pub(super) secrets: Vec<SecretIdentityRecord>,
    pub(super) peers: Vec<PeerIdentityRecord>,
    pub(super) nicknames: Vec<(Nickname, Identity)>,
}

/// Encode `state` into the canonical `KEYS.md §6.1` binary keyring payload.
pub(super) fn encode(state: &KeyringState) -> Result<Zeroizing<Vec<u8>>> {
    let secret_count = u32::try_from(state.secrets.len()).map_err(|_| Error::TooLarge)?;
    let peer_count = u32::try_from(state.peers.len()).map_err(|_| Error::TooLarge)?;
    let nickname_count = u32::try_from(state.nicknames.len()).map_err(|_| Error::TooLarge)?;

    let mut out = Zeroizing::new(Vec::new());
    out.push(PAYLOAD_VERSION);

    match state.default_identity {
        None => out.push(0),
        Some(id) => {
            out.push(1);
            out.extend_from_slice(id.as_bytes());
        }
    }

    out.extend_from_slice(&secret_count.to_be_bytes());
    for rec in &state.secrets {
        out.extend_from_slice(&*rec.sk);
        out.extend_from_slice(&rec.created_at.to_be_bytes());
        let kem_count = u8::try_from(rec.kem_keys.len())
            .map_err(|_| Error::Corrupt("too many secret KEM keys"))?;
        out.push(kem_count);
        for kem in &rec.kem_keys {
            out.extend_from_slice(&*kem.seed);
            out.extend_from_slice(&kem.not_before.to_be_bytes());
            out.extend_from_slice(&kem.not_after.to_be_bytes());
        }
    }

    out.extend_from_slice(&peer_count.to_be_bytes());
    for rec in &state.peers {
        out.extend_from_slice(rec.identity.as_bytes());
        out.extend_from_slice(&rec.created_at.to_be_bytes());
        let kem_count = u32::try_from(rec.kem_keys.len()).map_err(|_| Error::TooLarge)?;
        out.extend_from_slice(&kem_count.to_be_bytes());
        for kem in &rec.kem_keys {
            out.extend_from_slice(kem.recipient.encapsulation_key_bytes());
            out.extend_from_slice(&kem.not_before.to_be_bytes());
            out.extend_from_slice(&kem.not_after.to_be_bytes());
        }
    }

    out.extend_from_slice(&nickname_count.to_be_bytes());
    for (nick, id) in &state.nicknames {
        let raw = nick.as_str().as_bytes();
        let len = u8::try_from(raw.len()).map_err(|_| Error::Corrupt("invalid nickname length"))?;
        out.push(len);
        out.extend_from_slice(raw);
        out.extend_from_slice(id.as_bytes());
    }

    Ok(out)
}

/// Decode and validate a canonical `KEYS.md §6.1` binary keyring payload.
pub(super) fn decode(bytes: &[u8]) -> Result<KeyringState> {
    let mut cur = Reader(bytes);
    let version = cur.read_u8()?;
    if version != PAYLOAD_VERSION {
        return Err(Error::Corrupt("unsupported keyring payload version"));
    }

    let default_identity = match cur.read_u8()? {
        0 => None,
        1 => Some(Identity::from_bytes(
            cur.read_array::<{ Identity::SIZE }>()?,
        )),
        _ => return Err(Error::Corrupt("invalid default identity tag")),
    };

    let secret_count = cur.read_count(MIN_SECRET_RECORD_SIZE)?;
    let mut secrets = Vec::with_capacity(secret_count);
    let mut secret_ids = HashSet::with_capacity(secret_count);
    for _ in 0..secret_count {
        let sk_raw = cur.read_array::<SLH_SECRET_KEY_SIZE>()?;
        let sk = Zeroizing::new(sk_raw);
        let vk: [u8; Identity::SIZE] = sk[SLH_SECRET_KEY_SIZE - Identity::SIZE..]
            .try_into()
            .unwrap();
        let identity = Identity::from_bytes(vk);
        if !secret_ids.insert(identity) {
            return Err(Error::Corrupt("duplicate secret identity"));
        }
        let created_at = cur.read_u64()?;
        let kem_count = usize::from(cur.read_u8()?);
        if kem_count > MAX_KEM_KEYS {
            return Err(Error::Corrupt("too many secret KEM keys"));
        }
        if kem_count
            .checked_mul(SECRET_KEM_RECORD_SIZE)
            .is_none_or(|need| need > cur.remaining())
        {
            return Err(Error::Corrupt("truncated secret KEM records"));
        }
        let mut kem_keys = Vec::with_capacity(kem_count);
        let mut seen_d = HashSet::with_capacity(kem_count);
        for _ in 0..kem_count {
            let seed = Zeroizing::new(cur.read_array::<KEM_SEED_SIZE>()?);
            let not_before = cur.read_u64()?;
            let not_after = cur.read_u64()?;
            if not_before >= not_after {
                return Err(Error::Corrupt("invalid secret KEM validity window"));
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(&seed[..32]);
            if !seen_d.insert(d) {
                return Err(Error::Corrupt("duplicate secret KEM d prefix"));
            }
            kem_keys.push(SecretKemRecord {
                seed,
                not_before,
                not_after,
            });
        }
        secrets.push(SecretIdentityRecord {
            identity,
            sk,
            created_at,
            kem_keys,
        });
    }

    if let Some(default_id) = default_identity
        && !secret_ids.contains(&default_id)
    {
        return Err(Error::Corrupt("default identity is not a secret identity"));
    }

    let peer_count = cur.read_count(MIN_PEER_RECORD_SIZE)?;
    let mut peers = Vec::with_capacity(peer_count);
    let mut peer_ids = HashSet::with_capacity(peer_count);
    for _ in 0..peer_count {
        let identity = Identity::from_bytes(cur.read_array::<{ Identity::SIZE }>()?);
        if secret_ids.contains(&identity) || !peer_ids.insert(identity) {
            return Err(Error::Corrupt("duplicate peer identity"));
        }
        let created_at = cur.read_u64()?;
        let kem_count = cur.read_count(PEER_KEM_RECORD_SIZE)?;
        let mut kem_keys: Vec<PeerKemRecord> = Vec::with_capacity(kem_count);
        for _ in 0..kem_count {
            let ek = cur.read_array::<{ Recipient::ENCAPSULATION_KEY_SIZE }>()?;
            let not_before = cur.read_u64()?;
            let not_after = cur.read_u64()?;
            if not_before >= not_after {
                return Err(Error::Corrupt("invalid peer KEM validity window"));
            }
            if let Some(prev) = kem_keys.last()
                && prev.recipient.encapsulation_key_bytes() >= &ek
            {
                return Err(Error::Corrupt("peer KEM keys are not strictly sorted"));
            }
            let recipient = Recipient::from_bytes(identity, &ek)
                .map_err(|_| Error::Corrupt("invalid peer encapsulation key"))?;
            kem_keys.push(PeerKemRecord {
                recipient,
                not_before,
                not_after,
            });
        }
        peers.push(PeerIdentityRecord {
            identity,
            created_at,
            kem_keys,
        });
    }

    let nickname_count = cur.read_count(MIN_NICKNAME_RECORD_SIZE)?;
    let mut nicknames = Vec::with_capacity(nickname_count);
    let mut seen_nicks = HashSet::with_capacity(nickname_count);
    for _ in 0..nickname_count {
        let len = usize::from(cur.read_u8()?);
        let raw = cur.read_slice(len)?;
        let text = std::str::from_utf8(raw).map_err(|_| Error::Corrupt("non-UTF-8 nickname"))?;
        let nick = Nickname::new(text).map_err(|_| Error::Corrupt("invalid nickname"))?;
        let identity = Identity::from_bytes(cur.read_array::<{ Identity::SIZE }>()?);
        if !secret_ids.contains(&identity) && !peer_ids.contains(&identity) {
            return Err(Error::Corrupt("nickname references unknown identity"));
        }
        if !seen_nicks.insert(nick.clone()) {
            return Err(Error::Corrupt("duplicate nickname"));
        }
        nicknames.push((nick, identity));
    }

    if cur.remaining() != 0 {
        return Err(Error::Corrupt("trailing bytes in keyring payload"));
    }

    nicknames.sort_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));

    Ok(KeyringState {
        default_identity,
        secrets,
        peers,
        nicknames,
    })
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.0.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        if self.0.len() < len {
            return Err(Error::Corrupt("unexpected end of keyring payload"));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let slice = self.read_slice(N)?;
        Ok(slice.try_into().unwrap())
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    fn read_count(&mut self, min_item_size: usize) -> Result<usize> {
        let count =
            usize::try_from(self.read_u32()?).map_err(|_| Error::Corrupt("count overflow"))?;
        if count
            .checked_mul(min_item_size)
            .is_none_or(|need| need > self.remaining())
        {
            return Err(Error::Corrupt("truncated keyring payload"));
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn codec_round_trip_and_corruption_rejections() {
        let mut sk = SecretKey::from_slh_seed(&[1u8; 96]);
        sk.add_kem_seed(&[2u8; 64], 100, u64::MAX).unwrap();

        let mut peer = SecretKey::from_slh_seed(&[3u8; 96]);
        peer.add_kem_seed(&[4u8; 64], 50, 500).unwrap();
        let peer_pub = peer.public_key_set().unwrap();

        let state = KeyringState {
            default_identity: Some(sk.identity()),
            secrets: vec![SecretIdentityRecord::from_secret_key(&sk, 10)],
            peers: vec![PeerIdentityRecord {
                identity: peer_pub.identity(),
                created_at: 20,
                kem_keys: peer_pub
                    .kem_keys()
                    .iter()
                    .map(|k| PeerKemRecord {
                        recipient: k.recipient(),
                        not_before: k.not_before(),
                        not_after: k.not_after(),
                    })
                    .collect(),
            }],
            nicknames: vec![
                (Nickname::new("alice").unwrap(), sk.identity()),
                (Nickname::new("bob").unwrap(), peer_pub.identity()),
            ],
        };

        let encoded = encode(&state).unwrap();
        let decoded = decode(&encoded).unwrap();
        assert_eq!(decoded.default_identity, state.default_identity);
        assert_eq!(decoded.secrets.len(), 1);
        assert_eq!(decoded.secrets[0].identity, sk.identity());
        assert_eq!(decoded.secrets[0].kem_keys[0].not_after, u64::MAX);
        assert_eq!(decoded.peers, state.peers);
        assert_eq!(decoded.nicknames, state.nicknames);

        // Trailing bytes rejected.
        let mut trailing = encoded.to_vec();
        trailing.push(0);
        assert!(matches!(decode(&trailing), Err(Error::Corrupt(_))));

        // Truncated payload rejected.
        assert!(matches!(
            decode(&encoded[..encoded.len() - 1]),
            Err(Error::Corrupt(_))
        ));

        // Wrong version rejected.
        let mut bad_ver = encoded.to_vec();
        bad_ver[0] = 2;
        assert!(matches!(decode(&bad_ver), Err(Error::Corrupt(_))));
    }

    proptest! {
        #![proptest_config(crate::proptest_config(64, file!()))]

        #[test]
        fn arbitrary_bytes_never_panic_in_codec_decode(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = decode(&bytes);
        }
    }
}
