//! Event framing, standalone verification and signing (KEYS.md §4).

use actual_trash_identity::{pkh_kem, pkh_mldsa_bytes};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::borrow::Cow;

use crate::{
    DecapsulationKey1024, EncapsulationKey1024, Error, Identity, State, VerifyingKey87, leaf_hash,
    state::next_publish,
};

const PUBLISH: u8 = 1;
const REVOKE: u8 = 2;
const PUBLISH_WITH_KEY: u8 = 3;
const PUBLISH_CONTEXT: &[u8] = b"actual-trash-v1 sig:key:publish";
const REVOKE_CONTEXT: &[u8] = b"actual-trash-v1 sig:key:revoke";

const VK_END: usize = 1 + VerifyingKey87::SIZE;
const PREV_END: usize = VK_END + 8 + 64;
const SIG_SIZE: usize = VerifyingKey87::SIGNATURE_SIZE;
const REVOKE_SIZE: usize = VK_END + SIG_SIZE;
const PUBLISH_SIZE: usize = PREV_END + SIG_SIZE;
const WITH_KEY_SIZE: usize = PUBLISH_SIZE + EncapsulationKey1024::SIZE;

fn publish_message(
    id: Identity,
    seq: u64,
    prev_hash: &[u8; 64],
    ek_hash: Option<[u8; 64]>,
) -> [u8; 201] {
    let mut message = [0; 201];
    message[..64].copy_from_slice(id.as_bytes());
    message[64..72].copy_from_slice(&seq.to_be_bytes());
    message[72..136].copy_from_slice(prev_hash);
    if let Some(hash) = ek_hash {
        message[136] = 1;
        message[137..].copy_from_slice(&hash);
    }
    message
}

/// A compact message and context for an external hedged ML-DSA-87 signer.
pub struct SigningRequest<'a> {
    vk: &'a VerifyingKey87,
    context: &'static [u8],
    message: Vec<u8>,
    bytes: Vec<u8>,
}

impl<'a> SigningRequest<'a> {
    /// Prepare the next Publish for the state of `vk`. Supply a locally
    /// generated, fresh decapsulation key (§2.4), or `None` for signing only.
    pub fn publish(
        vk: &'a VerifyingKey87,
        previous: Option<&State>,
        dk: Option<&DecapsulationKey1024>,
    ) -> Result<Self, Error> {
        let ek = dk.map(DecapsulationKey1024::encapsulation_key);
        let (seq, prev_hash) = next_publish(previous, ek.map(EncapsulationKey1024::as_bytes))?;
        let (tag, size) = if ek.is_some() {
            (PUBLISH_WITH_KEY, WITH_KEY_SIZE)
        } else {
            (PUBLISH, PUBLISH_SIZE)
        };
        let mut bytes = Vec::with_capacity(size);
        bytes.push(tag);
        bytes.extend_from_slice(vk.as_bytes());
        bytes.extend_from_slice(&seq.to_be_bytes());
        bytes.extend_from_slice(&prev_hash);
        if let Some(ek) = ek {
            bytes.extend_from_slice(ek.as_bytes());
        }
        Ok(Self {
            vk,
            context: PUBLISH_CONTEXT,
            message: publish_message(Identity::from(vk), seq, &prev_hash, ek.map(pkh_kem)).to_vec(),
            bytes,
        })
    }

    /// Prepare a permanent Revoke independent of the current sequence number.
    pub fn revoke(vk: &'a VerifyingKey87) -> Self {
        let mut bytes = Vec::with_capacity(REVOKE_SIZE);
        bytes.push(REVOKE);
        bytes.extend_from_slice(vk.as_bytes());
        Self {
            vk,
            context: REVOKE_CONTEXT,
            message: Identity::from(vk).as_bytes().to_vec(),
            bytes,
        }
    }

    /// Pure-mode ML-DSA message.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Domain separation context for the signer.
    pub fn context(&self) -> &'static [u8] {
        self.context
    }

    /// Check the supplied signature and assemble the exact wire bytes.
    /// Persist authorization of a Publish's [leaf_hash] before releasing it (§8.1).
    pub fn finish(mut self, signature: &[u8; SIG_SIZE]) -> Result<Vec<u8>, Error> {
        self.vk
            .verify(self.message(), self.context(), signature)
            .map_err(|_| Error::InvalidSignature)?;
        self.bytes.extend_from_slice(signature);
        Ok(self.bytes)
    }

    /// Finish a Revoke and retain the result of checking the signature.
    pub fn finish_revoke(self, signature: &[u8; SIG_SIZE]) -> Result<Revocation<'static>, Error> {
        if self.bytes[0] != REVOKE {
            return Err(Error::Malformed);
        }
        let id = Identity::from(self.vk);
        Ok(Revocation {
            id,
            bytes: Cow::Owned(self.finish(signature)?),
        })
    }
}

#[derive(Clone, Copy)]
struct Publish<'a> {
    seq: u64,
    prev_hash: &'a [u8; 64],
    ek: Option<&'a [u8; EncapsulationKey1024::SIZE]>,
}

/// A structurally valid event. Its identity is unauthenticated until [Self::verify] succeeds.
#[derive(Clone, Copy)]
pub struct Event<'a> {
    bytes: &'a [u8],
    id: Identity,
    publish: Option<Publish<'a>>,
}

impl<'a> Event<'a> {
    /// Supported raw event lengths, from shortest to longest.
    pub const SIZES: [usize; 3] = [REVOKE_SIZE, PUBLISH_SIZE, WITH_KEY_SIZE];
    pub const MAX_SIZE: usize = WITH_KEY_SIZE;

    /// Exact wire length selected by the first byte of an event (§4.1).
    pub fn size_for_tag(tag: u8) -> Result<usize, Error> {
        match tag {
            PUBLISH => Ok(PUBLISH_SIZE),
            REVOKE => Ok(REVOKE_SIZE),
            PUBLISH_WITH_KEY => Ok(WITH_KEY_SIZE),
            _ => Err(Error::Malformed),
        }
    }

    /// Split the first complete raw event from a stream (§4.1). Retain the
    /// input on `None` and retry with more bytes. At EOF, `None` is truncation
    /// if an event was expected. The remainder can start with proof bytes.
    pub fn decode(input: &'a [u8]) -> Result<Option<(Self, &'a [u8])>, Error> {
        let Some(&tag) = input.first() else {
            return Ok(None);
        };
        let len = Self::size_for_tag(tag)?;
        let Some((bytes, rest)) = input.split_at_checked(len) else {
            return Ok(None);
        };
        let publish = (tag != REVOKE).then(|| Publish {
            seq: u64::from_be_bytes(bytes[VK_END..VK_END + 8].try_into().unwrap()),
            prev_hash: bytes[VK_END + 8..PREV_END].try_into().unwrap(),
            ek: (tag == PUBLISH_WITH_KEY)
                .then(|| bytes[PREV_END..len - SIG_SIZE].try_into().unwrap()),
        });
        let id = Identity::from_bytes(pkh_mldsa_bytes(bytes[1..VK_END].try_into().unwrap()));
        Ok(Some((Self { bytes, id, publish }, rest)))
    }

    /// Require one complete event and no trailing bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        match Self::decode(bytes)? {
            Some((event, [])) => Ok(event),
            _ => Err(Error::Malformed),
        }
    }

    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Proposed sequence and predecessor, absent for a revocation.
    pub fn publication(&self) -> Option<(u64, &'a [u8; 64])> {
        self.publish.map(|p| (p.seq, p.prev_hash))
    }

    /// Index into the identity map.
    pub fn identity(&self) -> Identity {
        self.id
    }

    /// Whether the wire tag is Revoke.
    pub fn is_revoke(&self) -> bool {
        self.publish.is_none()
    }

    /// Check whether the event could be effective in a reduced key state.
    /// This cannot determine admission or inclusion in an audit history.
    pub fn precheck(&self, previous: Option<&State>) -> Result<(), Error> {
        if let Some(p) = self.publish {
            let (seq, hash) = next_publish(previous, p.ek)?;
            // At genesis a nonzero prev_hash is a standalone error, not a conflict.
            if p.seq != seq || (seq != 0 && *p.prev_hash != hash) {
                return Err(Error::Conflict);
            }
        } else if matches!(previous, Some(State::Revoked)) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Verify independently of log state (§4.1).
    pub fn verify(self) -> Result<VerifiedEvent<'a>, Error> {
        let vk = VerifyingKey87::from_bytes(self.bytes[1..VK_END].try_into().unwrap());
        let signature = self.bytes.last_chunk::<SIG_SIZE>().unwrap();
        let (ek, ek_hash) = if let Some(p) = self.publish {
            if p.seq == 0 && *p.prev_hash != [0; 64] {
                return Err(Error::Malformed);
            }
            let ek =
                p.ek.map(EncapsulationKey1024::from_bytes)
                    .transpose()
                    .map_err(|_| Error::InvalidKey)?;
            let ek_hash = ek.as_ref().map(pkh_kem);
            let message = publish_message(self.id, p.seq, p.prev_hash, ek_hash);
            vk.verify(&message, PUBLISH_CONTEXT, signature)
                .map_err(|_| Error::InvalidSignature)?;
            (ek.map(Box::new), ek_hash)
        } else {
            vk.verify(self.id.as_bytes(), REVOKE_CONTEXT, signature)
                .map_err(|_| Error::InvalidSignature)?;
            (None, None)
        };
        Ok(VerifiedEvent {
            event: self,
            ek,
            ek_hash,
        })
    }
}

/// An event that passed all standalone checks. It may still conflict with log state.
pub struct VerifiedEvent<'a> {
    event: Event<'a>,
    ek: Option<Box<EncapsulationKey1024>>,
    pub(crate) ek_hash: Option<[u8; 64]>,
}

impl<'a> VerifiedEvent<'a> {
    pub fn event(&self) -> Event<'a> {
        self.event
    }

    /// The public encryption key in a verified Publish, if present. This
    /// does not imply that the event was admitted or is still current.
    pub fn encapsulation_key(&self) -> Option<&EncapsulationKey1024> {
        self.ek.as_deref()
    }

    /// Extract an effective key change. For indexed replay, including
    /// ineffective publications, use [crate::directory::Leaf::apply].
    pub fn transition(self, previous: Option<&State>) -> Result<State, Error> {
        self.event.precheck(previous)?;
        Ok(match self.event.publish {
            Some(p) => State::Active {
                seq: p.seq,
                ek: self.ek,
                leaf_hash: leaf_hash(self.event.bytes),
            },
            None => State::Revoked,
        })
    }
}

/// An authenticated Revoke certificate. Its identity and exact signed bytes
/// stay together through local import and independent submission.
#[derive(Debug, PartialEq, Eq)]
pub struct Revocation<'a> {
    id: Identity,
    bytes: Cow<'a, [u8]>,
}

impl<'a> Revocation<'a> {
    /// Exact length of the unpadded Base64 certificate.
    pub const TEXT_SIZE: usize = (REVOKE_SIZE * 8).div_ceil(6);

    /// Check the event type and standalone signature before accepting raw bytes.
    pub fn verify(bytes: impl Into<Cow<'a, [u8]>>) -> Result<Self, Error> {
        let bytes = bytes.into();
        let event = Event::parse(&bytes)?;
        if !event.is_revoke() {
            return Err(Error::Malformed);
        }
        event.verify()?;
        Ok(Self {
            id: event.identity(),
            bytes,
        })
    }

    pub fn identity(&self) -> Identity {
        self.id
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Canonical unpadded URL-safe Base64 (§4.3).
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.as_bytes())
    }
}

/// Encode a verified Revoke as canonical unpadded URL-safe Base64 (§4.3).
pub fn encode_revoke(bytes: &[u8]) -> Result<String, Error> {
    Ok(Revocation::verify(bytes)?.encode())
}

/// Strictly decode and verify an out-of-band Revoke before import (§§4.3, 8.1).
pub fn decode_revoke(text: &str) -> Result<Revocation<'static>, Error> {
    if text.len() != Revocation::TEXT_SIZE {
        return Err(Error::Malformed);
    }
    let bytes = URL_SAFE_NO_PAD.decode(text).map_err(|_| Error::Malformed)?;
    Revocation::verify(bytes)
}
