//! Actual Trash key events, transparency log, witnesses, and offline client (KEYS.md §§3–8).
//!
//! This experimental crate performs no I/O. The caller supplies storage, fresh
//! key material, and a hedged ML-DSA signer. To ingest an event, parse its
//! framing, look up its identity, and optionally reject obvious conflicts
//! before verifying its signature. Only a verified event can produce a new
//! state. Recheck against the current state when committing the update.
//!
//! ```
//! use actual_trash_keys::{Event, SigningRequest, State};
//! use verified_garbage::mldsa87::SigningKey87;
//!
//! // Public test seed. Register a signing-only identity.
//! let key = SigningKey87::from_seed(&[1; 32]).unwrap();
//! let request = SigningRequest::publish(key.verifying_key(), None, None)?;
//! let signature = key.sign(request.message(), request.context()).unwrap();
//! let bytes = request.finish(&signature)?;
//! let event = Event::parse(&bytes)?;
//! let state = event.verify()?.transition(None)?;
//! std::assert_matches!(state, State::Active { seq: 0, ek: None, .. });
//! # Ok::<(), actual_trash_keys::Error>(())
//! ```
#![forbid(unsafe_code)]

pub mod checkpoint;
pub mod client;
mod event;
pub mod log;
mod state;
pub mod tlog;
pub mod witness;

pub use actual_trash_identity::{Identity, InvalidIdentity};
pub use event::{Event, Revocation, SigningRequest, VerifiedEvent, decode_revoke, encode_revoke};
pub use state::State;
pub use tlog::leaf_hash;
pub use verified_garbage::{
    mldsa87::VerifyingKey87,
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};

/// Framing and standalone failures are distinct from conflicts with log state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    InvalidKey,
    InvalidSignature,
    Conflict,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed key event",
            Self::InvalidKey => "invalid encapsulation key",
            Self::InvalidSignature => "invalid key event signature",
            Self::Conflict => "key event conflicts with current identity state",
        })
    }
}

impl std::error::Error for Error {}
