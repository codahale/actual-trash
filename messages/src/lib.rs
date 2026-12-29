//! Sign, encrypt, and verify files with Actual Trash.
//!
//! This is an experimental post-quantum protocol combining `ML-DSA-87`
//! identities (identified compactly by 64-byte `pkh_mldsa` [`Identity`] hashes,
//! with full sender verifying keys embedded in messages and detached signatures
//! for offline discovery), `ML-KEM-1024` confidentiality keys (with Kemeleon
//! ciphertext encoding), a shared salted 1 MiB RFC 9162 compact Merkle tree,
//! `AES-256-GCM`, `AES-256-CTR`, `SHA-512`, and `HKDF-SHA-512`. Neither the
//! protocol nor this implementation has been independently reviewed or audited.
//! Use disposable keys and test data. See `MESSAGES.md` in the repository root
//! for the wire formats, threat model, and security arguments.
//!
//! # Operations at a glance
//!
//! | Goal | API |
//! |---|---|
//! | Cryptographic key types (re-exported from `verified-garbage`) and identity hash | [`Signer`], [`Identity`], [`SigningKey87`], [`VerifyingKey87`], [`DecapsulationKey1024`], [`EncapsulationKey1024`] |
//! | Sign and encrypt a file (streaming) | [`encrypt`] |
//! | Verify and decrypt a whole message | [`decrypt`] |
//! | Verify an encrypted message without decrypting | [`authenticate`] |
//! | Seek and read part of an encrypted message | [`decrypt_reader`], [`DecryptReader`] |
//! | Create a flat or indexed detached signature | [`sign`], [`sign_indexed`] |
//! | Verify a detached signature (whole file or staged) | [`verify`], [`verify_reader`] |
//! | Check an indexed signer before reading file data | [`OpenedSignature`] |
//! | Stream or range-verify an indexed signature | [`verify_stream`], [`verify_range`] |
//! | Seek through a file with an indexed signature | [`VerifiedReader::open`] |
//! | Add or strip a detached signature index | [`index_signature`], [`strip_index`] |
//!
//! # Encrypt and decrypt
//!
//! Pass `ML-DSA-87` and `ML-KEM-1024` keys (and compact [`Identity`] hashes)
//! directly:
//!
//! ```
//! use actual_trash_messages::{
//!     DecapsulationKey1024, Identity, SigningKey87, decrypt, encrypt,
//! };
//!
//! let alice_sk = SigningKey87::from_seed(&[1; 32]).unwrap();
//! let bob_sk = SigningKey87::from_seed(&[2; 32]).unwrap();
//! let bob_id = Identity::from(bob_sk.verifying_key());
//! let bob_dk = DecapsulationKey1024::from_seed(&[7; 64]).unwrap();
//! let recipients = [(bob_id, bob_dk.encapsulation_key())];
//! let senders = [Identity::from(alice_sk.verifying_key())];
//! let mut message = Vec::new();
//! encrypt(
//!     &alice_sk,
//!     &recipients,
//!     b"Hello, Bob.".as_slice(),
//!     &mut message,
//! )?;
//!
//! let mut file = Vec::new();
//! let matched = decrypt(
//!     &[(bob_id, &bob_dk)],
//!     &senders,
//!     message.as_slice(),
//!     &mut file,
//! )?;
//! assert_eq!(matched.sender, *alice_sk.verifying_key());
//! assert_eq!(matched.recipient.0, bob_id);
//! assert_eq!(matched.recipient.1, *bob_dk.encapsulation_key());
//! assert_eq!(file, b"Hello, Bob.");
//! # Ok::<(), actual_trash_messages::Error>(())
//! ```
//!
//! # Sign and verify a file
//!
//! Detached signatures use only `ML-DSA-87` keys:
//!
//! ```
//! use actual_trash_messages::{Identity, SigningKey87, sign, verify};
//!
//! let key = SigningKey87::from_seed(&[3; 32]).unwrap();
//! let signers = [Identity::from(key.verifying_key())];
//! let file = b"release notes".as_slice();
//! let signature = sign(&key, file)?;
//! let verified = verify(&signers, file, signature.as_slice())?;
//! assert_eq!(*verified.signer, signers[0]);
//! assert_eq!(verified.verifying_key, *key.verifying_key());
//! assert_eq!(verified.file_len, file.len() as u64);
//! # Ok::<(), actual_trash_messages::Error>(())
//! ```
//!
//! An index also lets you verify 1 MiB leaves as they arrive with
//! [`verify_stream`] or check part of a seekable file with [`verify_range`].
//! For repeated reads through [`std::io::Read`] and [`std::io::Seek`], open a [`VerifiedReader`].
//! Use [`index_signature`] and [`strip_index`] to convert between encodings
//! without signing again.
//!
//! ```
//! use actual_trash_messages::{Identity, SigningKey87, index_signature, sign, strip_index, verify_range};
//! use std::io::Cursor;
//!
//! let key = SigningKey87::from_seed(&[3; 32]).unwrap();
//! let signers = [Identity::from(key.verifying_key())];
//! let file = b"release notes".as_slice();
//! let flat = sign(&key, file)?;
//! let mut indexed = Vec::new();
//! index_signature(flat.as_slice(), file, Cursor::new(Vec::new()), &mut indexed)?;
//! assert_eq!(strip_index(indexed.as_slice())?, flat);
//!
//! let mut part = Vec::new();
//! verify_range(&signers, Cursor::new(file), Cursor::new(indexed), 8, Some(5), &mut part)?;
//! assert_eq!(part, b"notes");
//! # Ok::<(), actual_trash_messages::Error>(())
//! ```
//!
//! # Security notes
//!
//! - **Key management is out of scope.** This crate does not manage key
//!   storage, distribution, rotation, expiration, or revocation; callers supply
//!   trusted `ML-DSA-87` / `ML-KEM-1024` keys and [`Identity`] hashes directly.
//! - **Mandatory Padmé padding.** [`encrypt`] always pads recipient counts with
//!   `max(8, Padmé(r))` (grouping 1–8 real recipients into 8 entries) and pads
//!   transmitted message lengths to `Padmé(M)`. Receivers enforce both rules.
//! - **Detached signature disclosure.** Detached signatures carry a 1-byte
//!   encoding tag and the signer's 2,592-byte `ML-DSA-87` verifying key, and
//!   indexed signatures also publish the exact file length and Merkle tree
//!   hashes.
//!
//! # Performance and memory
//!
//! [`encrypt`], [`decrypt`], [`authenticate`], detached signing, index construction,
//! and flat signature verification process a single chunk on the calling thread.
//! Larger inputs use a bounded Rayon pipeline with at most one more chunk buffer
//! than the pool's thread count, capped at nine 1 MiB buffers (9 MiB total).
//! Buffers grow from 64 KiB. The Merkle stack holds at most 28 hashes for
//! messages or 44 for detached signatures.
//!
//! [`DecryptReader`] caches one verified chunk of up to 1 MiB and one authenticated
//! tree path (at most 28 nodes). Indexed verification with [`verify_reader`] or
//! [`verify_range`] uses the same pipeline with at most eight 1 MiB buffers.
//! [`verify_stream`] and [`VerifiedReader`] buffer one 1 MiB leaf at a time.
//! [`VerifiedReader`] also caches one tree path.
#![forbid(unsafe_code)]

mod boxed;
mod chunks;
mod dem;
mod digest;
mod error;
mod header;
mod io_util;
mod kemeleon;
mod keys;
mod layout;
mod signature;
mod signcryption;

pub use error::Error;
pub use keys::{Identity, PinnedSigner, Signer};
pub use signature::{
    FLAT_SIGNATURE_SIZE, OpenedSignature, Verification, VerifiedReader, index_signature, sign,
    sign_indexed, strip_index, verify, verify_range, verify_reader, verify_stream,
};
pub use signcryption::{
    Authentication, DecryptReader, Identities, authenticate, decrypt, decrypt_reader, encrypt,
};
pub use verified_garbage::{
    mldsa87::{SigningKey87, VerifyingKey87},
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
};

/// Maximum number of recipient targets (`2^12 = 4,096`), including dummy
/// entries added by [`encrypt`].
pub const MAX_RECIPIENTS: usize = 1 << 12;

/// Largest file you can encrypt, in bytes (256 TiB).
/// Detached signatures support files up to `u64::MAX` bytes.
pub const MAX_PAYLOAD_LEN: u64 = 1 << 48;

/// Maximum encrypted message size in bytes, including Padmé padding
/// (`65 * 2^42 = 260 TiB`).
pub const MAX_MESSAGE_LEN: u64 = 65 * (1 << 42);

/// Size of a chunk in encrypted messages and a Merkle tree leaf in detached
/// signatures, in bytes (1 MiB).
pub const CHUNK_SIZE: usize = 1 << 20;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
#[path = "fuzz_hooks.rs"]
pub mod __fuzz;

#[cfg(test)]
#[path = "../../test-support/proptest.rs"]
mod proptest_support;
#[cfg(test)]
pub(crate) use proptest_support::proptest_config;
#[cfg(test)]
mod vectors;
