//! Sign, encrypt, and verify files with Actual Trash.
//!
//! This is an experimental post-quantum protocol combining `SLH-DSA-SHAKE-256s`
//! identities, `ML-KEM-1024` confidentiality keys (with Kemeleon ciphertext
//! encoding), ephemeral 4-layer WOTS+ hypertrees for multi-chunk bodies,
//! `AES-256-GCM`, `AES-256-CTR`, `SHA-512`, and `HKDF-SHA-512`. Neither the
//! protocol nor this implementation has been independently reviewed or audited.
//! Use disposable keys and test data. See `MESSAGES.md` in the repository root
//! for the wire formats, threat model, and security arguments.
//!
//! # Operations at a glance
//!
//! | Goal | API |
//! |---|---|
//! | Cryptographic key types (re-exported from `verified-garbage`) | [`SigningKey256s`], [`VerifyingKey256s`], [`DecapsulationKey1024`], [`EncapsulationKey1024`] |
//! | Sign and encrypt a file (streaming) | [`encrypt`], [`Padding`], [`PaddingPolicy`] |
//! | Verify and decrypt a whole message | [`decrypt`], [`decrypt_with_options`], [`DecryptOptions`] |
//! | Verify an encrypted message without decrypting | [`authenticate`], [`authenticate_with_options`] |
//! | Seek and read part of an encrypted message | [`decrypt_reader`], [`decrypt_reader_with_options`], [`DecryptReader`] |
//! | Create a flat or indexed detached signature | [`sign`], [`sign_indexed`] |
//! | Verify a detached signature (whole file or staged) | [`verify`], [`verify_reader`] |
//! | Stream or range-verify an indexed signature | [`verify_stream`], [`verify_range`] |
//! | Add or strip a detached signature index | [`index_signature`], [`strip_index`] |
//!
//! # Encrypt and decrypt
//!
//! Pass `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` keys directly:
//!
//! ```
//! use actual_trash::{
//!     DecapsulationKey1024, Padding, SigningKey256s, decrypt, encrypt,
//! };
//!
//! let alice_sk = SigningKey256s::generate().unwrap();
//! let bob_sk = SigningKey256s::generate().unwrap();
//! let bob_dk = DecapsulationKey1024::from_seed(&[7; 64]).unwrap();
//! let recipients = [(bob_sk.verifying_key(), bob_dk.encapsulation_key())];
//! let senders = [alice_sk.verifying_key()];
//! let mut message = Vec::new();
//! encrypt(
//!     &alice_sk,
//!     &recipients,
//!     Padding::default(),
//!     b"Hello, Bob.".as_slice(),
//!     &mut message,
//! )?;
//!
//! let mut file = Vec::new();
//! let matched = decrypt(
//!     &[(bob_sk.verifying_key(), &bob_dk)],
//!     &senders,
//!     message.as_slice(),
//!     &mut file,
//! )?;
//! assert_eq!(matched.sender, *alice_sk.verifying_key());
//! assert_eq!(matched.recipient.0, *bob_sk.verifying_key());
//! assert_eq!(matched.recipient.1, *bob_dk.encapsulation_key());
//! assert_eq!(file, b"Hello, Bob.");
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! # Sign and verify a file
//!
//! Detached signatures use only `SLH-DSA-SHAKE-256s` keys:
//!
//! ```
//! use actual_trash::{SigningKey256s, sign, verify};
//!
//! let key = SigningKey256s::generate().unwrap();
//! let signers = [key.verifying_key()];
//! let file = b"release notes".as_slice();
//! let signature = sign(&key, file)?;
//! let signer = verify(&signers, file, signature.as_slice())?;
//! assert_eq!(*signer, signers[0]);
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! An index also lets you verify 1 MiB leaves as they arrive with
//! [`verify_stream`] or check part of a seekable file with [`verify_range`].
//! Use [`index_signature`] and [`strip_index`] to convert between encodings
//! without signing again.
//!
//! ```
//! use actual_trash::{SigningKey256s, index_signature, sign, strip_index, verify_range};
//! use std::io::Cursor;
//!
//! let key = SigningKey256s::generate().unwrap();
//! let signers = [key.verifying_key()];
//! let file = b"release notes".as_slice();
//! let flat = sign(&key, file)?;
//! let mut indexed = Vec::new();
//! index_signature(&flat, file, Cursor::new(Vec::new()), &mut indexed)?;
//! assert_eq!(strip_index(indexed.as_slice())?, flat);
//!
//! let mut part = Vec::new();
//! verify_range(&signers, Cursor::new(file), Cursor::new(indexed), 8, Some(5), &mut part)?;
//! assert_eq!(part, b"notes");
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! # Security notes
//!
//! - **Key management is out of scope.** This crate does not manage key
//!   storage, distribution, rotation, expiration, or revocation; callers supply
//!   trusted `SLH-DSA-SHAKE-256s` and `ML-KEM-1024` keys directly.
//! - **Small recipient counts under Padmé.** [`Padding::default`] uses
//!   [`PaddingPolicy::Padme`], which leaves counts below 8 unchanged and adds
//!   no dummy recipients for 1–7 real recipients unless you specify
//!   [`PaddingPolicy::Extra`] or [`PaddingPolicy::Custom`].
//! - **Detached signature disclosure.** Detached signatures carry a 1-byte
//!   encoding tag and the signer's 64-byte `SLH-DSA-SHAKE-256s` verifying key,
//!   and indexed signatures also publish the exact file length and Merkle tree
//!   hashes.
//!
//! # Performance and memory
//!
//! Multi-chunk [`encrypt`], [`decrypt`], and [`authenticate`] run a bounded
//! Rayon pipeline with up to four workers and at most five 16 MiB chunk
//! buffers (80 MiB total), growing incrementally from 64 KiB on smaller
//! inputs. [`DecryptReader`] caches one verified chunk of up to 16 MiB plus up
//! to three verified hypertree subtree roots. Whole-file detached signing and
//! verification buffer up to 8 MiB of 1 MiB leaves across Rayon workers;
//! [`verify_stream`] and [`verify_range`] buffer one 1 MiB leaf at a time.
#![forbid(unsafe_code)]

mod boxed;
mod chunks;
mod dem;
mod digest;
mod error;
mod header;
mod hypertree;
mod io_util;
mod kemeleon;
mod keys;
mod layout;
mod signature;
mod signcryption;

pub use error::Error;
pub use layout::{Padding, PaddingPolicy};
pub use signature::{
    FLAT_SIGNATURE_SIZE, index_signature, sign, sign_indexed, strip_index, verify, verify_range,
    verify_reader, verify_stream,
};
pub use signcryption::{
    Authentication, DecryptOptions, DecryptReader, Identities, authenticate,
    authenticate_with_options, decrypt, decrypt_reader, decrypt_reader_with_options,
    decrypt_with_options, encrypt,
};
pub use verified_garbage::{
    mlkem1024::{DecapsulationKey1024, EncapsulationKey1024},
    slhdsa_shake_256s::{SigningKey256s, VerifyingKey256s},
};

/// Maximum number of recipient targets (`u16::MAX`), including any dummy
/// entries added by [`encrypt`].
pub const MAX_RECIPIENTS: usize = u16::MAX as usize;

/// Largest file you can encrypt, in bytes (256 TiB).
/// Detached signatures support files up to `u64::MAX` bytes.
pub const MAX_PAYLOAD_LEN: u64 = 1 << 48;

/// Maximum encrypted message size in bytes, including all padding (512 TiB).
pub const MAX_MESSAGE_LEN: u64 = 1 << 49;

/// Size of an encrypted message chunk and padding segment in bytes (16 MiB).
pub const CHUNK_SIZE: usize = 1 << 24;

/// Size of a detached signature Merkle tree leaf in bytes (1 MiB).
const LEAF_SIZE: usize = 1 << 20;

#[cfg(test)]
#[path = "../tests/support/proptest.rs"]
mod proptest_support;
#[cfg(test)]
pub(crate) use proptest_support::proptest_config;
#[cfg(test)]
mod vectors;
