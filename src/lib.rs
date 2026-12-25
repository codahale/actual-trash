//! Sign, encrypt, and verify files with Actual Trash.
//!
//! This is an experimental post-quantum protocol combining `SLH-DSA-SHAKE-256s`
//! identities, rotating timed `ML-KEM-1024` confidentiality keys (with Kemeleon
//! ciphertext encoding), ephemeral 4-layer WOTS+ hypertrees for multi-chunk
//! bodies, `AES-256-GCM`, `AES-256-CTR`, `SHA-512`, `HKDF-SHA-512`, and
//! `Argon2id`. Neither the protocol nor this implementation has been
//! independently reviewed or audited. Use disposable keys and test data. See
//! `DESIGN.md` in the repository root for the wire format, threat model, and
//! security arguments.
//!
//! # Operations at a glance
//!
//! | Goal | API |
//! |---|---|
//! | Generate and exchange keys | [`SecretKey`], [`PublicKeySet`], [`Identity`], [`KemPublicKey`], [`Recipient`] |
//! | Store keys in local SQLite keyrings (`keyring` feature) | `keyring::{KeyringDir, PublicKeyring, SecretKeyring}`, [`Passphrase`], [`Argon2Params`] |
//! | Sign and encrypt a file (streaming) | [`encrypt`], [`Padding`], [`PaddingPolicy`] |
//! | Verify and decrypt a whole message | [`decrypt`], [`decrypt_with_options`], [`DecryptOptions`] |
//! | Verify an encrypted message without decrypting | [`authenticate`], [`authenticate_with_options`] |
//! | Seek and read part of an encrypted message | [`decrypt_reader`], [`decrypt_reader_with_options`], [`DecryptReader`] |
//! | Create a flat or indexed detached signature | [`SecretKey::sign`], [`SecretKey::sign_indexed`] |
//! | Verify a detached signature (whole file or staged) | [`verify`], [`verify_reader`] |
//! | Stream or range-verify an indexed signature | [`verify_stream`], [`verify_range`] |
//! | Add or strip a detached signature index | [`index_signature`], [`strip_index`] |
//!
//! # Encrypt and decrypt
//!
//! Each participant has a stable 64-byte [`Identity`] (`SLH-DSA-SHAKE-256s`)
//! and zero or more rotating, timed `ML-KEM-1024` confidentiality keys published
//! in a signed [`PublicKeySet`]. Confirm a peer's 64-byte [`Identity`] over a
//! trusted channel first.
//!
//! ```
//! use actual_trash::{Padding, SecretKey, decrypt, encrypt};
//!
//! let now = 1_750_000_000;
//! let alice = SecretKey::generate(now, now + 86_400)?;
//! let bob = SecretKey::generate(now, now + 86_400)?;
//! let bob_pub = bob.public_key_set()?;
//! let recipients = bob_pub.active_recipients(now);
//! let senders = [alice.identity()];
//! let mut message = Vec::new();
//! encrypt(
//!     &alice,
//!     &recipients,
//!     Padding::default(),
//!     b"Hello, Bob.".as_slice(),
//!     &mut message,
//! )?;
//!
//! let mut file = Vec::new();
//! let matched = decrypt(&[bob], &senders, message.as_slice(), &mut file)?;
//! assert_eq!(matched.sender, senders[0]);
//! assert_eq!(matched.recipient, recipients[0]);
//! assert_eq!(file, b"Hello, Bob.");
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! # Sign and verify a file
//!
//! Detached signatures use only the 64-byte [`Identity`] key (no ML-KEM key is
//! required, and KEM validity windows do not affect signature verification).
//!
//! ```
//! use actual_trash::{SecretKey, verify};
//!
//! let key = SecretKey::generate_signing_only()?;
//! let signers = [key.identity()];
//! let file = b"release notes".as_slice();
//! let signature = key.sign(file)?;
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
//! use actual_trash::{SecretKey, index_signature, strip_index, verify_range};
//! use std::io::Cursor;
//!
//! let key = SecretKey::generate_signing_only()?;
//! let signers = [key.identity()];
//! let file = b"release notes".as_slice();
//! let flat = key.sign(file)?;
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
//! # Share and store keys
//!
//! Export a signed [`PublicKeySet`] to share an identity and its active
//! confidentiality keys:
//!
//! ```
//! use actual_trash::{PublicKeySet, SecretKey};
//!
//! let now = 1_750_000_000;
//! let key = SecretKey::generate(now, now + 86_400)?;
//! let public = key.public_key_set()?.encode();
//! let decoded = PublicKeySet::decode(public.as_bytes())?;
//! assert_eq!(decoded.identity(), key.identity());
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! Enable the optional `keyring` feature for SQLite-backed local public
//! (`public.db`) and passphrase-encrypted secret (`secret.db.enc`) keyrings in
//! `actual_trash::keyring`.
//!
//! # Security notes
//!
//! - **Key ownership and compromise.** Confirm a peer's 64-byte [`Identity`]
//!   out of band. Compromising a decapsulation key exposes messages encrypted
//!   to that encapsulation key; rotating and retiring expired keys limits
//!   exposure without changing identities.
//! - **Small recipient counts under Padmé.** [`Padding::default`] uses
//!   [`PaddingPolicy::Padme`], which leaves counts below 8 unchanged and adds
//!   no dummy recipients for 1–7 real recipients unless you specify
//!   [`PaddingPolicy::Extra`] or [`PaddingPolicy::Custom`].
//! - **Detached signature disclosure.** Detached signatures carry a 1-byte
//!   encoding tag and the signer's 64-byte [`Identity`], and indexed signatures
//!   also publish the exact file length and Merkle tree hashes.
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
#[cfg(feature = "keyring")]
pub mod keyring;
mod keys;
mod layout;
mod signature;
mod signcryption;

pub use error::Error;
pub use keys::{
    Argon2Params, Identity, KemPublicKey, Passphrase, PublicKeySet, Recipient, SecretKey,
};
pub use layout::{Padding, PaddingPolicy};
pub use signature::{
    FLAT_SIGNATURE_SIZE, index_signature, strip_index, verify, verify_range, verify_reader,
    verify_stream,
};
pub use signcryption::{
    Authentication, DecryptOptions, DecryptReader, Identities, authenticate,
    authenticate_with_options, decrypt, decrypt_reader, decrypt_reader_with_options,
    decrypt_with_options, encrypt,
};

/// Maximum number of recipient targets (`u16::MAX`), including any dummy
/// entries added by [`encrypt`].
pub const MAX_RECIPIENTS: usize = u16::MAX as usize;

/// Maximum number of `ML-KEM-1024` confidentiality keys in a single key set (`u8::MAX`).
pub const MAX_KEM_KEYS: usize = u8::MAX as usize;

/// Largest file you can encrypt, in bytes (256 TiB).
/// Detached signatures support files up to `u64::MAX` bytes.
pub const MAX_PAYLOAD_LEN: u64 = 1 << 48;

/// Maximum encrypted message size in bytes, including all padding (512 TiB).
pub const MAX_MESSAGE_LEN: u64 = 1 << 49;

/// Maximum passphrase length in UTF-8 bytes (4 KiB).
pub const MAX_PASSPHRASE_LEN: usize = 4096;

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
