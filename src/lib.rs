//! Sign, encrypt, and verify files with Actual Trash.
//!
//! This is an experimental post-quantum protocol combining ML-KEM-1024
//! (with Kemeleon ciphertext encoding), ML-DSA-87, AES-256-GCM, AES-256-CTR,
//! SHA-512, HKDF-SHA-512, and Argon2id. Neither the protocol nor this
//! implementation has been independently reviewed or audited. Use disposable
//! keys and test data. See `DESIGN.md` in the repository root for the wire
//! format, threat model, and security arguments.
//!
//! # Operations at a glance
//!
//! | Goal | API |
//! |---|---|
//! | Generate, store, and reload keys | [`SecretKey`], [`PublicKey`], [`Passphrase`], [`Argon2Params`] |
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
//! Alice signs with her secret key and encrypts for Bob using his public
//! key. Bob uses his secret key to open the message and Alice's public key
//! to verify her signature. Both should confirm the other's complete
//! [`PublicKey`] over a trusted channel first.
//!
//! ```
//! use actual_trash::{Padding, SecretKey, decrypt, encrypt};
//!
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! let recipients = [bob.public_key()];
//! let senders = [alice.public_key()];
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
//! Add more public keys to `recipients` to share the same encrypted file.
//! Include Alice's own public key if she needs to decrypt it later. Configure
//! [`Padding`] (with [`PaddingPolicy`]) to control dummy recipients and
//! trailing message padding independently.
//!
//! [`encrypt`] and [`decrypt`] both run in a single pass from pipe to pipe
//! without seeking. [`decrypt`] verifies each 16 MiB chunk before writing it,
//! but a later check can still fail. Always check the result, even if you've
//! received the whole file.
//!
//! Use [`authenticate`] to check the entire message without decrypting the
//! file contents, or [`decrypt_reader`] to read part of a seekable file in
//! `O(1)` seeks. Both require the same keys as [`decrypt`]. Use
//! [`DecryptOptions`] with [`decrypt_with_options`],
//! [`authenticate_with_options`], or [`decrypt_reader_with_options`] to tighten
//! the maximum padded recipient count accepted during discovery.
//!
//! # Sign and verify a file
//!
//! [`SecretKey::sign`] creates a flat detached signature. Use
//! [`SecretKey::sign_indexed`] to include the file length and tree hashes.
//! [`verify`] and [`verify_reader`] check either encoding.
//!
//! ```
//! use actual_trash::{SecretKey, verify};
//!
//! let key = SecretKey::generate()?;
//! let signers = [key.public_key()];
//! let file = b"release notes".as_slice();
//! let signature = key.sign(file)?;
//! let signer = verify(&signers, file, &signature)?;
//! assert_eq!(signer, &signers[0]);
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! An index also lets you verify 1 MiB leaves as they arrive with
//! [`verify_stream`] or check part of a seekable file with [`verify_range`].
//! Either operation can fail after writing authenticated bytes. Use
//! [`index_signature`] and [`strip_index`] to convert between encodings
//! without signing again.
//!
//! ```
//! use actual_trash::{SecretKey, index_signature, strip_index, verify_range};
//! use std::io::Cursor;
//!
//! let key = SecretKey::generate()?;
//! let signers = [key.public_key()];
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
//! # Store and reload keys
//!
//! Share the text returned by [`PublicKey::encode`]. Keep the encrypted
//! secret key returned by [`SecretKey::encrypt`] and its passphrase private.
//! To choose your own Argon2id settings, use [`SecretKey::encrypt_with_params`].
//! [`SecretKey::decrypt`] reads the settings from the stored key.
//!
//! ```
//! use actual_trash::{Passphrase, PublicKey, SecretKey};
//!
//! let passphrase = Passphrase::new("example only")?;
//! let key = SecretKey::generate()?;
//! let public = key.public_key().encode();
//! let stored = key.encrypt(&passphrase)?;
//!
//! let restored = SecretKey::decrypt(stored.as_bytes(), &passphrase)?;
//! assert_eq!(restored.public_key(), PublicKey::decode(public.as_bytes())?);
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! # Security notes
//!
//! - **Key ownership and compromise.** Confirm a peer's entire [`PublicKey`]
//!   out of band. A single 64-byte seed determines both private keys; there is
//!   no forward secrecy, key revocation, or replay protection.
//! - **Small recipient counts under Padmé.** [`Padding::default`] uses
//!   [`PaddingPolicy::Padme`], which leaves counts below 8 unchanged and adds
//!   no dummy recipients for 1–7 real recipients unless you specify
//!   [`PaddingPolicy::Extra`] or [`PaddingPolicy::Custom`].
//! - **Detached signature disclosure.** Detached signatures begin with the
//!   signer's public-key hash, and indexed signatures also publish the exact
//!   file length and Merkle tree hashes (allowing offline guesses against
//!   individual 1 MiB leaves).
//!
//! # Performance and memory
//!
//! Multi-chunk [`encrypt`], [`decrypt`], and [`authenticate`] run a bounded
//! Rayon pipeline with up to four workers and at most five 16 MiB chunk
//! buffers (80 MiB total), growing incrementally from 64 KiB on smaller
//! inputs. [`DecryptReader`] caches one verified chunk of up to 16 MiB.
//! Whole-file detached signing and verification buffer up to 8 MiB of 1 MiB
//! leaves across Rayon workers; [`verify_stream`] and [`verify_range`] buffer
//! one 1 MiB leaf at a time.
#![forbid(unsafe_code)]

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
pub use keys::{Argon2Params, Passphrase, PublicKey, SecretKey};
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

/// Maximum number of recipients (`u16::MAX`), including any dummy recipients
/// added by [`encrypt`].
pub const MAX_RECIPIENTS: usize = u16::MAX as usize;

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
#[path = "../tests/support/short_cases.rs"]
mod short_cases;
#[cfg(test)]
mod vectors;
