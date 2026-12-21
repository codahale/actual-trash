//! Sign, encrypt and verify files with Actual Trash.
//!
//! This is an experimental post-quantum protocol. Neither the protocol nor
//! this implementation has been independently reviewed. Use disposable
//! keys and test data.
//!
//! # Encrypt and decrypt
//!
//! Alice signs with her secret key and encrypts for Bob using his public
//! key. Bob uses his secret key to open the message and Alice's public key
//! to verify her signature. Both should confirm the other's complete
//! [`PublicKey`] over a trusted channel first.
//!
//! ```
//! use actual_trash::{SecretKey, decrypt, encrypt};
//! use std::io::Cursor;
//!
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! let recipients = [bob.public_key()];
//! let senders = [alice.public_key()];
//! let mut message = Cursor::new(Vec::new());
//! encrypt(&alice, &recipients, b"Hello, Bob.".as_slice(), &mut message)?;
//!
//! let mut file = Vec::new();
//! let matched = decrypt(&[bob], &senders, message.get_ref().as_slice(), &mut file)?;
//! assert_eq!(matched.sender, senders[0]);
//! assert_eq!(matched.recipient, recipients[0]);
//! assert_eq!(file, b"Hello, Bob.");
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! Add more public keys to `recipients` to share the same encrypted file.
//! Include Alice's own public key if she needs to decrypt it later. Use
//! [`encrypt_with_padding`] to disguise the recipient count or file size.
//!
//! [`encrypt`] reads the file once and needs a seekable destination.
//! [`decrypt`] can read from a pipe and write to another pipe. It verifies
//! each chunk before writing it, but a later check can still fail. Always
//! check the result, even if you've received the whole file.
//!
//! Use [`authenticate`] to check the entire message without decrypting the
//! file contents, or [`decrypt_reader`] to read part of a seekable file.
//! Both require the same keys as [`decrypt`].
//!
//! Encryption, decryption and whole-message verification buffer up to
//! 1 MiB of file data per Rayon worker, capped at 8 MiB per operation,
//! plus metadata. [`DecryptReader`] caches one chunk of up to 1 MiB.
//!
//! # Sign and verify a file
//!
//! [`SecretKey::sign`] creates a flat detached signature. Use
//! [`SecretKey::sign_indexed`] to include the file length and tree hashes.
//! [`verify`] checks either encoding. [`verify_many`] and [`verify_readers`]
//! can require several distinct keys in one pass over the file.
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
//! An index also lets you verify chunks as they arrive with [`verify_stream`]
//! or check part of a seekable file with [`verify_range`]. Either operation
//! can fail after writing authenticated bytes. Use [`index_signature`] and
//! [`strip_index`] to convert between encodings without signing again.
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
//! let mut signatures = [Cursor::new(indexed)];
//! let mut part = Vec::new();
//! verify_range(&signers, Cursor::new(file), &mut signatures, 1, 8, Some(5), &mut part)?;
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
#![forbid(unsafe_code)]

mod dem;
mod digest;
mod error;
mod header;
mod kemeleon;
mod keys;
mod layout;
mod signature;
mod signcryption;
mod tree;

pub use error::Error;
pub use keys::{Argon2Params, Passphrase, PublicKey, SecretKey};
pub use signature::{
    FLAT_SIGNATURE_SIZE, index_signature, strip_index, verify, verify_many,
    verify_many_with_staging, verify_range, verify_readers, verify_stream,
};
pub use signcryption::{
    Authentication, DecryptReader, Identities, authenticate, authenticate_frame, decrypt,
    decrypt_frame, decrypt_reader, encrypt, encrypt_with_padding,
};

/// Maximum number of recipients, including any dummy recipients added by
/// [`encrypt_with_padding`].
pub const MAX_RECIPIENTS: usize = 1024;

/// Largest file you can encrypt, in bytes (256 TiB).
/// Detached signatures support files up to `u64::MAX` bytes.
pub const MAX_PAYLOAD_LEN: u64 = 1 << 48;

/// Maximum encrypted message size in bytes, including all padding (512 TiB).
pub const MAX_MESSAGE_LEN: u64 = layout::MAX_MESSAGE;

const SEGMENT_SIZE: usize = 1 << 20;

#[cfg(test)]
mod vectors;
