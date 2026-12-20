//! Actual Trash file cryptography.
//!
//! # Encrypt and decrypt
//!
//! Every message is signed. Supply the recipient's public key to [`encrypt`]
//! and the acceptable sender's public key to [`decrypt`].
//!
//! ```
//! use actual_trash::{SecretKey, decrypt, encrypt};
//!
//! let alice = SecretKey::generate()?;
//! let bob = SecretKey::generate()?;
//! let recipients = [bob.public_key()];
//! let senders = [alice.public_key()];
//! let mut message = std::io::Cursor::new(Vec::new());
//! encrypt(&alice, &recipients, &b"hello Bob"[..], &mut message)?;
//!
//! let mut body = Vec::new();
//! let matched = decrypt(&[bob], &senders, message.into_inner().as_slice(), &mut body)?;
//! assert_eq!(matched.sender, senders[0]);
//! assert_eq!(matched.recipient, recipients[0]);
//! assert_eq!(body, b"hello Bob");
//! # Ok::<(), actual_trash::Error>(())
//! ```
//!
//! [`encrypt`] needs a seekable destination. [`decrypt`] and [`authenticate`]
//! accept streaming inputs. Only success verifies the complete frame.
//! [`decrypt_reader`] authenticates requested ranges on seekable input.
//!
//! # Sign and verify a file
//!
//! A detached signature covers the file contents. [`verify`] returns the
//! first matching key from the supplied list. [`verify_many`] checks a
//! threshold of distinct signers while reading the file once.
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
//! # Store and reload keys
//!
//! The caller supplies `password` as a `&str`. Keep the encrypted secret key
//! and its passphrase private. [`SecretKey::encrypt`] uses the default
//! [`Argon2Params`]. To select different costs, use [`SecretKey::encrypt_with_params`].
//! [`SecretKey::decrypt`] reads the costs from the stored key.
//!
//! ```
//! use actual_trash::{Argon2Params, Passphrase, PublicKey, SecretKey};
//!
//! # let password = "example only";
//! let passphrase = Passphrase::new(password)?;
//! let key = SecretKey::generate()?;
//! let public = key.public_key().encode();
//! let params = Argon2Params::new(65536, 4, 4)?;
//! let stored = key.encrypt_with_params(&passphrase, params)?;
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
pub use signature::{SIGNATURE_SIZE, verify, verify_many, verify_many_with_staging};
pub use signcryption::{
    Authentication, DecryptReader, Identities, authenticate, authenticate_frame, decrypt,
    decrypt_frame, decrypt_reader, encrypt, encrypt_with_padding,
};

/// Maximum number of distinct recipients for [`encrypt`].
pub const MAX_RECIPIENTS: usize = 1024;

/// Maximum plaintext size in bytes for [`encrypt`]. Detached signatures
/// support files up to `u64::MAX` bytes.
pub const MAX_PAYLOAD_LEN: u64 = 1 << 48;

/// Maximum v2 frame size, including all padding, in bytes.
pub const MAX_MESSAGE_LEN: u64 = layout::MAX_MESSAGE;

const SEGMENT_SIZE: usize = 1 << 20;

#[cfg(test)]
mod vectors;
