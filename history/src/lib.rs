//! Authenticated key histories for Actual Trash (`HISTORY.md`).
//!
//! A history belongs to one ML-DSA-87 [Identity]. Authenticate that identifier
//! independently. The events themselves cannot establish who owns the key,
//! whether a refresh is complete, or how recently the owner issued an update.
//!
//! # Issuing events
//!
//! [Event] works with a software [SigningKey87] or an external [Signer].
//! Each device tracks the highest sequence it has issued or authenticated.
//! The owner must possess the decapsulation key at issuance and stop issuing
//! updates upon releasing or learning of a released revocation (§5.1.4).
//! Keep a pre-signed revocation private until release. Signing alone changes
//! no history.
//!
//! # Checking status and auditing publications
//!
//! Senders can [verify] each event and apply the resulting [Statement] to a
//! bounded [Status]. Owners can retain a [History] and compare it against
//! an independent record of intended publications, including older updates.
//!
//! ```
//! use actual_trash_history::{
//!     DecapsulationKey1024, Event, History, Identity, SigningKey87, State, Status, verify,
//! };
//!
//! // Example keys only. Real issuers generate fresh, independent secrets.
//! let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
//! let id = Identity::from(owner.verifying_key());
//! let dk = DecapsulationKey1024::from_seed(&[2; 64]).unwrap();
//! let certificate = Event::revocation(&owner)?;
//! let update = Event::update(&owner, 0, dk.encapsulation_key())?;
//! let mut expected = History::new(id);
//! expected.insert(update.statement().clone())?;
//!
//! // A sender who has authenticated id receives the published update.
//! let mut status = Status::new(id);
//! status.apply(&verify(id, update.as_bytes())?)?;
//! assert_eq!(status.encryption_key(), Some(dk.encapsulation_key()));
//!
//! // The owner finds that someone also released the private certificate.
//! let mut visible = History::new(id);
//! visible.verify_and_insert(update.as_bytes())?;
//! visible.verify_and_insert(certificate.as_bytes())?;
//! let audit = visible.audit(&expected)?;
//! assert!(audit.unexpected.contains(certificate.statement()));
//! assert_eq!(audit.observed_status.state(), State::Revoked);
//! # Ok::<(), actual_trash_history::Error>(())
//! ```
//!
//! To evaluate a message signature, first verify it cryptographically. Pass
//! the key that verified it to [Status::accepts_verified_signature]. A conflict
//! prevents encryption but still permits valid signatures for this identity.
#![forbid(unsafe_code)]

mod error;
mod event;
mod history;
mod status;

pub use actual_trash_identity::{Identity, SignError, Signer, SigningKey87, VerifyingKey87};
pub use verified_garbage::mlkem1024::{DecapsulationKey1024, EncapsulationKey1024};

pub use error::Error;
pub use event::{Event, Statement, verify};
pub use history::{Audit, History};
pub use status::{State, Status};
