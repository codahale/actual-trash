use std::sync::Arc;

use crate::{EncapsulationKey1024, Error, Identity, Statement, VerifyingKey87};

/// Current state of a key history (HISTORY.md §5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No authenticated statements have been observed.
    Unknown,
    /// One encryption key is authorized at the highest observed sequence.
    Active(u64),
    /// Distinct encryption keys are authorized at the highest observed sequence.
    Conflicted(u64),
    /// A revocation has been observed. This state is permanent.
    Revoked,
}

/// A sender's bounded view of one identity's history (HISTORY.md §5.3).
///
/// The caller must establish freshness and completeness separately. In
/// particular, an interrupted refresh can be resumed from this status but
/// does not establish a fresh view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    identity: Identity,
    current: Current,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Current {
    Unknown,
    Active(u64, Arc<EncapsulationKey1024>),
    Conflicted(u64),
    Revoked,
}

impl Status {
    /// Start with no statements for an authenticated identity.
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            current: Current::Unknown,
        }
    }

    /// The identity whose statements this status accepts.
    pub fn identity(&self) -> Identity {
        self.identity
    }

    /// Incorporate an authenticated statement in any delivery order.
    ///
    /// A statement for another identity returns [Error::IdentityMismatch]
    /// and leaves this status unchanged, even after revocation.
    pub fn apply(&mut self, statement: &Statement) -> Result<(), Error> {
        if statement.identity() != self.identity {
            return Err(Error::IdentityMismatch);
        }
        let Some((sequence, key)) = statement.shared_update() else {
            self.current = Current::Revoked;
            return Ok(());
        };
        match &self.current {
            Current::Active(n, current) if sequence == *n && key != current => {
                self.current = Current::Conflicted(sequence);
            }
            Current::Active(n, _) | Current::Conflicted(n) if sequence <= *n => {}
            Current::Revoked => {}
            _ => self.current = Current::Active(sequence, Arc::clone(key)),
        }
        Ok(())
    }

    /// The current state, including the highest sequence when applicable.
    pub fn state(&self) -> State {
        match self.current {
            Current::Unknown => State::Unknown,
            Current::Active(n, _) => State::Active(n),
            Current::Conflicted(n) => State::Conflicted(n),
            Current::Revoked => State::Revoked,
        }
    }

    /// The sole key usable for encryption, available only in [State::Active].
    pub fn encryption_key(&self) -> Option<&EncapsulationKey1024> {
        match &self.current {
            Current::Active(_, key) => Some(key),
            _ => None,
        }
    }

    /// Apply the signature acceptance policy in HISTORY.md §6.2.
    ///
    /// First verify the message or detached signature cryptographically.
    /// Pass the exact key that verified it. A conflict prevents encryption
    /// but still permits valid signatures from this identity.
    pub fn accepts_verified_signature(&self, vk: &VerifyingKey87) -> bool {
        matches!(self.current, Current::Active(..) | Current::Conflicted(_))
            && Identity::from(vk) == self.identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecapsulationKey1024, Event, SigningKey87};

    #[test]
    fn active_status_shares_the_statement_key() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let dk = DecapsulationKey1024::from_seed(&[2; 64]).unwrap();
        let event = Event::update(&owner, 0, dk.encapsulation_key()).unwrap();
        let statement = event.statement();
        let mut status = Status::new(statement.identity());
        status.apply(statement).unwrap();

        let (_, key) = statement.update().unwrap();
        assert!(std::ptr::eq(status.encryption_key().unwrap(), key));
        assert!(std::ptr::eq(status.clone().encryption_key().unwrap(), key));
    }

    #[test]
    fn sender_policy_tracks_conflicts_and_recovery() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let other = SigningKey87::from_seed(&[2; 32]).unwrap();
        let vk = owner.verifying_key();
        let a = DecapsulationKey1024::from_seed(&[3; 64]).unwrap();
        let b = DecapsulationKey1024::from_seed(&[4; 64]).unwrap();
        let a = a.encapsulation_key();
        let b = b.encapsulation_key();
        let mut status = Status::new(Identity::from(vk));
        assert_eq!(status.state(), State::Unknown);
        assert_eq!(status.encryption_key(), None);
        assert!(!status.accepts_verified_signature(vk));

        for (sequence, key, state, usable) in [
            (0, a, State::Active(0), Some(a)),
            (7, b, State::Active(7), Some(b)),
            (7, b, State::Active(7), Some(b)),
            (7, a, State::Conflicted(7), None),
            (0, a, State::Conflicted(7), None),
            (7, b, State::Conflicted(7), None),
            (9, a, State::Active(9), Some(a)),
            (7, b, State::Active(9), Some(a)),
        ] {
            let event = Event::update(&owner, sequence, key).unwrap();
            status.apply(event.statement()).unwrap();
            assert_eq!(status.state(), state);
            assert_eq!(status.encryption_key(), usable);
            assert!(status.accepts_verified_signature(vk));
            assert!(!status.accepts_verified_signature(other.verifying_key()));
        }
    }

    #[test]
    fn only_owners_revocation_supersedes_a_maximum_conflict() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let other = SigningKey87::from_seed(&[2; 32]).unwrap();
        let certificate = Event::revocation(&owner).unwrap();
        let wrong = Event::revocation(&other).unwrap();
        let mut status = Status::new(Identity::from(owner.verifying_key()));
        let a = DecapsulationKey1024::from_seed(&[3; 64]).unwrap();
        let b = DecapsulationKey1024::from_seed(&[4; 64]).unwrap();
        let first = Event::update(&owner, u64::MAX, a.encapsulation_key()).unwrap();
        let second = Event::update(&owner, u64::MAX, b.encapsulation_key()).unwrap();
        let zero = Event::update(&owner, 0, a.encapsulation_key()).unwrap();
        for (event, state) in [
            (&first, State::Active(u64::MAX)),
            (&second, State::Conflicted(u64::MAX)),
            (&zero, State::Conflicted(u64::MAX)),
            (&certificate, State::Revoked),
            (&first, State::Revoked),
        ] {
            let before = status.clone();
            assert_eq!(
                status.apply(wrong.statement()),
                Err(Error::IdentityMismatch)
            );
            assert_eq!(status, before);
            status.apply(event.statement()).unwrap();
            assert_eq!(status.state(), state);
        }
        assert_eq!(status.encryption_key(), None);
        assert!(!status.accepts_verified_signature(owner.verifying_key()));
    }
}
