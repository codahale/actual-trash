use std::collections::{BTreeSet, HashSet};

use crate::{Error, Identity, Statement, Status, event::PreparedKey, verify};

/// All distinct authenticated statements observed for one identity.
///
/// Use [`Self::verify_and_insert`] to ingest events from a distribution service.
/// Use [`Self::insert`] to record statements the owner intended to publish.
/// Keep those histories separate for [`Self::audit`].
#[derive(Debug)]
pub struct History {
    identity: Identity,
    statements: HashSet<Statement>,
    prepared: Option<Box<PreparedKey>>,
}

impl PartialEq for History {
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.statements == other.statements
    }
}

impl Eq for History {}

impl History {
    /// Start an empty history for an authenticated identity.
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            statements: HashSet::new(),
            prepared: None,
        }
    }

    /// The identity to which this history is bound, even when empty.
    pub fn identity(&self) -> Identity {
        self.identity
    }

    /// All statements, including superseded updates and conflicts.
    pub fn statements(&self) -> &HashSet<Statement> {
        &self.statements
    }

    /// Add an authenticated statement for this identity. Returns whether it was new.
    pub fn insert(&mut self, statement: Statement) -> Result<bool, Error> {
        if statement.identity() != self.identity {
            return Err(Error::IdentityMismatch);
        }
        Ok(self.statements.insert(statement))
    }

    /// Verify an event and add its statement. Returns whether the statement was new.
    ///
    /// The first successful verification prepares the ML-DSA key for subsequent
    /// events. Every event must verify, even if its statement is already present.
    /// An error leaves the history unchanged.
    pub fn verify_and_insert(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        let statement = match &self.prepared {
            Some(key) => key.verify(bytes)?,
            None => {
                let statement = verify(self.identity, bytes)?;
                self.prepared = Some(Box::new(PreparedKey::new(&statement)));
                statement
            }
        };
        Ok(self.statements.insert(statement))
    }

    /// Take the union with another history of the same identity.
    pub fn merge(&mut self, other: &Self) -> Result<(), Error> {
        if self.identity != other.identity {
            return Err(Error::IdentityMismatch);
        }
        self.statements.extend(other.statements.iter().cloned());
        Ok(())
    }

    /// Derive the sender's status from the complete set of statements.
    pub fn status(&self) -> Status {
        let mut status = Status::new(self.identity);
        for statement in &self.statements {
            status
                .apply(statement)
                .expect("all statements belong to the history's identity");
        }
        status
    }

    /// Compare this visible history against the owner's expected publications (§6.1).
    /// Include a pre-signed revocation in `expected` only once publication is intended.
    pub fn audit<'a>(&'a self, expected: &'a Self) -> Result<Audit<'a>, Error> {
        if self.identity != expected.identity {
            return Err(Error::IdentityMismatch);
        }

        // Equal statements are already deduplicated. Repeated sequence numbers
        // therefore imply distinct encapsulation keys.
        let mut seen = HashSet::new();
        let mut conflicts = BTreeSet::new();
        for statement in &self.statements {
            if let Some((sequence, _)) = statement.update()
                && !seen.insert(sequence)
            {
                conflicts.insert(sequence);
            }
        }

        Ok(Audit {
            missing: expected.statements.difference(&self.statements).collect(),
            unexpected: self.statements.difference(&expected.statements).collect(),
            conflicts,
            observed_status: self.status(),
            expected_status: expected.status(),
        })
    }
}

/// The owner's comparison of visible and expected statements (§6.1).
/// Matching statuses can still hide differences in earlier publications.
#[derive(Debug, PartialEq, Eq)]
pub struct Audit<'a> {
    /// Intended publications absent from the visible history.
    pub missing: HashSet<&'a Statement>,
    /// Visible statements the owner did not expect to publish.
    pub unexpected: HashSet<&'a Statement>,
    /// Every conflicting sequence in the visible history, including superseded conflicts.
    pub conflicts: BTreeSet<u64>,
    /// Status derived from the visible history.
    pub observed_status: Status,
    /// Status derived from the owner's expected publications.
    pub expected_status: Status,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DecapsulationKey1024, Event, SigningKey87, State};

    #[test]
    fn verification_reuses_only_an_authenticated_key() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let other = SigningKey87::from_seed(&[2; 32]).unwrap();
        let id = Identity::from(owner.verifying_key());
        let update = Event::update(
            &owner,
            1,
            DecapsulationKey1024::from_seed(&[3; 64])
                .unwrap()
                .encapsulation_key(),
        )
        .unwrap();
        let foreign = Event::revocation(&other).unwrap();
        let mut damaged = update.as_bytes().to_vec();
        *damaged.last_mut().unwrap() ^= 1;

        let mut visible = History::new(id);
        let mut expected = History::new(id);
        let check_rejections = |history: &mut History| {
            assert_eq!(
                history.verify_and_insert(foreign.as_bytes()),
                Err(Error::IdentityMismatch)
            );
            assert_eq!(
                history.verify_and_insert(&damaged),
                Err(Error::InvalidEvent)
            );
        };
        check_rejections(&mut visible);
        assert!(visible.prepared.is_none());
        assert_eq!(visible, expected);

        assert!(visible.verify_and_insert(update.as_bytes()).unwrap());
        let cached = std::ptr::from_ref(visible.prepared.as_deref().unwrap());
        assert!(!visible.verify_and_insert(update.as_bytes()).unwrap());
        check_rejections(&mut visible);
        expected.insert(update.statement().clone()).unwrap();
        assert_eq!(visible, expected);

        let revocation = Event::revocation(&owner).unwrap();
        assert!(visible.verify_and_insert(revocation.as_bytes()).unwrap());
        assert_eq!(
            std::ptr::from_ref(visible.prepared.as_deref().unwrap()),
            cached
        );
        let audit = visible.audit(&expected).unwrap();
        assert_eq!(audit.unexpected, HashSet::from([revocation.statement()]));
        assert_eq!(audit.observed_status.state(), State::Revoked);
        assert_eq!(audit.expected_status.state(), State::Active(1));
    }

    #[test]
    fn audit_exposes_old_conflicts_even_when_status_agrees() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let id = Identity::from(owner.verifying_key());
        let update = |sequence, seed| {
            let key = DecapsulationKey1024::from_seed(&[seed; 64]).unwrap();
            Event::update(&owner, sequence, key.encapsulation_key()).unwrap()
        };
        let first = update(7, 1);
        let other = update(7, 2);
        let missing = update(8, 3);
        let replacement = update(8, 5);
        let current = update(9, 4);
        let mut expected = History::new(id);
        for event in [&first, &missing, &current] {
            expected.insert(event.statement().clone()).unwrap();
        }
        let mut visible = History::new(id);
        for event in [&current, &first, &other, &replacement] {
            visible.verify_and_insert(event.as_bytes()).unwrap();
        }

        let audit = visible.audit(&expected).unwrap();
        assert_eq!(audit.observed_status, audit.expected_status);
        assert_eq!(audit.observed_status.state(), State::Active(9));
        assert_eq!(audit.conflicts, BTreeSet::from([7]));
        assert_eq!(audit.missing, HashSet::from([missing.statement()]));
        assert_eq!(
            audit.unexpected,
            HashSet::from([other.statement(), replacement.statement()])
        );

        // Sequence 8 only conflicts once both statements are visible.
        visible.merge(&expected).unwrap();
        let audit = visible.audit(&expected).unwrap();
        assert!(audit.missing.is_empty());
        assert_eq!(audit.conflicts, BTreeSet::from([7, 8]));
    }

    #[test]
    fn histories_stay_bound_to_one_identity_even_when_empty() {
        let owner = SigningKey87::from_seed(&[1; 32]).unwrap();
        let certificate = Event::revocation(&owner).unwrap();
        let mut actual = History::new(Identity::from_bytes([0; 64]));
        let mut foreign = History::new(Identity::from(owner.verifying_key()));
        assert_ne!(actual, foreign);
        assert_eq!(actual.audit(&foreign), Err(Error::IdentityMismatch));
        assert_eq!(actual.merge(&foreign), Err(Error::IdentityMismatch));
        let statement = certificate.statement();
        assert_eq!(
            actual.insert(statement.clone()),
            Err(Error::IdentityMismatch)
        );
        foreign.insert(statement.clone()).unwrap();
        assert_eq!(actual.merge(&foreign), Err(Error::IdentityMismatch));
        assert!(actual.statements().is_empty());
    }
}
