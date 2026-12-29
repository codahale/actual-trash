//! Local log admission decisions (KEYS.md §10.1). The caller supplies time,
//! reads the counters under the append lock and persists them with the event.

use crate::State;
use std::num::NonZeroU32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Publish,
    UnregisteredRevoke,
    ActiveRevoke,
}

impl Class {
    /// Only an active identity can use the emergency lane without the
    /// ordinary admission credential. Every lane still checks signatures.
    pub fn permitted(self, ordinary_access: bool) -> bool {
        ordinary_access || self == Self::ActiveRevoke
    }

    /// Classify once for scheduling, then again against the locked state after
    /// verification. The transition check handles an already revoked identity.
    pub fn classify(revoke: bool, current: Option<&State>) -> Self {
        match (revoke, current) {
            (false, _) => Self::Publish,
            (true, Some(State::Active { .. })) => Self::ActiveRevoke,
            (true, _) => Self::UnregisteredRevoke,
        }
    }
}

/// Fixed Unix-time windows. Each absent cap disables that limit.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub window_seconds: NonZeroU32,
    pub publications: Option<NonZeroU32>,
    pub per_identity: Option<NonZeroU32>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            window_seconds: NonZeroU32::new(3600).unwrap(),
            publications: None,
            per_identity: None,
        }
    }
}

/// The shared end of the window (inclusive) and admissions in it, including
/// the submitted identity's count. A regressing clock cannot reset the window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub through: u64,
    pub total: u32,
    pub identity: u32,
}

impl Limits {
    pub fn enabled(self) -> bool {
        self.publications.is_some() || self.per_identity.is_some()
    }

    pub fn window_end(self, now: u64) -> u64 {
        let width = u64::from(self.window_seconds.get());
        now.saturating_add(width - 1 - now % width)
    }

    /// Return the counters to commit, or the remaining delay in seconds.
    /// Emergency revocations leave both counters untouched.
    pub fn admit(self, class: Class, now: u64, mut counts: Counts) -> Result<Counts, u64> {
        if class == Class::ActiveRevoke || !self.enabled() {
            return Ok(counts);
        }
        if counts.total == 0 || now > counts.through {
            counts = Counts {
                through: self.window_end(now),
                ..Counts::default()
            };
        }
        if self.publications.is_some_and(|n| counts.total >= n.get())
            || self
                .per_identity
                .is_some_and(|n| counts.identity >= n.get())
        {
            return Err((counts.through - now).saturating_add(1));
        }
        counts.total = counts.total.saturating_add(1);
        counts.identity = counts.identity.saturating_add(1);
        Ok(counts)
    }
}
