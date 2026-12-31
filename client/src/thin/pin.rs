//! Checkpoint continuity and per-record observation times (KEYS.md §§8.1–8.3).

use super::{ClientStore, Error, Freshness, Frontier, Pin, Pins, Profile, Result};
use actual_trash_keys::certificate::Body;
#[cfg(any(feature = "sync", test))]
use {super::Status, actual_trash_keys::certificate::Certificate};
#[cfg(feature = "sync")]
use {super::net::get, actual_trash_https::Session, actual_trash_keys::tlog::cover};

impl Freshness {
    /// Evaluate this record's clock samples before testing the quorum.
    #[cfg(any(feature = "sync", test))]
    pub(super) fn commit(
        &mut self,
        certificate: &Certificate<'_>,
        sample: Option<u64>,
        now: Option<u64>,
    ) -> Status {
        let status = match (sample, now) {
            (Some(start), Some(end)) if start <= end && self.local.is_none_or(|t| t <= start) => {
                if let Some(observed) = certificate.observed_at(end) {
                    self.observed = self.observed.max(Some(observed));
                    self.local = Some(end);
                    Status::Verified
                } else {
                    Status::StaleCheckpoint
                }
            }
            _ => Status::ClockError,
        };
        self.status = Some(status);
        status
    }

    /// Age uses the signed observation. The saved local sample detects
    /// clock rollback. An unchecked record has no observation to age.
    pub fn stale(&self, now: Option<u64>, limit: u64) -> bool {
        match (self.observed, self.local, now) {
            (None, None, _) => false,
            (Some(signed), Some(local), Some(now)) if now >= local => {
                now.checked_sub(signed).is_none_or(|age| age > limit)
            }
            _ => true,
        }
    }
}

impl Profile {
    /// Persisted size zero is distinct from never having pinned a checkpoint.
    fn minimum_size(&self) -> Option<u64> {
        self.pin
            .highest
            .into_iter()
            .chain(self.contacts.values().filter_map(|c| c.size))
            .chain(self.owners.values().filter_map(|o| o.audit.size))
            .chain(self.owners.values().map(|o| o.pending).filter(|&n| n != 0))
            .max()
    }

    fn check_size(&self, size: u64) -> Result<()> {
        if self.minimum_size().is_some_and(|floor| size < floor) {
            return Err(Error::InvalidProof);
        }
        Ok(())
    }

    fn surviving_body(&self, pins: &Pins<'_>) -> Result<Body> {
        let mut highest = match &self.pin.certificate {
            Some(bytes) => pins.verify(bytes)?.body().clone(),
            None => Body::genesis(pins.log()),
        };
        for owner in self.owners.values() {
            let Some(bytes) = &owner.checkpoint else {
                continue;
            };
            let certificate = pins.verify(bytes)?;
            let body = certificate.body();
            if !owner.accepts_checkpoint(body.tree_size()) {
                return Err(Error::Corrupt);
            }
            if body.tree_size() > highest.tree_size() {
                body.check_successor(&highest)?;
                highest = body.clone();
            } else {
                highest.check_successor(body)?;
            }
        }
        Ok(highest)
    }

    fn pinned_body(&self, pins: &Pins<'_>) -> Result<Body> {
        if self.pin.reset {
            return self.surviving_body(pins);
        }
        let Some(bytes) = &self.pin.certificate else {
            if self.minimum_size().is_some() {
                return Err(Error::PinLost);
            }
            return Ok(Body::genesis(pins.log()));
        };
        let saved = pins.verify(bytes).map_err(|_| Error::PinLost)?;
        if self.pin.highest != Some(saved.body().tree_size()) {
            return Err(Error::PinLost);
        }
        Ok(saved.body().clone())
    }
}

impl ClientStore<'_> {
    /// Callers must display this warning and obtain explicit consent before
    /// invoking [Self::authorize_pin_reset].
    pub const PIN_RESET_WARNING: &'static str =
        "The latest checkpoint is lost. Continuity with it cannot be verified after reset.";

    /// Recover the latest trusted backup without granting any new observation.
    /// A missing or inconsistent frontier is rebuilt at the next sync.
    pub fn restore_pin(&mut self, certificate: &[u8], frontier: Option<Frontier>) -> Result<()> {
        let pins = self.deployment.pins()?;
        let verified = pins.verify(certificate)?;
        let body = verified.body();
        let size = body.tree_size();
        if self.profile.pin.highest.is_some_and(|known| known != size) {
            return Err(Error::InvalidBackup);
        }
        body.check_successor(&self.profile.surviving_body(&pins)?)?;
        let frontier = frontier.filter(|f| body.check_frontier(f).is_ok());
        self.update(|profile| {
            profile.check_size(size)?;
            profile.pin = Pin {
                highest: Some(size),
                certificate: Some(certificate.into()),
                frontier,
                reset: false,
            };
            Ok(())
        })
    }

    /// Authorize a replacement only after the user accepts [Self::PIN_RESET_WARNING].
    /// The next sync must prove continuity from the highest surviving checkpoint.
    pub fn authorize_pin_reset(&mut self) -> Result<()> {
        let pins = self.deployment.pins()?;
        if !matches!(self.profile.pinned_body(&pins), Err(Error::PinLost)) {
            return Err(Error::Configuration);
        }
        self.update(|profile| {
            profile.pin.frontier = None;
            profile.pin.reset = true;
            Ok(())
        })
    }
}

#[cfg(feature = "sync")]
async fn extend(
    session: &Session<'_>,
    old: &Body,
    frontier: &Frontier,
    new: &Body,
) -> Result<Frontier> {
    let (start, end) = (old.tree_size(), new.tree_size());
    let len = 64 * cover(start, end)?.count();
    let raw = get(session, &format!("/extension/{start}/{end}"), len).await?;
    if raw.len() != len {
        return Err(Error::InvalidResponse);
    }
    Ok(new.extend(old, frontier, raw.as_chunks::<64>().0)?)
}

/// The caller retains the same bytes as the profile, so a single signature
/// check supplies the target and observation times for every commit.
#[cfg(feature = "sync")]
pub(super) async fn pin<'a>(
    store: &mut ClientStore<'_>,
    session: &Session<'_>,
    bytes: &'a mut std::sync::Arc<[u8]>,
) -> Result<Certificate<'a>> {
    let pins = store.deployment.pins()?;
    let old = store.profile.pinned_body(&pins)?;
    *bytes = get(session, "/checkpoint", pins.max_certificate_len())
        .await?
        .into();
    let certificate = pins.verify(bytes)?;
    let body = certificate.body();
    store.profile.check_size(body.tree_size())?;
    body.check_successor(&old)?;
    let saved = &store.profile.pin;
    let mut frontier = match &saved.frontier {
        _ if old.tree_size() == 0 => Frontier::default(),
        Some(f) if !saved.reset && old.check_frontier(f).is_ok() => f.clone(),
        _ => {
            extend(
                session,
                &Body::genesis(pins.log()),
                &Frontier::default(),
                &old,
            )
            .await?
        }
    };
    if body.tree_size() > old.tree_size() {
        frontier = extend(session, &old, &frontier, body).await?;
    }
    store.update(|profile| {
        profile.check_size(body.tree_size())?;
        profile.pin = Pin {
            highest: Some(body.tree_size()),
            certificate: Some(bytes.clone()),
            frontier: Some(frontier),
            reset: false,
        };
        Ok(())
    })?;
    Ok(certificate)
}

#[cfg(test)]
mod tests;
