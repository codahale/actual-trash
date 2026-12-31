//! Verify and persist a directory pin first. Each bucket of contacts and
//! each requested owner then commits separately against that pin.

use super::{
    AuditReport, ClientStore, Entry, Error, Hash, Identity, Network, Result, Status, audit, bucket,
    net, pin,
};
use actual_trash_keys::directory::{Prefix, verify_group};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
pub enum Selection {
    All,
    Contacts,
    Contact(Identity),
    Owner(Identity),
}

#[derive(Debug)]
pub struct Report {
    pub size: u64,
    pub contacts: BTreeMap<Identity, Status>,
    pub audits: Vec<AuditReport>,
}

/// A failed lookup or a record committed without a fresh observation.
#[derive(Debug)]
pub enum RefreshWarning<'a> {
    Lookup(&'a Error),
    Contact(Identity, Status),
    Owner(Identity, Status),
}

// A bad remote response invalidates only the work depending on it. Keep
// the first error for the caller. Never keep working after a local failure.
struct Failures<'a> {
    first: Option<Error>,
    notify: &'a mut dyn FnMut(RefreshWarning<'_>),
}

impl Failures<'_> {
    fn check<T>(&mut self, result: Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(
                error @ (Error::Transport(_)
                | Error::Http(_)
                | Error::InvalidProof
                | Error::InvalidEvent
                | Error::InvalidResponse),
            ) => {
                (self.notify)(RefreshWarning::Lookup(&error));
                self.first.get_or_insert(error);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

impl ClientStore<'_> {
    /// Submit a specific authorized event without re-signing it.
    pub async fn submit_publish(&self, network: &Network, id: Identity, hash: Hash) -> Result<()> {
        let raw = self.retry(id, hash)?;
        network.submit(&self.deployment, &raw).await
    }

    /// Submit the exact retained certificate identified by its event hash.
    pub async fn submit_revocation(
        &self,
        network: &Network,
        id: Identity,
        hash: Hash,
    ) -> Result<()> {
        self.check()?;
        let raw = self
            .revocation_by_hash(id, hash)
            .ok_or(Error::InvalidEvent)?;
        network.submit(&self.deployment, raw).await
    }

    /// An unsuccessful attempt may already have committed the pin, some
    /// contacts, audits or immediate restrictions. Switching origins starts
    /// a new attempt and checks the current durable checkpoint again.
    pub async fn refresh(
        &mut self,
        network: &Network,
        directory: usize,
        selection: Selection,
        clock: impl Fn() -> Option<u64>,
    ) -> Result<Report> {
        self.refresh_with_warnings(network, directory, selection, clock, |_| {})
            .await
    }

    /// Report failed lookups and commits without fresh observations before
    /// attempting independent work. A partial refresh still returns an error.
    pub async fn refresh_with_warnings(
        &mut self,
        network: &Network,
        directory: usize,
        selection: Selection,
        clock: impl Fn() -> Option<u64>,
        mut notify: impl FnMut(RefreshWarning<'_>),
    ) -> Result<Report> {
        let session = network.directory(&self.deployment, directory)?;
        match self.attempt(&session, selection, &clock, &mut notify).await {
            Err(Error::Stale) => {
                // Re-derive prefixes, cutoffs and observation times even if a
                // concurrent refresh only renewed the very same checkpoint.
                *self = Self::open(self.storage.root(), self.deployment.clone())?;
                self.attempt(&session, selection, &clock, &mut notify).await
            }
            result => result,
        }
    }

    async fn attempt(
        &mut self,
        session: &actual_trash_https::Session<'_>,
        selection: Selection,
        clock: &dyn Fn() -> Option<u64>,
        notify: &mut dyn FnMut(RefreshWarning<'_>),
    ) -> Result<Report> {
        // Reopen a stale or uncertain profile before requesting a checkpoint.
        // Release the generation lock before any network I/O.
        drop(self.storage.serial()?);
        let mut bytes = Default::default();
        let certificate = pin::pin(self, session, &mut bytes).await?;
        let sample = clock();
        let body = certificate.body();
        let depth = body.population().depth();
        let group_depth = depth.saturating_sub(5);
        let mut groups: BTreeMap<Prefix, BTreeSet<Prefix>> = BTreeMap::new();
        let mut selected = BTreeSet::new();
        let mut add = |id| {
            groups
                .entry(Prefix::new(id, group_depth)?)
                .or_default()
                .insert(Prefix::new(id, depth)?);
            Ok::<(), Error>(())
        };
        match selection {
            Selection::Contact(id) => {
                self.contact(id).ok_or(Error::ContactConflict)?;
                add(id)?;
            }
            Selection::Owner(id) => {
                self.owners().get(&id).ok_or(Error::UnknownOwner)?;
                add(id)?;
                selected.insert(id);
            }
            Selection::All | Selection::Contacts => {
                for &id in self.profile.contacts.keys() {
                    add(id)?;
                }
                if matches!(selection, Selection::All) {
                    for &id in self.profile.owners.keys() {
                        add(id)?;
                        selected.insert(id);
                    }
                }
            }
        }
        let mut report = Report {
            size: body.tree_size(),
            contacts: BTreeMap::new(),
            audits: vec![],
        };
        let digest = Identity::from_bytes(body.directory_root().digest);
        let mut failures = Failures {
            first: None,
            notify,
        };
        let q = 1usize << (depth - group_depth);
        let g = usize::from(group_depth);
        let limit = q * (72 + 16) + g.div_ceil(8) + 72 * g;
        for (group, paths) in groups {
            let url = format!("/proof/{digest}/{}", bucket::prefix(group));
            let verification = net::get(session, &url, limit).await.and_then(|data| {
                verify_group(
                    body.tree_size(),
                    body.directory_root(),
                    body.population(),
                    group,
                    &data,
                )
                .map_err(Error::from)
            });
            let Some(buckets) = failures.check(verification)? else {
                continue;
            };
            for bucket in buckets {
                let path = bucket.prefix();
                if !paths.contains(&path) {
                    continue;
                }
                let Some(entries) = failures.check(bucket::lookup(self, session, bucket).await)?
                else {
                    continue;
                };
                if self.profile.contacts.keys().any(|&id| path.contains(id)) {
                    let mut warnings = Vec::new();
                    self.update(|p| {
                        if p.pin.certificate.as_deref() != Some(certificate.as_bytes()) {
                            return Err(Error::Stale);
                        }
                        let now = clock();
                        for (&id, contact) in
                            p.contacts.iter_mut().filter(|(id, _)| path.contains(**id))
                        {
                            if let Some(entry) = entries.get(&id) {
                                contact.entry = Some(entry.clone());
                            }
                            if contact.entry.is_none() {
                                return Err(Error::InvalidProof);
                            }
                            contact.size = Some(body.tree_size());
                            let status = contact.freshness.commit(&certificate, sample, now);
                            report.contacts.insert(id, status);
                            if status != Status::Verified {
                                warnings.push(RefreshWarning::Contact(id, status));
                            }
                        }
                        Ok(())
                    })?;
                    for warning in warnings {
                        (failures.notify)(warning);
                    }
                }
                for &id in selected.iter().filter(|id| path.contains(**id)) {
                    let target = entries
                        .get(&id)
                        .cloned()
                        .or_else(|| self.owners()[&id].audit.entry.clone())
                        .unwrap_or_else(|| Entry::empty(id));
                    let result =
                        audit::audit(self, session, id, target, &certificate, clock, sample).await;
                    if let Some(audit) = failures.check(result)? {
                        if audit.status != Status::Verified {
                            (failures.notify)(RefreshWarning::Owner(id, audit.status));
                        }
                        report.audits.push(audit);
                    }
                }
            }
        }
        failures.first.map_or(Ok(report), Err)
    }
}

#[cfg(test)]
mod tests;
