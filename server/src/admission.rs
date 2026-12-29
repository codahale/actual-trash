//! The append transaction owns durable quotas. Peer attempt limits are
//! deliberately local to the running listener and never store IPs on disk.

use crate::{Error, Result, db};
use actual_trash_keys::{
    Identity,
    log::admission::{Class, Counts, Limits},
};
use rusqlite::{OptionalExtension, Transaction, params};
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    num::NonZeroU32,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn charge(
    tx: &Transaction<'_>,
    limits: Limits,
    class: Class,
    id: Identity,
    clock: impl FnOnce() -> u64,
) -> Result<()> {
    if !limits.enabled() || class == Class::ActiveRevoke {
        return Ok(());
    }
    let now = clock();
    let (through, total) = tx.query_row(
        "SELECT through, total FROM admission WHERE singleton = 1",
        [],
        |r| Ok((u64::from_be_bytes(r.get(0)?), r.get(1)?)),
    )?;
    let identity = if limits.per_identity.is_some() && now <= through {
        tx.query_row(
            "SELECT used FROM admission_id WHERE id = ?",
            [id.as_bytes()],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0)
    } else {
        0
    };
    let counts = limits
        .admit(
            class,
            now,
            Counts {
                through,
                total,
                identity,
            },
        )
        .map_err(Error::RateLimited)?;
    if counts.through != through {
        tx.execute("DELETE FROM admission_id", [])?;
    }
    db::changed(tx.execute(
        "UPDATE admission SET through = ?, total = ? WHERE singleton = 1",
        params![counts.through.to_be_bytes(), counts.total],
    )?)?;
    if limits.per_identity.is_some() {
        db::changed(tx.execute(
            "INSERT INTO admission_id VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET used = excluded.used",
            params![id.as_bytes(), counts.identity])?)?;
    }
    Ok(())
}

const PEERS: usize = 4096;

#[derive(Default)]
struct Attempts {
    through: u64,
    used: HashMap<IpAddr, u32>,
    order: VecDeque<IpAddr>,
}

impl Attempts {
    fn check(&mut self, ip: IpAddr, max: NonZeroU32, limits: Limits, now: u64) -> Result<()> {
        if self.used.is_empty() || now > self.through {
            self.through = limits.window_end(now);
            self.used.clear();
            self.order.clear();
        }
        if !self.used.contains_key(&ip) {
            // Evict the oldest peer rather than denying all new peers when full.
            if self.order.len() == PEERS {
                self.used.remove(&self.order.pop_front().unwrap());
            }
            self.order.push_back(ip);
        }
        let used = self.used.entry(ip).or_default();
        if *used >= max.get() {
            return Err(Error::RateLimited((self.through - now).saturating_add(1)));
        }
        *used += 1;
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Admission {
    pub limits: Limits,
    per_ip: Option<NonZeroU32>,
    ordinary: Mutex<Attempts>,
    emergency: Mutex<Attempts>,
}

impl Admission {
    pub fn new(limits: Limits, per_ip: Option<NonZeroU32>) -> Self {
        Self {
            limits,
            per_ip,
            ..Self::default()
        }
    }

    /// Count even an attempt with missing or invalid credentials.
    pub fn check_submission(
        &self,
        peer: Option<IpAddr>,
        class: Class,
        ordinary_access: bool,
    ) -> Result<()> {
        self.check_peer(peer, class, now())?;
        if !class.permitted(ordinary_access) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn check_peer(&self, peer: Option<IpAddr>, class: Class, now: u64) -> Result<()> {
        let Some(max) = self.per_ip else {
            return Ok(());
        };
        let ip = peer.ok_or(Error::Configuration)?.to_canonical();
        let attempts = match class {
            Class::ActiveRevoke => &self.emergency,
            _ => &self.ordinary,
        };
        attempts.lock().unwrap().check(ip, max, self.limits, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_credentials_count_only_against_ordinary_attempts() {
        let admission = Admission::new(Limits::default(), NonZeroU32::new(1));
        let peer = Some("127.0.0.1".parse().unwrap());
        assert!(matches!(
            admission.check_submission(peer, Class::Publish, false),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            admission.check_submission(peer, Class::UnregisteredRevoke, true),
            Err(Error::RateLimited(_))
        ));
        admission
            .check_submission(peer, Class::ActiveRevoke, false)
            .unwrap();
    }

    #[test]
    fn peer_attempts_are_bounded_separate_and_rollback_safe() {
        let admission = Admission::new(
            Limits {
                window_seconds: NonZeroU32::new(10).unwrap(),
                ..Limits::default()
            },
            NonZeroU32::new(1),
        );
        let ip = "127.0.0.1".parse().unwrap();
        let mapped = Some("::ffff:127.0.0.1".parse().unwrap());
        assert!(admission.check_peer(None, Class::Publish, 11).is_err());
        admission.check_peer(Some(ip), Class::Publish, 11).unwrap();
        assert!(matches!(
            admission.check_peer(mapped, Class::UnregisteredRevoke, 0),
            Err(Error::RateLimited(20))
        ));
        admission
            .check_peer(Some(ip), Class::ActiveRevoke, 13)
            .unwrap();
        assert!(matches!(
            admission.check_peer(Some(ip), Class::ActiveRevoke, 19),
            Err(Error::RateLimited(1))
        ));
        admission.check_peer(Some(ip), Class::Publish, 20).unwrap();
        for i in 0..=PEERS {
            let peer = std::net::Ipv4Addr::from(i as u32);
            admission
                .check_peer(Some(peer.into()), Class::Publish, 21)
                .unwrap();
        }
        let ordinary = admission.ordinary.lock().unwrap();
        assert_eq!(ordinary.used.len(), PEERS);
        assert_eq!(ordinary.order.len(), PEERS);
        assert!(!ordinary.used.contains_key(&ip));
    }
}
