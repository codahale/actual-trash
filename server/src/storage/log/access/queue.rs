//! One drain task per busy period. The waiters table covers both the
//! group being committed and arrivals for the next group.
use super::{Admission, Bytes, Error, Event, HashMap, Log, Result, VecDeque};
use std::{
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const MAX_GROUP: usize = 256;
// Includes retries and requests already flushing. A lane retains at most
// this many Event::MAX_SIZE buffers even when all submissions are unique.
pub(super) const PER_LANE: usize = 2 * MAX_GROUP;

#[derive(Default)]
pub struct GroupStats(Mutex<(u64, u64, Duration)>);

impl GroupStats {
    /// Completed groups, entries and cumulative time from enqueue to
    /// selection for commit. Coalesced retries do not add entries.
    pub fn totals(&self) -> (u64, u64, Duration) {
        *self.0.lock().unwrap()
    }
}

type Waiters = Vec<oneshot::Sender<Result<()>>>;

#[derive(Default)]
struct Pending {
    next: VecDeque<(Instant, Admission)>,
    waiters: HashMap<(Bytes, u64), Waiters>,
    counts: [usize; 2],
}

pub(super) struct Queue {
    pending: Mutex<Pending>,
    full: Condvar,
    cap: usize,
    delay: Duration,
    pub(super) stats: Arc<GroupStats>,
}

impl Queue {
    pub(super) fn new(cap: usize, delay: Duration) -> Result<Arc<Self>> {
        if !(1..=MAX_GROUP).contains(&cap) || Instant::now().checked_add(delay).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid admission group size or delay",
            )
            .into());
        }
        Ok(Arc::new(Self {
            pending: Mutex::default(),
            full: Condvar::new(),
            cap,
            delay,
            stats: Arc::default(),
        }))
    }

    pub(super) fn push(
        self: &Arc<Self>,
        log: Arc<Log>,
        request: Admission,
    ) -> Option<oneshot::Receiver<Result<()>>> {
        let mut pending = self.pending.lock().unwrap();
        let lane = usize::from(request.raw.len() == Event::SIZES[0]);
        if pending.counts[lane] == PER_LANE {
            return None;
        }
        pending.counts[lane] += 1;
        let idle = pending.waiters.is_empty();
        let (send, receive) = oneshot::channel();
        // A retry in another second may have a different quota window or
        // Retry-After. Each queue belongs to exactly one fixed limits policy.
        let waiters = pending
            .waiters
            .entry((request.raw.clone(), request.now))
            .or_default();
        waiters.push(send);
        if waiters.len() == 1 {
            pending.next.push_back((Instant::now(), request));
            if idle {
                tokio::spawn(self.clone().drain(log));
            } else if pending.next.len() == self.cap {
                self.full.notify_one();
            }
        }
        Some(receive)
    }

    async fn drain(self: Arc<Self>, log: Arc<Log>) {
        loop {
            let queue = self.clone();
            let writer = log.clone();
            let result = tokio::task::spawn_blocking(move || {
                // Wait on the writer thread so the HTTP runtime needs no timer
                // driver. Arrivals can fill the next group during the commit.
                let mut waiting = Duration::ZERO;
                let batch: Vec<_> = {
                    let pending = queue.pending.lock().unwrap();
                    let delay = queue.delay.saturating_sub(pending.next[0].0.elapsed());
                    let (mut pending, _) = queue
                        .full
                        .wait_timeout_while(pending, delay, |p| p.next.len() < queue.cap)
                        .unwrap();
                    let n = queue.cap.min(pending.next.len());
                    let selected = Instant::now();
                    pending
                        .next
                        .drain(..n)
                        .map(|(queued, request)| {
                            waiting += selected.duration_since(queued);
                            request
                        })
                        .collect()
                };
                writer
                    .admit_group(&batch)
                    .map(|results| (batch, results, waiting))
            })
            .await
            .unwrap_or_else(|error| Err(std::io::Error::other(error).into()));
            let mut pending = self.pending.lock().unwrap();
            let (batch, results, waiting) = match result {
                Ok(group) => group,
                // Closing every channel fails both groups with HTTP 503.
                Err(error) => {
                    eprintln!("log admission failed: {error}");
                    drop(log);
                    *pending = Pending::default();
                    return;
                }
            };
            {
                let mut stats = self.stats.0.lock().unwrap();
                stats.0 += 1;
                stats.1 += batch.len() as u64;
                stats.2 += waiting;
            }
            if pending.next.is_empty() {
                // The last response can be followed by an immediate reopen.
                drop(log);
                pending.finish(batch, results);
                return;
            }
            pending.finish(batch, results);
        }
    }
}

impl Pending {
    fn finish(&mut self, batch: Vec<Admission>, results: Vec<Result<u64>>) {
        for (item, result) in batch.into_iter().zip(results) {
            let lane = usize::from(item.raw.len() == Event::SIZES[0]);
            let waiters = self.waiters.remove(&(item.raw, item.now)).unwrap();
            self.counts[lane] -= waiters.len();
            for waiter in waiters {
                let reply = match &result {
                    Ok(_) => Ok(()),
                    Err(Error::RateLimited(seconds)) => Err(Error::RateLimited(*seconds)),
                    Err(_) => continue, // Closing the channel signals 503.
                };
                let _ = waiter.send(reply);
            }
        }
    }
}
