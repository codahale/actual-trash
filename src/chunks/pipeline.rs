//! Bounded in-order chunk pipeline with reusable buffers. Single chunks and
//! single-worker pools run synchronously.
use std::{
    collections::VecDeque,
    panic::{self, AssertUnwindSafe},
    sync::mpsc,
};

use super::ChunkBuf;
use crate::Error;

const MAX_BUFFERS: usize = 9;

// Receive without deadlocking when the caller itself runs on a Rayon worker thread.
fn recv_item<T>(rx: &mpsc::Receiver<T>) -> T {
    if rayon::current_thread_index().is_none() {
        return rx.recv().expect("chunk worker exited");
    }
    loop {
        match rx.try_recv() {
            Ok(item) => return item,
            Err(mpsc::TryRecvError::Empty) => {
                if !matches!(rayon::yield_now(), Some(rayon::Yield::Executed)) {
                    std::thread::yield_now();
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => panic!("chunk worker exited"),
        }
    }
}

struct Parallel<'a, 'scope, T> {
    scope: &'a rayon::Scope<'scope>,
    tx: mpsc::Sender<Result<(u64, T), Error>>,
    rx: mpsc::Receiver<Result<(u64, T), Error>>,
    pending: VecDeque<Option<T>>,
    in_flight: usize,
    next_index: u64,
}

impl<T> Parallel<'_, '_, T> {
    fn store(&mut self, msg: Result<(u64, T), Error>) -> Result<(), Error> {
        self.in_flight -= 1;
        let (index, item) = msg?;
        let slot = (index - self.next_index) as usize;
        if self.pending.len() <= slot {
            self.pending.resize_with(slot + 1, || None);
        }
        self.pending[slot] = Some(item);
        Ok(())
    }

    fn drain_ready(
        &mut self,
        free: &mut Vec<ChunkBuf>,
        on_ready: &mut impl FnMut(T) -> Result<ChunkBuf, Error>,
    ) -> Result<(), Error> {
        while let Ok(msg) = self.rx.try_recv() {
            self.store(msg)?;
        }
        while matches!(self.pending.front(), Some(Some(_))) {
            let item = self.pending.pop_front().unwrap().unwrap();
            free.push(on_ready(item)?);
            self.next_index += 1;
        }
        Ok(())
    }
}

pub(super) enum Operation {
    Encrypt,
    Decrypt,
    Authenticate,
}

pub(super) struct Pipeline<'a, 'scope, T, F> {
    par: Option<Parallel<'a, 'scope, T>>,
    free: Vec<ChunkBuf>,
    max_buffers: usize,
    allocated: usize, // Includes the first buffer read before pipeline setup.
    sensitive: bool,
    on_ready: F,
}

impl<'a, 'scope, T, F> Pipeline<'a, 'scope, T, F>
where
    T: Send + 'scope,
    F: FnMut(T) -> Result<ChunkBuf, Error>,
{
    /// Read each chunk on the caller, returning its final flag and the work
    /// to run. Deliver completed chunks to `on_ready` in wire order.
    pub(super) fn run<W>(
        operation: Operation,
        mut read: impl FnMut(u64, ChunkBuf) -> Result<(bool, W), Error>,
        mut on_ready: F,
    ) -> Result<(), Error>
    where
        W: FnOnce() -> Result<T, Error> + Send + 'scope,
    {
        let sensitive = !matches!(operation, Operation::Authenticate);
        let (is_final, first) = read(0, ChunkBuf::new(Vec::new(), sensitive))?;
        if is_final {
            // No second chunk to overlap with. Avoid even starting the Rayon pool.
            on_ready(first()?)?;
            return Ok(());
        }

        let drive = |pipe: &mut Pipeline<'_, 'scope, T, F>| {
            pipe.submit(0, first)?;
            for index in 1.. {
                let buf = pipe.acquire_buf()?;
                let (is_final, work) = match read(index, buf) {
                    Ok(next) => next,
                    Err(err) => {
                        // Earlier verification errors take precedence over a later read failure.
                        if !matches!(operation, Operation::Encrypt) {
                            pipe.finish()?;
                        }
                        return Err(err);
                    }
                };
                pipe.submit(index, work)?;
                if is_final {
                    break;
                }
            }
            pipe.finish()
        };
        let workers = rayon::current_num_threads();
        if workers == 1 {
            let mut pipe = Pipeline::sync(sensitive, on_ready);
            drive(&mut pipe)
        } else {
            rayon::in_place_scope(|scope| {
                let mut pipe = Pipeline::parallel(scope, workers, sensitive, on_ready);
                drive(&mut pipe)
            })
        }
    }

    fn sync(sensitive: bool, on_ready: F) -> Self {
        Self {
            par: None,
            free: Vec::with_capacity(1),
            max_buffers: 1,
            allocated: 1,
            sensitive,
            on_ready,
        }
    }

    fn parallel(
        scope: &'a rayon::Scope<'scope>,
        workers: usize,
        sensitive: bool,
        on_ready: F,
    ) -> Self {
        // Allow the caller to fill another chunk while the pool is busy.
        let max_buffers = (workers + 1).min(MAX_BUFFERS);
        let (tx, rx) = mpsc::channel();
        Self {
            par: Some(Parallel {
                scope,
                tx,
                rx,
                pending: VecDeque::with_capacity(max_buffers),
                in_flight: 0,
                next_index: 0,
            }),
            free: Vec::with_capacity(max_buffers),
            max_buffers,
            allocated: 1,
            sensitive,
            on_ready,
        }
    }

    fn acquire_buf(&mut self) -> Result<ChunkBuf, Error> {
        if let Some(p) = &mut self.par {
            p.drain_ready(&mut self.free, &mut self.on_ready)?;
            while self.free.is_empty() && self.allocated == self.max_buffers {
                let msg = recv_item(&p.rx);
                p.store(msg)?;
                p.drain_ready(&mut self.free, &mut self.on_ready)?;
            }
        }
        Ok(self.free.pop().unwrap_or_else(|| {
            self.allocated += 1;
            ChunkBuf::new(Vec::new(), self.sensitive)
        }))
    }

    fn submit(
        &mut self,
        index: u64,
        work: impl FnOnce() -> Result<T, Error> + Send + 'scope,
    ) -> Result<(), Error> {
        match &mut self.par {
            None => {
                let buf = (self.on_ready)(work()?)?;
                self.free.push(buf);
            }
            Some(p) => {
                p.in_flight += 1;
                let tx = p.tx.clone();
                p.scope.spawn(move |_| {
                    match panic::catch_unwind(AssertUnwindSafe(work)) {
                        Ok(result) => {
                            let _ = tx.send(result.map(|item| (index, item)));
                        }
                        Err(payload) => {
                            // Wake the coordinator so it can leave the scope.
                            // Rayon propagates the original panic at scope exit.
                            let _ = tx.send(Err(Error::Cryptography));
                            panic::resume_unwind(payload);
                        }
                    }
                });
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), Error> {
        if let Some(p) = &mut self.par {
            while p.in_flight > 0 {
                let msg = recv_item(&p.rx);
                p.store(msg)?;
                p.drain_ready(&mut self.free, &mut self.on_ready)?;
            }
            debug_assert!(p.pending.is_empty());
        }
        self.free.clear();
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/support/worker.rs"]
mod worker;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_chunk_runs_on_the_caller() {
        let caller = std::thread::current().id();
        Pipeline::run(
            Operation::Encrypt,
            |index, buf| {
                assert_eq!(index, 0);
                Ok((true, move || {
                    assert_eq!(std::thread::current().id(), caller);
                    Ok(buf)
                }))
            },
            Ok,
        )
        .unwrap();
    }

    #[test]
    fn full_pipeline_waits_for_the_missing_first_chunk() {
        worker::run(1, || {
            // Drive the parallel implementation on one worker so only an
            // explicit yield can run queued work. Complete chunk 1 first.
            let mut delivered = Vec::new();
            rayon::in_place_scope(|scope| {
                let mut pipe = Pipeline::parallel(scope, 1, false, |buf: ChunkBuf| {
                    delivered.push(buf[0]);
                    Ok(buf)
                });
                let first = ChunkBuf::new(vec![0], false);
                let mut second = pipe.acquire_buf().unwrap();
                second.push(1);
                pipe.submit(1, move || Ok(second)).unwrap();
                assert!(matches!(rayon::yield_now(), Some(rayon::Yield::Executed)));
                pipe.submit(0, move || Ok(first)).unwrap();

                // Neither buffer is reusable until acquire_buf drives chunk 0.
                let reused = pipe.acquire_buf().unwrap();
                assert_eq!(pipe.allocated, 2);
                assert_eq!(reused.len(), 1);
                assert_eq!(delivered, [0, 1]);
            });
        })
        .unwrap();
    }

    #[test]
    fn worker_panic_reaches_the_caller() {
        let payload = worker::run(2, || {
            Pipeline::run(
                Operation::Authenticate,
                |i, buf| {
                    Ok((i == 1, move || {
                        if i == 0 {
                            panic!("chunk worker panic");
                        }
                        Ok(buf)
                    }))
                },
                Ok,
            )
            .unwrap();
        })
        .unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"chunk worker panic"));
    }
}
