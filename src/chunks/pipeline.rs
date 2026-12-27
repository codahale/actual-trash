//! Bounded in-order chunk pipeline supporting synchronous (`workers == 1`) and
//! Rayon-parallel (`workers > 1`) execution with reusable chunk buffers.
use std::{collections::VecDeque, sync::mpsc};

use super::ChunkBuf;
use crate::Error;

const MAX_WORKERS: usize = 4;

fn worker_budget() -> usize {
    rayon::current_num_threads().clamp(1, MAX_WORKERS)
}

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

pub(super) enum AuxTask<U> {
    Ready(Result<U, Error>),
    Pending(mpsc::Receiver<Result<U, Error>>),
}

impl<U> AuxTask<U> {
    pub(super) fn join(self) -> Result<U, Error> {
        match self {
            Self::Ready(res) => res,
            Self::Pending(rx) => recv_item(&rx),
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

pub(super) struct Pipeline<'a, 'scope, T, F> {
    par: Option<Parallel<'a, 'scope, T>>,
    free: Vec<ChunkBuf>,
    max_buffers: usize,
    allocated: usize,
    sensitive: bool,
    on_ready: F,
}

impl<'a, 'scope, T, F> Pipeline<'a, 'scope, T, F>
where
    T: Send + 'scope,
    F: FnMut(T) -> Result<ChunkBuf, Error>,
{
    pub(super) fn run<R>(
        sensitive: bool,
        on_ready: F,
        drive: impl FnOnce(&mut Pipeline<'_, 'scope, T, F>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let workers = worker_budget();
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
            allocated: 0,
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
        let max_buffers = workers + 1;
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
            allocated: 0,
            sensitive,
            on_ready,
        }
    }

    pub(super) fn is_idle(&self) -> bool {
        self.par
            .as_ref()
            .is_none_or(|p| p.in_flight == 0 && p.pending.is_empty())
    }

    pub(super) fn acquire_buf(&mut self) -> Result<ChunkBuf, Error> {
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

    pub(super) fn submit(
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
                    let _ = tx.send(work().map(|item| (index, item)));
                });
            }
        }
        Ok(())
    }

    pub(super) fn spawn_aux<U: Send + 'scope>(
        &self,
        work: impl FnOnce() -> Result<U, Error> + Send + 'scope,
    ) -> AuxTask<U> {
        match &self.par {
            None => AuxTask::Ready(work()),
            Some(p) => {
                let (tx, rx) = mpsc::channel();
                p.scope.spawn(move |_| {
                    let _ = tx.send(work());
                });
                AuxTask::Pending(rx)
            }
        }
    }

    pub(super) fn finish(&mut self) -> Result<(), Error> {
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
