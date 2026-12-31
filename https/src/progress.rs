//! Give large transfers more time without letting empty frames or a trickle
//! of bytes keep a request alive indefinitely.
use hyper::body::{Body, Bytes, Frame, SizeHint};
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::time::{Instant, error::Elapsed, timeout_at};

const CHUNK: usize = 64 * 1024;

/// A stall deadline shared by a request and its body readers and writers.
#[derive(Clone)]
pub struct Progress {
    stall: Duration,
    state: Arc<Mutex<(Instant, usize)>>,
}

impl Progress {
    pub fn new(stall: Duration) -> Self {
        Self {
            stall,
            state: Arc::new(Mutex::new((Instant::now() + stall, 0))),
        }
    }

    /// Start the next phase, for example after receiving request headers.
    pub fn restart(&self) {
        *self.state.lock().unwrap() = (Instant::now() + self.stall, 0);
    }

    /// Renew the deadline once per 64 KiB. A burst cannot bank future time.
    fn record(&self, bytes: usize) {
        let mut state = self.state.lock().unwrap();
        state.1 += bytes;
        if state.1 >= CHUNK {
            state.1 %= CHUNK;
            state.0 = Instant::now() + self.stall;
        }
    }

    pub async fn run<F: Future>(&self, work: F) -> Result<F::Output, Elapsed> {
        tokio::pin!(work);
        loop {
            let deadline = self.state.lock().unwrap().0;
            match timeout_at(deadline, &mut work).await {
                Err(_) if self.state.lock().unwrap().0 > Instant::now() => continue,
                result => return result,
            }
        }
    }

    /// Split large buffered frames so progress reflects transport demand.
    pub fn track<B: Body<Data = Bytes> + Unpin>(
        &self,
        body: B,
    ) -> impl Body<Data = Bytes, Error = B::Error> + use<B> {
        Tracked {
            body,
            pending: Bytes::new(),
            progress: self.clone(),
        }
    }
}

struct Tracked<B> {
    body: B,
    pending: Bytes,
    progress: Progress,
}

impl<B: Body<Data = Bytes> + Unpin> Body for Tracked<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        if self.pending.is_empty() {
            let Some(frame) = ready!(Pin::new(&mut self.body).poll_frame(cx)) else {
                return Poll::Ready(None);
            };
            self.pending = match frame?.into_data() {
                Ok(data) => data,
                Err(frame) => return Poll::Ready(Some(Ok(frame))),
            };
        }
        let n = self.pending.len().min(CHUNK);
        self.progress.record(n);
        Poll::Ready(Some(Ok(Frame::data(self.pending.split_to(n)))))
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let remaining = self.pending.len() as u64;
        let hint = self.body.size_hint();
        let mut total = SizeHint::new();
        total.set_lower(hint.lower().saturating_add(remaining));
        if let Some(upper) = hint.upper().and_then(|n| n.checked_add(remaining)) {
            total.set_upper(upper);
        }
        total
    }
}
