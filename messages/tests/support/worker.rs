use std::{panic, sync::mpsc, thread, time::Duration};

// Keep the timeout outside the pool so it still fires if every worker blocks.
pub fn run(
    threads: usize,
    task: impl FnOnce() + Send + panic::UnwindSafe + 'static,
) -> thread::Result<()> {
    let (tx, rx) = mpsc::channel();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    pool.spawn(move || {
        let _ = tx.send(panic::catch_unwind(task));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .expect("Rayon worker did not finish")
}
