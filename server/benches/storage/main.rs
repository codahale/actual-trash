//! Run with `cargo bench -p actual-trash-server --bench storage -- <mode> [events]`.
//! `load` and `drain` accept `[concurrency] [gap_us]`. The latter preloads
//! all admissions. `live` accepts `[events_per_second] [batch_delay_ms] [outage_ms]`.
#![forbid(unsafe_code)]
mod fixture;
mod live;
mod load;
mod reads;

use actual_trash_keys::{
    Event, Identity,
    certificate::Body,
    directory::Directory,
    tlog::{Frontier, REPLAY_WIDTH, leaf_hash},
};
use actual_trash_server::storage::{
    Role, Store,
    log::{Config, Limits, Log},
};
use fixture::{LOG, WITNESS, pins};
use std::{
    env,
    path::Path,
    time::{Duration, Instant},
};

fn stats(label: &str, times: &mut [Duration]) {
    times.sort_unstable();
    let p = |q: usize| times[(q * times.len()).div_ceil(100) - 1].as_secs_f64() * 1e3;
    println!(
        "{label} n={} p50_ms={:.4} p95_ms={:.4} p99_ms={:.4}",
        times.len(),
        p(50),
        p(95),
        p(99)
    );
}

fn publish(log: &Log) -> u64 {
    let Some(round) = log.prepare(&LOG, false).unwrap() else {
        return 0;
    };
    let end = round.body.tree_size();
    let timestamp = 1_700_000_000 + end;
    let mut response = timestamp.to_be_bytes().to_vec();
    response.extend(
        WITNESS
            .sign(&round.body.timestamped(timestamp), Body::WITNESS_CONTEXT)
            .unwrap(),
    );
    assert!(
        log.collect(
            &round.body,
            Identity::from(WITNESS.verifying_key()),
            &response
        )
        .unwrap()
    );
    end
}

#[derive(Default)]
struct Space {
    bytes: u64,
    wal: u64,
}
impl Space {
    fn sample(&mut self, dir: &Path) {
        let mut total = 0;
        for file in dir.read_dir().unwrap().flatten() {
            let Ok(meta) = file.metadata() else { continue };
            #[cfg(unix)]
            let bytes = std::os::unix::fs::MetadataExt::blocks(&meta) * 512;
            #[cfg(not(unix))]
            let bytes = meta.len();
            total += bytes;
            if file.file_name().to_string_lossy().ends_with("-wal") {
                self.wal = self.wal.max(bytes);
            }
        }
        self.bytes = self.bytes.max(total);
    }
}

fn serial(config: &Config, raw: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let log = Log::open(config.clone()).unwrap();
    let mut latencies = Vec::new();
    let mut publish_time = Duration::ZERO;
    let mut certs = Vec::new();
    let mut space = Space::default();
    let width = REPLAY_WIDTH as usize;
    for (i, batch) in raw.chunks(width).enumerate() {
        let now = 1_700_000_000 + i as u64 * 60;
        for bytes in batch {
            let start = Instant::now();
            let event = Event::parse(bytes).unwrap().verify().unwrap();
            let index = log.admit(&event, Limits::default(), now).unwrap();
            assert_eq!(index, latencies.len() as u64);
            latencies.push(start.elapsed());
        }
        let start = Instant::now();
        assert_eq!(publish(&log), latencies.len() as u64);
        publish_time += start.elapsed();
        certs.push(log.snapshot().unwrap().unwrap().certificate().to_vec());
        space.sample(config.db.parent().unwrap());
    }
    drop(log);
    let start = Instant::now();
    let log = Log::open(config.clone()).unwrap();
    let log_reopen = start.elapsed();
    let mut times = Vec::new();
    for i in 0..64 {
        let offset = (i * width) % raw.len();
        let start = Instant::now();
        let snap = log.snapshot().unwrap().unwrap();
        let data = snap
            .interval(offset as u64, (offset + width) as u64)
            .unwrap();
        times.push(start.elapsed());
        assert_eq!(data, raw[offset..offset + width].concat());
    }
    stats("range256", &mut times);
    assert_eq!(
        log.snapshot().unwrap().unwrap().certificate(),
        certs.last().unwrap()
    );
    drop(log);
    let start = Instant::now();
    assert_eq!(
        config
            .audit(certs.first().map(Vec::as_slice))
            .unwrap()
            .admitted,
        raw.len() as u64
    );
    let audit = start.elapsed();
    stats("admission", &mut latencies);
    let elapsed = latencies.iter().sum::<Duration>().as_secs_f64();
    println!(
        "log per_s={:.2} publish_s={:.4} reopen_s={:.4} audit_s={:.4} peak_bytes={} peak_wal={}",
        raw.len() as f64 / elapsed,
        publish_time.as_secs_f64(),
        log_reopen.as_secs_f64(),
        audit.as_secs_f64(),
        space.bytes,
        space.wal
    );
    certs
}

fn reference(raw: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut tree = Directory::default();
    let mut frontier = Frontier::default();
    raw.chunks(REPLAY_WIDTH as usize)
        .map(|batch| {
            for event in batch {
                frontier.append(leaf_hash(event)).unwrap();
                tree.append(&Event::parse(event).unwrap().verify().unwrap())
                    .unwrap();
            }
            fixture::sign(
                &Body::from_replay(Identity::from(LOG.verifying_key()), &frontier, &tree).unwrap(),
            )
        })
        .collect()
}

fn replay(raw: &[Vec<u8>], certs: &[Vec<u8>], hold: bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("directory.db");
    let mut store = Store::create(&path, Role::Directory, pins()).unwrap();
    let mut replay = Duration::ZERO;
    let mut pruning = Duration::ZERO;
    let mut space = Space::default();
    let mut held = None;
    let mut reads = Vec::new();
    for (i, (cert, batch)) in certs
        .iter()
        .zip(raw.chunks(REPLAY_WIDTH as usize))
        .enumerate()
    {
        if hold && i == certs.len() / 2 {
            let view = store.reader().current().unwrap().unwrap();
            held = Some((reads::bucket(&view), view));
        }
        let now = 1_700_000_000 + i as u64 * 60;
        let inputs: Vec<_> = batch.iter().map(Vec::as_slice).collect();
        let start = Instant::now();
        store
            .replay(cert, i as u64 * REPLAY_WIDTH, &inputs, &[], now)
            .unwrap();
        replay += start.elapsed();
        let start = Instant::now();
        store.prune(now).unwrap();
        pruning += start.elapsed();
        space.sample(dir.path());
        if let Some((expected, view)) = &held {
            let start = Instant::now();
            let data = reads::bucket(view);
            reads.push(start.elapsed());
            assert_eq!(&data, expected);
        }
    }
    if held.is_some() {
        stats("held_bucket", &mut reads);
    }
    drop(held);
    drop(store);
    let mut closed = Space::default();
    closed.sample(dir.path());
    let start = Instant::now();
    let store = Store::open(&path, Role::Directory, pins()).unwrap();
    let dir_reopen = start.elapsed();
    let view = store.reader().current().unwrap().unwrap();
    assert!(store.pending().unwrap().is_none());
    assert_eq!(view.certificate(), certs.last().unwrap());
    for (i, bytes) in raw.iter().enumerate() {
        assert_eq!(&view.event(i as u64).unwrap(), bytes);
    }
    println!(
        "directory held={hold} per_s={:.2} prune_s={:.4} reopen_ms={:.3} peak_bytes={} peak_wal={} closed_bytes={}",
        raw.len() as f64 / (replay + pruning).as_secs_f64(),
        pruning.as_secs_f64(),
        dir_reopen.as_secs_f64() * 1e3,
        space.bytes,
        space.wal,
        closed.bytes
    );
    reads::run(&view, raw);
}

fn main() {
    let mut args = env::args().skip(1).filter(|arg| arg != "--bench");
    let mode = args.next().unwrap_or_else(|| "serial".into());
    let n = args.next().map_or(4096, |x| x.parse::<usize>().unwrap());
    assert!(n >= 512 && n.is_multiple_of(512));
    println!("mode={mode} events={n}");
    let raw = fixture::generate(n / 2);
    if mode == "live" {
        live::run(
            &raw,
            args.next().map_or(500, |x| x.parse().unwrap()),
            args.next().map_or(50, |x| x.parse().unwrap()),
            args.next().map_or(0, |x| x.parse().unwrap()),
        );
        return;
    }
    if mode == "mixed" {
        let certs = reference(&raw);
        replay(&raw, &certs, false);
        replay(&raw, &certs, true);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db: dir.path().join("log.db"),
        independent: dir.path().join("log.guard"),
        log: LOG.verifying_key().clone(),
        witnesses: vec![WITNESS.verifying_key().clone()],
        threshold: 1,
        faults: 0,
    };
    config.initialize().unwrap();
    publish(&Log::open(config.clone()).unwrap());
    match mode.as_str() {
        "serial" => replay(&raw, &serial(&config, &raw), false),
        "load" | "drain" => load::run(
            &config,
            &raw,
            args.next().map_or(32, |x| x.parse().unwrap()),
            args.next().map_or(0, |x| x.parse().unwrap()),
            mode == "drain",
        ),
        _ => panic!("expected serial, mixed, load, drain or live"),
    }
}
