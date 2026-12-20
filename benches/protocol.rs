//! cargo bench --bench protocol
#![forbid(unsafe_code)]

use std::{
    env,
    fs::{self, File},
    hint::black_box,
    io::{self, Read, Seek},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use actual_trash::{Argon2Params, Passphrase, PublicKey, SecretKey, decrypt, encrypt, verify};

const MIB: u64 = 1 << 20;
const SEED: [u8; 32] = [42; 32];

fn body(n: u64) -> impl Read {
    io::repeat(0).take(n)
}

fn measure<T>(mut run: impl FnMut() -> T) {
    let start = Instant::now();
    black_box(run());
    let first = start.elapsed();
    if env::args().any(|s| s == "--once") {
        println!("{}", first.as_secs_f64());
        return;
    }
    let mut count = 0;
    let start = Instant::now();
    loop {
        black_box(run());
        count += 1;
        let elapsed = start.elapsed();
        if count >= 3 && elapsed >= Duration::from_millis(200) {
            println!("{}", elapsed.as_secs_f64() / f64::from(count));
            break;
        }
    }
}

fn worker(op: &str, n: u64, dir: &Path, recipients: usize) {
    let keys = [SecretKey::from_seed(&SEED).unwrap()];
    let public = [keys[0].public_key()];
    match op {
        "unlock" => {
            let stored = fs::read(dir.join("key")).unwrap();
            let pw = Passphrase::new("sample").unwrap();
            measure(|| SecretKey::decrypt(&stored, &pw).unwrap());
        }
        "sign" => measure(|| keys[0].sign(body(n)).unwrap()),
        "verify" => {
            let sig = fs::read(dir.join("signature")).unwrap();
            measure(|| verify(&public, body(n), &sig).unwrap());
        }
        "encrypt" => {
            // Use decoded keys as the CLI does. Keep key setup outside the timing loop.
            let recipients: Vec<_> = (0..recipients)
                .map(|i| {
                    let mut seed = [0; 32];
                    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    let key = SecretKey::from_seed(&seed).unwrap().public_key();
                    PublicKey::decode(key.encode().as_bytes()).unwrap()
                })
                .collect();
            let mut out = tempfile::tempfile().unwrap();
            measure(|| {
                out.rewind().unwrap();
                encrypt(&keys[0], &recipients, body(n), &mut out).unwrap()
            });
        }
        "decrypt" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                decrypt(&keys, &public, &mut msg, io::sink()).unwrap()
            });
        }
        _ => unreachable!(),
    }
}

fn seconds(stdout: &[u8]) -> f64 {
    std::str::from_utf8(stdout).unwrap().trim().parse().unwrap()
}

// Measure first-call latency and peak RSS separately from the warm timing loop.
fn report(op: &str, n: u64, threads: usize, dir: &Path, recipients: usize) {
    let exe = env::current_exe().unwrap();
    let size = n.to_string();
    let count = recipients.to_string();
    let args = ["--worker", op, &size, dir.to_str().unwrap(), &count];
    let threads = threads.to_string();
    let mac = cfg!(target_os = "macos");
    let mut time = Command::new("/usr/bin/time");
    if mac {
        time.arg("-l");
    } else {
        time.args(["-f", "%M"]);
    }
    let output = time
        .arg(&exe)
        .args(args)
        .arg("--once")
        .env("RAYON_NUM_THREADS", &threads)
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    let stats = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{stats}");
    let first_ms = 1000.0 * seconds(&output.stdout);
    let rss = if mac {
        stats
            .lines()
            .find(|s| s.contains("maximum resident set size"))
            .expect(&stats)
    } else {
        stats.trim()
    };
    let peak = rss
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<f64>()
        .unwrap()
        / if mac { MIB as f64 } else { 1024.0 };
    let timing = Command::new(exe)
        .args(args)
        .env("RAYON_NUM_THREADS", &threads)
        .output()
        .unwrap();
    assert!(
        timing.status.success(),
        "{}",
        String::from_utf8_lossy(&timing.stderr)
    );
    let seconds = seconds(&timing.stdout);
    let ms = 1000.0 * seconds;
    let rate = n as f64 / MIB as f64 / seconds;
    let count = if recipients == 0 { "-" } else { &count };
    println!(
        "{op:10} {n:9} {count:>10} {threads:>7} {first_ms:10.3} {ms:10.3} {rate:10.1} {peak:10.1}"
    );
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.get(1).is_some_and(|s| s == "--worker") {
        return worker(
            &args[2],
            args[3].parse().unwrap(),
            Path::new(&args[4]),
            args[5].parse().unwrap(),
        );
    }
    if !args.iter().any(|s| s == "--bench") {
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = SecretKey::from_seed(&SEED).unwrap();
    let public = [key.public_key()];
    let params = Argon2Params::default();
    let stored = key
        .encrypt_with_params(&Passphrase::new("sample").unwrap(), params)
        .unwrap();
    fs::write(dir.join("key"), stored).unwrap();
    println!(
        "Argon2id unlock with {} KiB, {} iterations, {} lanes",
        params.memory_kib(),
        params.iterations(),
        params.lanes()
    );
    println!("operation      bytes recipients workers   first ms    warm ms      MiB/s   peak MiB");
    report("unlock", 0, 1, dir, 0);
    for n in [1024, MIB, 64 * MIB] {
        fs::write(dir.join("signature"), key.sign(body(n)).unwrap()).unwrap();
        let msg = File::create(dir.join("message")).unwrap();
        encrypt(&key, &public, body(n), msg).unwrap();
        for threads in [1, 4] {
            report("sign", n, threads, dir, 0);
            report("verify", n, threads, dir, 0);
            report("encrypt", n, threads, dir, 1);
            report("decrypt", n, threads, dir, 1);
            if n == 1024 {
                for recipients in [8, 16, 32, 64, 256, 1024] {
                    report("encrypt", n, threads, dir, recipients);
                }
            }
        }
    }
}
