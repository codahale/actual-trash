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

use actual_trash::{Passphrase, SecretKey, decrypt, decrypt_seekable, encrypt, verify};

const MIB: u64 = 1 << 20;
const SEED: [u8; 32] = [42; 32];

fn body(n: u64) -> impl Read {
    io::repeat(0).take(n)
}

fn measure<T>(mut run: impl FnMut() -> T) {
    black_box(run());
    if env::args().any(|s| s == "--once") {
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

fn worker(op: &str, n: u64, dir: &Path) {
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
        "encrypt" => measure(|| encrypt(&keys[0], &public, body(n), io::sink()).unwrap()),
        "seekable" | "stream" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                if op == "seekable" {
                    decrypt_seekable(&keys, &public, &mut msg, io::sink()).unwrap()
                } else {
                    decrypt(&keys, &public, &mut msg, io::sink()).unwrap()
                }
            });
        }
        _ => unreachable!(),
    }
}

// Measure a single operation's peak RSS separately from the timing loop.
fn report(op: &str, n: u64, threads: usize, dir: &Path) {
    let exe = env::current_exe().unwrap();
    let size = n.to_string();
    let args = ["--worker", op, &size, dir.to_str().unwrap()];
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
    let seconds: f64 = String::from_utf8(timing.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let ms = 1000.0 * seconds;
    let rate = n as f64 / MIB as f64 / seconds;
    println!("{op:10} {n:9} {threads:>7} {ms:10.3} {rate:10.1} {peak:10.1}");
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.get(1).is_some_and(|s| s == "--worker") {
        return worker(&args[2], args[3].parse().unwrap(), Path::new(&args[4]));
    }
    if !args.iter().any(|s| s == "--bench") {
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let key = SecretKey::from_seed(&SEED).unwrap();
    let public = [key.public_key()];
    let stored = key.encrypt(&Passphrase::new("sample").unwrap()).unwrap();
    fs::write(dir.join("key"), stored).unwrap();
    println!("operation      bytes workers      ms/op      MiB/s   peak MiB");
    report("unlock", 0, 1, dir);
    for n in [1024, MIB, 64 * MIB] {
        fs::write(dir.join("signature"), key.sign(body(n)).unwrap()).unwrap();
        let msg = File::create(dir.join("message")).unwrap();
        encrypt(&key, &public, body(n), msg).unwrap();
        for threads in [1, 4] {
            for op in ["sign", "verify", "encrypt", "seekable", "stream"] {
                report(op, n, threads, dir);
            }
        }
    }
}
