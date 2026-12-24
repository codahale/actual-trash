//! Protocol benchmarks (run with `cargo xtask bench` or `cargo bench --locked --bench protocol`).
#![forbid(unsafe_code)]

use std::{
    env,
    fs::{self, File},
    hint::black_box,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

use actual_trash::{
    Argon2Params, CHUNK_SIZE, Error, FLAT_SIGNATURE_SIZE, Padding, Passphrase, PublicKey,
    SecretKey, authenticate, decrypt, decrypt_reader, encrypt, verify,
};
use rayon::prelude::*;
use verified_garbage::{hashes::sha3::Shake256, mlkem1024::DecapsulationKey1024};

// Compile the private codec directly without expanding the library API.
#[allow(unused_imports)]
#[path = "../src/kemeleon.rs"]
mod kemeleon;

const MIB: u64 = 1 << 20;
const CHUNK: u64 = CHUNK_SIZE as u64;
const SEED: [u8; 64] = [42; 64];
const RANGE: usize = 4096;
const LARGE: u64 = 64 * MIB;
const DISCOVERY_ENTRIES: usize = 1024;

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

// Only the two batch cases use Rayon. They measure independent computations
// without key wrapping, ordered discovery, or file I/O.
fn recipient_work(op: &str, count: usize) {
    let dk = DecapsulationKey1024::from_seed(&[7; 64]).unwrap();
    let ek = dk.encapsulation_key();
    match op {
        "encap" => measure(|| ek.encapsulate().unwrap()),
        "decap" => {
            let (_, ct) = ek.encapsulate().unwrap();
            measure(|| dk.decapsulate(black_box(&ct)).unwrap());
        }
        "encode" => {
            let (_, ct) = ek.encapsulate().unwrap();
            measure(|| kemeleon::encode(black_box(&ct)).unwrap());
        }
        "decode" => {
            let (_, ct) = ek.encapsulate().unwrap();
            let encoded = kemeleon::encode(&ct).unwrap();
            measure(|| kemeleon::decode(black_box(&encoded)));
        }
        "encap+encode" => measure(|| {
            (0..count).into_par_iter().for_each(|_| {
                let (ss, ct) = ek.encapsulate().unwrap();
                black_box((ss, kemeleon::encode(&ct).unwrap()));
            });
        }),
        "decode+decap" => {
            let mut encoded_ciphertexts = vec![[0; kemeleon::ENCODED_SIZE]; count];
            getrandom::fill(encoded_ciphertexts.as_flattened_mut()).unwrap();
            measure(|| {
                encoded_ciphertexts.par_iter().for_each(|encoded| {
                    let ct = kemeleon::decode(encoded);
                    black_box(dk.decapsulate(&ct).unwrap());
                });
            });
        }
        _ => unreachable!(),
    }
}

// Reconstruct the independent empty frames from vectors/generate.py. The
// measured operation includes the full header read and signature check on hits.
fn discovery(op: &str) {
    const PREFIX: usize = 4850;
    const RECIPIENT_ENTRY_SIZE: usize = 2104;
    let (case, index) = match op {
        "first" | "miss" => (0, 0),
        "middle" => (1, 511),
        "last" => (2, 1023),
        _ => unreachable!(),
    };
    let fixture = include_bytes!("../vectors/discovery.bin")
        .chunks_exact(PREFIX + RECIPIENT_ENTRY_SIZE)
        .nth(case)
        .unwrap();
    let mut frame = fixture[..PREFIX].to_vec();
    frame.resize(PREFIX + DISCOVERY_ENTRIES * RECIPIENT_ENTRY_SIZE, 0);
    // Match the fixture label used by vectors/generate.py.
    let name = format!("slot-{index}");
    for (i, recipient_entry) in frame[PREFIX..]
        .as_chunks_mut::<RECIPIENT_ENTRY_SIZE>()
        .0
        .iter_mut()
        .enumerate()
    {
        if i == index {
            recipient_entry.copy_from_slice(&fixture[PREFIX..]);
        } else {
            let mut shake = Shake256::new();
            shake.update(b"filler");
            shake.update(&(i as u64).to_be_bytes());
            shake.update(name.as_bytes());
            shake.finalize(recipient_entry);
        }
    }
    let sender = SecretKey::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let senders = [sender.public_key()];
    let miss = op == "miss";
    let seed = if miss { [2; 64] } else { [1; 64] };
    let receivers = [SecretKey::from_seed(&seed).unwrap()];
    measure(|| {
        let result = authenticate(&receivers, &senders, frame.as_slice());
        if miss {
            assert!(matches!(result, Err(Error::InvalidMessage)));
        } else {
            black_box(result.unwrap());
        }
    });
}

fn worker(op: &str, n: u64, dir: &Path, recipients: usize) {
    match op {
        "encap" | "decap" | "encode" | "decode" | "encap+encode" | "decode+decap" => {
            return recipient_work(op, recipients);
        }
        "first" | "middle" | "last" | "miss" => return discovery(op),
        _ => {}
    }
    let keys = [SecretKey::from_seed(&SEED).unwrap()];
    let public = [keys[0].public_key()];
    match op {
        "unlock" => {
            let stored = fs::read(dir.join("key")).unwrap();
            let pw = Passphrase::new("sample").unwrap();
            measure(|| SecretKey::decrypt(&stored, &pw).unwrap());
        }
        "sign" => measure(|| keys[0].sign(body(n)).unwrap()),
        "sign-indexed" => measure(|| {
            let scratch = tempfile::spooled_tempfile(128 * 1024);
            keys[0].sign_indexed(body(n), scratch, io::sink()).unwrap()
        }),
        "verify" | "verify-indexed" => {
            let mut sig = fs::read(dir.join("signature")).unwrap();
            if op == "verify" {
                sig.truncate(FLAT_SIGNATURE_SIZE);
            }
            measure(|| verify(&public, body(n), &sig).unwrap());
        }
        "encrypt" => {
            // Use decoded keys as the CLI does. Keep key setup outside the timing loop.
            let recipients: Vec<_> = (0..recipients)
                .map(|i| {
                    let mut seed = [0; 64];
                    seed[..8].copy_from_slice(&(i as u64).to_le_bytes());
                    let key = SecretKey::from_seed(&seed).unwrap().public_key();
                    PublicKey::decode(key.encode().as_bytes()).unwrap()
                })
                .collect();
            measure(|| {
                encrypt(&keys[0], &recipients, Padding::none(), body(n), io::sink()).unwrap()
            });
        }
        "decrypt" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                decrypt(&keys, &public, &mut msg, io::sink()).unwrap()
            });
        }
        "authenticate" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                authenticate(&keys, &public, &mut msg).unwrap()
            });
        }
        "random-4K" | "cached-4K" => {
            let msg = File::open(dir.join("message")).unwrap();
            let (_, mut reader) = decrypt_reader(&keys, &public, msg).unwrap();
            let mut buf = [0; RANGE];
            let mut offset = 0;
            if op == "cached-4K" {
                reader.read_exact(&mut buf).unwrap();
            }
            // Stride across chunks for random-4K so every read misses the cache;
            // keep cached-4K inside chunk 0.
            let (span, stride) = if op == "cached-4K" {
                (CHUNK, RANGE as u64)
            } else {
                (LARGE, CHUNK + RANGE as u64)
            };
            measure(|| {
                offset = (offset + stride) % span;
                reader.seek(SeekFrom::Start(offset)).unwrap();
                reader.read_exact(&mut buf).unwrap();
                black_box(&buf);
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
    let rate = if n == 0 {
        "-".to_owned()
    } else {
        format!("{:.2}", n as f64 / MIB as f64 / seconds)
    };
    let count = if recipients == 0 { "-" } else { &count };
    println!(
        "{op:14} {n:9} {count:>10} {threads:>7} {first_ms:10.5} {ms:10.5} {rate:>10} {peak:10.1}"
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
    println!(
        "operation          bytes recipients workers   first ms    warm ms      MiB/s   peak MiB"
    );
    report("unlock", 0, 1, dir, 0);
    for op in ["encode", "decode", "encap", "decap"] {
        report(op, 0, 1, dir, 1);
    }
    for threads in [1, 4] {
        for batch_size in [8, 32, DISCOVERY_ENTRIES] {
            report("encap+encode", 0, threads, dir, batch_size);
            report("decode+decap", 0, threads, dir, batch_size);
        }
        for op in ["first", "middle", "last", "miss"] {
            report(op, 0, threads, dir, DISCOVERY_ENTRIES);
        }
    }
    // Compare exact chunk and leaf boundaries with partial final chunks.
    let mut sizes = vec![1024, MIB, LARGE];
    for boundary in [CHUNK, 2 * CHUNK] {
        sizes.extend([boundary - 1, boundary, boundary + 1]);
    }
    sizes.sort_unstable();
    for n in sizes {
        let signatures = [1024, MIB, LARGE].contains(&n);
        if signatures {
            let sig = File::create(dir.join("signature")).unwrap();
            key.sign_indexed(body(n), tempfile::tempfile().unwrap(), sig)
                .unwrap();
        }
        let msg = File::create(dir.join("message")).unwrap();
        encrypt(&key, &public, Padding::none(), body(n), msg).unwrap();
        for threads in [1, 4] {
            if signatures {
                for op in ["sign", "sign-indexed", "verify", "verify-indexed"] {
                    report(op, n, threads, dir, 0);
                }
            }
            report("encrypt", n, threads, dir, 1);
            report("decrypt", n, threads, dir, 1);
            report("authenticate", n, threads, dir, 1);
            if n == LARGE {
                for op in ["random-4K", "cached-4K"] {
                    report(op, RANGE as u64, threads, dir, 1);
                }
            }
            if n == 1024 {
                for recipients in [8, 16, 32, 64, 256, 1024] {
                    report("encrypt", n, threads, dir, recipients);
                }
            }
        }
    }
}
