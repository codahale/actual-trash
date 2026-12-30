//! Protocol benchmarks (run with `cargo xtask bench` or `cargo bench --locked --bench protocol`).
//! Range and reader rates count requested bytes, including all 32 reads in a grouped operation.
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

use actual_trash_messages::{
    CHUNK_SIZE, DecapsulationKey1024, Error, Identity, SigningKey87, VerifiedReader, authenticate,
    decrypt, decrypt_reader, encrypt, sign, sign_indexed, strip_index, verify, verify_range,
    verify_stream,
};
use rayon::prelude::*;
use verified_garbage::hashes::sha3::Shake256;

// Compile the private codec directly without expanding the library API.
#[allow(unused_imports)]
#[path = "../src/kemeleon.rs"]
mod kemeleon;
#[path = "../tests/support/keys.rs"]
mod keys;
#[path = "../tests/support/layout.rs"]
mod layout;

const MIB: u64 = 1 << 20;
const CHUNK: u64 = CHUNK_SIZE as u64;
const MLDSA_SEED: [u8; 32] = [42; 32];
const KEM_SEED: [u8; 64] = [43; 64];
const RANGE: usize = 4096;
const GROUP_READS: u64 = 32;
const LARGE: u64 = 64 * MIB;
const DISCOVERY_ENTRIES: usize = 1024;

use keys::seeded_key_with_seeds as seeded_key;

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
    use layout::{ENTRY as RECIPIENT_ENTRY_SIZE, PREFIX, header_len, message_len};
    let (case, index) = match op {
        "first" | "miss" => (0, 0),
        "middle" => (1, 511),
        "last" => (2, 1023),
        _ => unreachable!(),
    };
    let hdr_len = header_len(DISCOVERY_ENTRIES);
    let suffix_len = message_len(DISCOVERY_ENTRIES, 0) - hdr_len;
    let record_len = PREFIX + RECIPIENT_ENTRY_SIZE + suffix_len;
    let fixture = include_bytes!("../../vectors/discovery.bin")
        .chunks_exact(record_len)
        .nth(case)
        .unwrap();
    let mut frame = Vec::with_capacity(hdr_len + suffix_len);
    frame.extend_from_slice(&fixture[..PREFIX]);
    frame.resize(hdr_len, 0);
    // Match the fixture label used by vectors/generate.py.
    let name = format!("slot-{index}");
    for (i, recipient_entry) in frame[PREFIX..]
        .as_chunks_mut::<RECIPIENT_ENTRY_SIZE>()
        .0
        .iter_mut()
        .enumerate()
    {
        if i == index {
            recipient_entry.copy_from_slice(&fixture[PREFIX..PREFIX + RECIPIENT_ENTRY_SIZE]);
        } else {
            let mut shake = Shake256::new();
            shake.update(b"filler");
            shake.update(&(i as u64).to_be_bytes());
            shake.update(name.as_bytes());
            shake.finalize(recipient_entry);
        }
    }
    frame.extend_from_slice(&fixture[PREFIX + RECIPIENT_ENTRY_SIZE..]);
    let sender = SigningKey87::from_seed(&std::array::from_fn(|i| i as u8)).unwrap();
    let senders = [Identity::from(sender.verifying_key())];
    let miss = op == "miss";
    let (r_sk, r_dk) = if miss {
        seeded_key(&[2; 32], &[2; 64])
    } else {
        seeded_key(&[1; 32], &[1; 64])
    };
    let receivers = [(Identity::from(r_sk.verifying_key()), &r_dk)];
    measure(|| {
        let result = authenticate(&receivers, &senders, frame.as_slice());
        if miss {
            std::assert_matches!(result, Err(Error::InvalidMessage));
        } else {
            black_box(result.unwrap());
        }
    });
}

// Measure one read on an already open reader. Stride across chunks for misses
// or preload chunk zero and stay within it for hits.
fn read_4k(mut reader: impl Read + Seek, cached: bool) {
    let mut buf = [0; RANGE];
    let mut offset = 0;
    let (span, stride) = if cached {
        reader.read_exact(&mut buf).unwrap();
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

// Eight scattered reads per leaf across four successive leaves.
fn grouped_reads(mut read: impl FnMut(u64, &mut [u8])) {
    let mut buf = [0; RANGE];
    for i in 0..GROUP_READS {
        let offset = (11 + i / 8) * CHUNK + (i * 83 * RANGE as u64) % CHUNK;
        read(offset, &mut buf);
        black_box(&buf);
    }
}

fn worker(op: &str, n: u64, dir: &Path, recipients: usize) {
    match op {
        "encap" | "decap" | "encode" | "decode" | "encap+encode" | "decode+decap" => {
            return recipient_work(op, recipients);
        }
        "first" | "middle" | "last" | "miss" => return discovery(op),
        _ => {}
    }
    let (sk, dk) = seeded_key(&MLDSA_SEED, &KEM_SEED);
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let senders = [id];
    let signed_inputs = || {
        let file = File::open(dir.join("body")).unwrap();
        let sig = File::open(dir.join("signature")).unwrap();
        (file, sig)
    };
    match op {
        "sign" => measure(|| sign(&sk, body(n)).unwrap()),
        "sign-indexed" => measure(|| {
            let scratch = tempfile::spooled_tempfile(128 * 1024);
            sign_indexed(&sk, body(n), scratch, io::sink()).unwrap()
        }),
        "verify" | "verify-indexed" => {
            let sig = fs::read(dir.join("signature")).unwrap();
            let sig = if op == "verify" {
                strip_index(sig.as_slice()).unwrap().to_vec()
            } else {
                sig
            };
            measure(|| verify(&senders, body(n), &sig).unwrap());
        }
        "verify-stream" => {
            let sig = fs::read(dir.join("signature")).unwrap();
            measure(|| verify_stream(&senders, body(n), sig.as_slice(), io::sink()).unwrap());
        }
        "signed-random" | "signed-cached" => {
            let (file, sig) = signed_inputs();
            let (_, reader) = VerifiedReader::open(&senders, file, sig).unwrap();
            read_4k(reader, op == "signed-cached");
        }
        "signed-grouped" => {
            let (mut file, mut sig) = signed_inputs();
            measure(|| {
                file.rewind().unwrap();
                sig.rewind().unwrap();
                let (_, mut reader) = VerifiedReader::open(&senders, &mut file, &mut sig).unwrap();
                grouped_reads(|offset, buf| {
                    reader.seek(SeekFrom::Start(offset)).unwrap();
                    reader.read_exact(buf).unwrap();
                });
            });
        }
        "range-grouped" => {
            let (mut file, mut sig) = signed_inputs();
            measure(|| {
                grouped_reads(|offset, buf| {
                    file.rewind().unwrap();
                    sig.rewind().unwrap();
                    let len = Some(buf.len() as u64);
                    verify_range(&senders, &mut file, &mut sig, offset, len, buf).unwrap();
                })
            });
        }
        op if op.starts_with("range-") => {
            let (mut file, mut sig) = signed_inputs();
            let offset = match op {
                "range-4K" | "range-offset" => 13 * CHUNK + 123,
                "range-cross" => LARGE / 2 - n / 2,
                "range-8M" => 13 * CHUNK,
                "range-full" => 0,
                _ => unreachable!(),
            };
            measure(|| {
                file.rewind().unwrap();
                sig.rewind().unwrap();
                verify_range(&senders, &mut file, &mut sig, offset, Some(n), io::sink()).unwrap()
            });
        }
        "encrypt" => {
            // Keep recipient key setup outside the timing loop (reuse one identity
            // with distinct ML-KEM keys to avoid 1024 ML-DSA keygens in setup).
            let eks: Vec<_> = (0..recipients)
                .map(|idx| {
                    let mut kem_seed = [0; 64];
                    kem_seed[..8].copy_from_slice(&(idx as u64).to_le_bytes());
                    DecapsulationKey1024::from_seed(&kem_seed)
                        .unwrap()
                        .encapsulation_key()
                        .clone()
                })
                .collect();
            let targets: Vec<_> = eks.iter().map(|ek| (id, ek)).collect();
            measure(|| encrypt(&sk, &targets, body(n), io::sink()).unwrap());
        }
        "decrypt" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                decrypt(&keys, &senders, &mut msg, io::sink()).unwrap()
            });
        }
        "authenticate" => {
            let mut msg = File::open(dir.join("message")).unwrap();
            measure(|| {
                msg.rewind().unwrap();
                authenticate(&keys, &senders, &mut msg).unwrap()
            });
        }
        "random-4K" | "cached-4K" => {
            let msg = File::open(dir.join("message")).unwrap();
            let (_, reader) = decrypt_reader(&keys, &senders, msg).unwrap();
            read_4k(reader, op == "cached-4K");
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
    let (sk, dk) = seeded_key(&MLDSA_SEED, &KEM_SEED);
    let recipients = [(Identity::from(sk.verifying_key()), dk.encapsulation_key())];
    println!(
        "operation          bytes recipients workers   first ms    warm ms      MiB/s   peak MiB"
    );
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
    // Compare exact chunk boundaries with partial final chunks.
    let mut sizes = vec![1024, MIB, LARGE];
    for boundary in [CHUNK, 2 * CHUNK] {
        sizes.extend([boundary - 1, boundary, boundary + 1]);
    }
    sizes.sort_unstable();
    sizes.dedup();
    for n in sizes {
        let signatures = [1024, MIB, LARGE].contains(&n);
        if signatures {
            let sig = File::create(dir.join("signature")).unwrap();
            sign_indexed(&sk, body(n), tempfile::tempfile().unwrap(), sig).unwrap();
        }
        if n == LARGE {
            // Seekable equivalent of body(n) for the indexed access cases.
            File::create(dir.join("body")).unwrap().set_len(n).unwrap();
        }
        let msg = File::create(dir.join("message")).unwrap();
        encrypt(&sk, &recipients, body(n), msg).unwrap();
        for threads in [1, 4] {
            if signatures {
                for op in [
                    "sign",
                    "sign-indexed",
                    "verify",
                    "verify-indexed",
                    "verify-stream",
                ] {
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
                for op in ["signed-random", "signed-cached", "range-4K", "range-cross"] {
                    report(op, RANGE as u64, threads, dir, 0);
                }
                for op in ["range-grouped", "signed-grouped"] {
                    report(op, GROUP_READS * RANGE as u64, threads, dir, 0);
                }
                for op in ["range-8M", "range-offset"] {
                    report(op, 8 * MIB, threads, dir, 0);
                }
                report("range-full", n, threads, dir, 0);
            }
            if n == 1024 {
                for recipients in [8, 16, 32, 64, 256, 1024] {
                    report("encrypt", n, threads, dir, recipients);
                }
            }
        }
    }
}
