# Fuzz targets

Run these commands from the repository root. The fuzz crate is a separate Cargo
workspace, so the root `cargo test --locked` does not run its corpus replay.

```sh
cargo test --locked --manifest-path fuzz/Cargo.toml
cargo afl build --release --locked --manifest-path fuzz/Cargo.toml --bins
AFL_FUZZER_LOOPCOUNT=1 cargo afl fuzz \
  -i fuzz/corpus/message_bytes -o fuzz/out -t 1000 -V 300 \
  -- fuzz/target/release/message_bytes
```

The first command replays committed inputs for every target. The AFL command
mutates the `message_bytes` corpus for five minutes; omit `-V 300` to keep it
running. `fuzz/out` is ignored by Git. For another target, replace
`message_bytes` in the corpus and executable paths and choose a fresh output
directory.

`message_bytes` accepts raw frames and 11-byte `mut` scripts. A script selects a
generated valid frame, a region, and a flip, truncate, append, slot swap, or
slot copy operation. This reaches authenticated multi-slot, multi-leaf, and
padding paths without storing large frames in the corpus. `decrypt_reader`
accepts 8-byte `mut` scripts that alter a leaf or root node between range
reads, then check cache eviction and retry behavior. Other inputs still
exercise its read/seek/I/O operation stream.
`decrypt` accepts 17-byte `frm` scripts that vary the externally declared frame
length and the caller's acceptable receiver and sender lists, with a following
frame marker to detect accidental over-read.
`indexed_signatures` accepts five-byte controls for whole-file, stream and range
verification and index construction. Its setup loads independent three- and
five-leaf indexes and creates a seven-leaf index to cover internal right
subtrees. AFL can vary tree paths, signer thresholds, range bounds and late
failures without storing multi-megabyte inputs in the corpus.
`signature_bytes` still accepts raw signature and file bytes.
On macOS, `AFL_FUZZER_LOOPCOUNT=1` gave stable calibration for these targets
when persistent execution reported variable instrumentation.
If AFL refuses to start because macOS forwards crashes to a system reporter,
set `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1` for that run; crash detection
may then be delayed. AFL also needs access to shared memory.

For the stored key targets, set `AFL_FUZZER_LOOPCOUNT=1` when running `cargo afl fuzz`.
On macOS, persistent execution produced variable coverage for `stored_key_bytes`;
one case per process restored stable coverage in a short run. `stored_key_auth`
fixes the Argon2 costs at 8 MiB, one pass and one lane, while AFL controls the
salt, encrypted seed, tag and passphrase bytes.
