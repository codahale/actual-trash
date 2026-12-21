# Fuzz targets

Run these commands from the repository root. The fuzz crate is a separate Cargo
workspace. `cargo xtask test` includes its corpus replay.

```sh
cargo xtask fuzz list
cargo xtask fuzz replay
cargo xtask fuzz replay message_bytes
cargo xtask fuzz check message_bytes fuzz/corpus/message_bytes/valid_empty
cargo xtask fuzz run message_bytes --seconds 300
```

`replay` checks committed inputs for all targets or one named target.
`check` reads a single file, such as a saved AFL input, into the same
uninstrumented harness. Neither command requires AFL.

With `cargo-afl` installed, `run` builds the selected target in release mode
and mutates its corpus for five minutes by default. Use `--seconds` to
change the duration and `--output` to name a new results directory. Each
run otherwise creates a fresh directory under `fuzz/out`, ignored by Git.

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
`stored_key_auth` fixes the Argon2 costs at 8 MiB, one pass and one lane,
while AFL controls the salt, encrypted seed, tag and passphrase bytes.

`run` sets `AFL_FUZZER_LOOPCOUNT=1` because one case per process gave
stable calibration on macOS when persistent execution reported variable
instrumentation.
If AFL refuses to start because macOS forwards crashes to a system reporter,
set `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1` for that run. This may
delay crash detection. AFL also needs access to shared memory.
