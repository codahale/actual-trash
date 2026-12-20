# Fuzz targets

The corpus replay runs with `cargo test --locked --manifest-path fuzz/Cargo.toml`.
Build instrumented targets with `cargo afl build --release --locked --manifest-path fuzz/Cargo.toml --bins`.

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
On macOS, `AFL_FUZZER_LOOPCOUNT=1` gave stable calibration for these targets
when persistent execution reported variable instrumentation.

For the stored key targets, set `AFL_FUZZER_LOOPCOUNT=1` when running `cargo afl fuzz`.
On macOS, persistent execution produced variable coverage for `stored_key_bytes`;
one case per process restored stable coverage in a short run. `stored_key_auth`
fixes the Argon2 costs at 8 MiB, one pass and one lane, while AFL controls the
salt, encrypted seed, tag and passphrase bytes.
