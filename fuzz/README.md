# Fuzz targets

The corpus replay runs with `cargo test --locked --manifest-path fuzz/Cargo.toml`.
Build instrumented targets with `cargo afl build --release --locked --manifest-path fuzz/Cargo.toml --bins`.

For the stored key targets, set `AFL_FUZZER_LOOPCOUNT=1` when running `cargo afl fuzz`.
On macOS, persistent execution produced variable coverage for `stored_key_bytes`;
one case per process restored stable coverage in a short run. `stored_key_auth`
fixes the Argon2 costs at 8 MiB, one pass and one lane, while AFL controls the
salt, encrypted seed, tag and passphrase bytes.
