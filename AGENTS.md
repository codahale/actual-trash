# Fuzz targets

When adding, renaming, moving, or removing a `cargo-fuzz` target in
[`fuzz/Cargo.toml`](fuzz/Cargo.toml), update
`jobs.fuzz.strategy.matrix.include` in
[`.github/workflows/weekly-fuzz.yml`](.github/workflows/weekly-fuzz.yml)
in the same change. Keep one entry per target. Use the exact `target` name
from `cargo +nightly fuzz list`. Preserve the existing budget on a rename.
Start new targets at 120 seconds unless their measured throughput warrants
a different budget.

Run the [matrix check](README.md#longer-fuzz-runs) before committing target changes.
Regular CI compares the matrix with `cargo +nightly fuzz list`, lints `fuzz/`
with stable Clippy, builds all fuzz targets, and smoke-runs each target on
pushes and pull requests. Weekly jobs run only the targets listed in the matrix.

# Property tests

`proptest` writes failing seeds to `proptest-regressions/` alongside the source
file. Commit generated `proptest-regressions/` files together with the fix so
future test runs automatically replay them; do not ignore them in `.gitignore`.

# Local verification

Run `cargo xtask ci` before finishing code or rustdoc changes. Do not run
`cargo xtask ci` after changes limited to the Markdown specifications. It
checks formatting (including `fuzz/`), runs Clippy with warnings denied
(including `fuzz/` on Unix), builds library rustdoc with
`RUSTDOCFLAGS="-D warnings"`, runs `.github/test_weekly_fuzz.py`, and runs the
workspace test suite in debug and release modes. See
[Tests and benchmarks](README.md#tests-and-benchmarks) for additional checks
(`cov`, `msrv`, `vectors`, `properties`, and `bench`).
