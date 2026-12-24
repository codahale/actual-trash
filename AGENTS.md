# Bolero tests

When adding, renaming, moving, or removing a Bolero target, update
`jobs.properties.strategy.matrix.include` in
[`.github/workflows/weekly-bolero.yml`](.github/workflows/weekly-bolero.yml)
in the same change. Keep one entry per target. Use the exact `package` and
`test` from `cargo +stable bolero list --workspace --sanitizer NONE`.
Preserve the existing budget on a rename. Start new targets at 120 seconds
unless their measured throughput warrants a different budget.

Run the [matrix check](README.md#longer-bolero-runs) before committing target changes.
Regular CI compares the matrix with workspace discovery on pushes and
pull requests. Weekly jobs run only the targets listed in the matrix.

# Local verification

Run `cargo xtask ci` before finishing code or documentation changes. It checks
formatting, runs Clippy with warnings denied, builds library rustdoc with
`RUSTDOCFLAGS="-D warnings"`, and runs the workspace test suite in debug and
release modes. See [Tests and benchmarks](README.md#tests-and-benchmarks) for
additional checks (`msrv`, `vectors`, `properties`, and `bench`).
