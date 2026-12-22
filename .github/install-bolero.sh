#!/usr/bin/env bash
set -euo pipefail

version=0.13.5
rustup toolchain install stable --profile minimal
cargo +stable install cargo-bolero --locked --version "=$version" \
  --no-default-features --features libfuzzer
rustc +stable --version
actual=$(cargo +stable bolero --version)
echo "$actual"
test "$actual" = "cargo-bolero $version"
