#!/usr/bin/env bash
set -euo pipefail

version=0.13.2
rustup toolchain install stable --profile minimal
rustup toolchain install nightly --profile minimal
if ! actual=$(cargo +nightly fuzz --version 2>/dev/null) || [[ "$actual" != "cargo-fuzz $version" ]]; then
  cargo +stable install cargo-fuzz --locked --version "=$version"
fi
rustc +nightly --version
actual=$(cargo +nightly fuzz --version)
echo "$actual"
test "$actual" = "cargo-fuzz $version"
