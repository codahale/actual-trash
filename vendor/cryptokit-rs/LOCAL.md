# Local CryptoKit binding

The baseline is the complete crates.io archive for `cryptokit-rs` 0.4.1
([source revision](https://github.com/doom-fish/cryptokit-rs/tree/e576698cbcc859d035c6981c8f119496d9f9882c)).
Its SHA-256 digest is
`f1e1640cd5873701e7f05724c9bba29d9920811550e4607dc71fa115a513a595`.
The crate is licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE).

The [workspace manifest](../../Cargo.toml) selects this copy with
`[patch.crates-io]`. The hardware crate pins the matching version as an optional
macOS dependency. Keep both in sync when updating the crate. A different
workspace using the hardware crate with Secure Enclave support must also select
this binding in its root manifest.

## Local changes

- Remove the `zeroize` upper bound of `<1.9` so the binding can share
  `zeroize` 1.9 with the workspace. Keep the 1.6 minimum.
- Expose `LAContext.localizedReason` and check that macOS retained it.
- Check that macOS retained the interaction setting. Distinguish a denied
  request for UI and corrupted token data so QA can verify both failures.
- Preserve authentication cancellation, interruption and failure when
  creating, reopening or signing with a Secure Enclave ML-DSA key. Classify
  by native domain and code, including wrapped errors. Prefer a specific
  LocalAuthentication result over CryptoTokenKit and Security errors.
  Preserve the original failure category for unrecognized errors.
- The raw ML-DSA generation and reopen calls with an authentication context
  return a status and write the key handle through an output pointer. Only
  the `_status` variants of those two calls are exported.

When refreshing the dependency, verify the new archive, import it unchanged
and reapply the local changes separately. Keep the [native checks](qa/main.swift)
and these notes local to this repository.

## Check the bridge on macOS

From the workspace root, run these checks with access to LocalAuthentication.
They use synthetic errors and a fresh context with interaction disabled.
They never create a key or ask for authentication.

```sh
mkdir -p target
xcrun swiftc -warnings-as-errors \
  vendor/cryptokit-rs/swift-bridge/Sources/CryptoKitBridge/Core.swift \
  vendor/cryptokit-rs/qa/main.swift -o target/check-cryptokit
target/check-cryptokit
```

The [Secure Enclave example](../../hardware/examples/secure-enclave-qa.rs)
checks a freshly enrolled key on an unlocked Mac.
