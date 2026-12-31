# Manual Secure Enclave QA

Run from the workspace root on an unlocked Mac with a Secure Enclave,
macOS 26 or newer and the corresponding Swift SDK. Use a terminal with
access to LocalAuthentication. Record the revision, macOS build, prompt
count, wording and return values. Keep credentials, key references and
store contents private.

Unit, property and fuzz tests run without hardware or an unlocked session.
The [native binding checks](../vendor/cryptokit-rs/LOCAL.md) exercise error
classification separately without prompting.

## Authentication matrix

```sh
mkdir -p target
xcrun swiftc -warnings-as-errors qa/enclave-prompt.swift -o target/enclave-prompt
```

Run one row at a time. Each invocation uses a fresh disposable key. For
interactive signing, check for `sign disposable QA message 1` in the dialog.
The probe prints the failure stage, native domain and code. Stop if macOS
doesn't retain the context settings or the result differs from the matrix.

| Command | Action | Expected result |
| --- | --- | --- |
| `target/enclave-prompt invalid` | No interaction | Reopen returns `TKError.corruptedData`, no prompt, probe exits 0 |
| `target/enclave-prompt no-ui` | No interaction | Key reopens, signing returns `LAError.notInteractive` or `errSecInteractionNotAllowed`, no prompt, probe exits 0 |
| `target/enclave-prompt sign` | Cancel | Signing returns `LAError.userCancel`, `TKError.canceledByUser` or `errSecUserCanceled`, exit 1 |
| `target/enclave-prompt sign` | Choose Use Password, then cancel | Same reason on the password dialog and same cancellation result |
| `target/enclave-prompt repeat` | Approve twice | Separate prompts for messages 1 and 2, both signatures verify, exit 0 |

On macOS 27.3.1 (26C91) the first two rows returned `CryptoTokenKit` −3
and `com.apple.LocalAuthentication` −1004 respectively. The two cancellations
both returned `com.apple.LocalAuthentication` −2. Record any differences on
other versions. Both the probe and the Rust helper require the expected
denial at the corresponding step. Unexpected probe failures exit 2.

## CLI smoke test

Use the [loopback prerequisites](README.md) to create a disposable thin
client profile with a log, witnesses and directory URLs. Keep the same
profile throughout the test. The helper checks the local deployment pins
before reopening the key. `--check` stops the services after setup. Build
the hardware CLI afterwards because the launcher builds the default CLI.

```sh
profile=$(mktemp -d target/enclave-qa.XXXXXX)
qa/run.py --dir "$profile" --check
cargo build --locked -p actual-trash-cli --features secure-enclave
qa_client() { qa/at.py --dir "$profile" alice "$@"; }
printf 'hello' > "$profile/message"
```

Approve the request to `create a new hardware signing identity`. The helper
checks the enrolled key with interaction disabled. Its disposable control
signature must verify and the enrolled key must refuse to sign. Any prompt
from the helper is a failure.

```sh
id=$(qa_client identity generate secure-enclave)
printf 'Signing ID %.12s\n' "$id"
cargo run --locked -p actual-trash-client --example secure-enclave-qa \
  --features secure-enclave -- "$profile/alice.toml" "$id"
```

Compare the terminal request and macOS dialog. Both should say
`sign "message"` and include the first 12 hex digits of `$id`. Cancel once.
Expect `Secure Enclave authentication canceled`, exit 1 and no file.

```sh
qa_client sign --from "$id" "$profile/message" -o "$profile/sig"
echo "$?"
test ! -e "$profile/sig"
```

Approve the same operation. The newly generated identity has no completed
owner audit. Expect an unchecked status warning when signing offline.
Verification must print `5` without prompting.

```sh
qa_client sign --from "$id" "$profile/message" -o "$profile/sig"
qa_client verify --signer "$id" --signature "$profile/sig" "$profile/message"
```
