# Manual Secure Enclave QA

Use an unlocked Mac with macOS 26 or newer, a Secure Enclave, Swift,
and the [loopback QA prerequisites](README.md). Run from the workspace
root. Use disposable data throughout. Run one block at a time and stop on
any unexpected result. Record the commit, macOS version, and outcome of
each check. Keep credentials, database contents, and certificates private.

## 1. Start a new disposable profile

In terminal 1, use a fresh directory. Keep the launcher running after
it prints `QA ready`. It builds the default CLI, so build the hardware
version in terminal 2 only after the launcher is ready.

```sh
qa/run.py --dir target/enclave-qa
```

In terminal 2, use the same Cargo target directory as terminal 1.
Avoid running other builds or tests in it during the walkthrough.

```sh
profile=target/enclave-qa
qa_client() { qa/at.py --dir "$profile" "$@"; }
cargo build --locked -p actual-trash-cli --features secure-enclave
qa_client status
printf 'hello' > "$profile/message"
```

Both clients should report verified freshness at size 2. Alice and Bob
already have software identities. The new key below is separate from `@me`.

## 2. Cancel enrollment, then approve it

Cancel the macOS prompt for the first command. Expect a nonzero exit,
no new ID, and only the original software identity in the list.

```sh
qa_client alice identity generate secure-enclave
qa_client alice identity list
```

Approve the next enrollment prompt. Check for one new ID with
`signer=secure-enclave`, `state=unregistered`, and `pending=false`.

```sh
id=$(qa_client alice identity generate secure-enclave)
printf '%s\n' "$id"
qa_client alice identity list
```

## 3. Check denial without authentication UI

Run this helper only against the disposable QA database. It opens the
database read-only, uses a fresh authentication context with UI disabled,
and compares the enrolled key with a disposable control key. It must
verify the control signature, reopen the matching enrolled key, and
fail to sign with that key. No prompt should appear. Any helper failure
or prompt needs investigation. The approved operations below must also
succeed to rule out a generally unusable key.

```sh
cargo run --locked -p actual-trash-client --example secure-enclave-qa \
  --features secure-enclave -- "$profile/alice.db" "$id"
```

## 4. Check cancellation and unattended use

Cancel the first signature. Expect exit 1 and no output file. The
automated command must exit 3 without prompting or writing a file.
Cancel the publication as well. The identity must remain unregistered
with no pending publication.

```sh
qa_client alice sign --from "$id" "$profile/message" -o "$profile/canceled"
echo "$?"
test ! -e "$profile/canceled"
qa_client alice --automated sign --from "$id" "$profile/message" -o "$profile/automated"
echo "$?"
test ! -e "$profile/automated"
qa_client alice publish "$id"
qa_client alice identity list
```

## 5. Approve each private operation

Each signing, certificate export, publication, and encryption command
below runs in a new process and must require fresh approval. Contact
pinning, sync, list and backup must run without prompts.

```sh
qa_client bob contact add Mac "$id"
qa_client alice revoke export "$id" -o "$profile/mac.revoke"
qa_client alice sign --from "$id" "$profile/message" -o "$profile/flat"
qa_client alice sign --from "$id" --indexed "$profile/message" -o "$profile/indexed"
qa_client alice publish "$id"
qa_client sync
qa_client alice identity list
qa_client alice identity export-authorizations "$id" -o "$profile/mac.auth"
qa_client alice encrypt --from "$id" --to Bob --self "$profile/message" -o "$profile/sealed"
```

Expect a verified log of size 3, the new ID active, no pending publication,
and no alerts. Approve rotation and retirement separately. After the first
sync expect an active replacement receiver, after the second expect
`state=signing-only`. Keep the default retention of two retired receivers.

```sh
qa_client alice rotate "$id"
qa_client sync
qa_client alice identity list
qa_client alice identity export-authorizations "$id" -o "$profile/rotated.auth"
qa_client alice retire "$id"
qa_client sync
qa_client alice identity list
qa_client alice identity export-authorizations "$id" -o "$profile/retired.auth"
```

## 6. Verify without the provider

Rebuild the default CLI. Both verification commands must print `5`.
Both copies of the message must match, with Alice using a retired
software decryption key. Signing must fail with a missing feature
diagnostic and no output. No command in this block should prompt.

```sh
cargo build --locked -p actual-trash-cli
qa_client bob verify --signer "$id" --signature "$profile/flat" "$profile/message"
qa_client bob verify --signer "$id" --signature "$profile/indexed" "$profile/message"
qa_client bob decrypt "$profile/sealed" -o "$profile/bob.copy"
qa_client alice decrypt "$profile/sealed" -o "$profile/alice.copy"
cmp "$profile/message" "$profile/bob.copy"
cmp "$profile/message" "$profile/alice.copy"
qa_client alice sign --from "$id" "$profile/message" -o "$profile/unavailable"
test ! -e "$profile/unavailable"
```

Finally, apply the saved revocation certificate **only to the disposable
Bob profile**. Verification must now reject the previously valid signature
as revoked. Stop the launcher with Ctrl-C in terminal 1. Use a new private
directory for another run.

```sh
qa_client bob revoke import "$profile/mac.revoke"
qa_client bob verify --signer "$id" --signature "$profile/flat" "$profile/message"
```
