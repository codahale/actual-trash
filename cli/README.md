# Actual Trash CLI

Build the standalone client with
`cargo build --locked --release -p actual-trash-cli --bin actual-trash`.
The examples assume `target/release` is on your PATH. The CLI uses the
[Keys client](../KEYS.md#8-local-state-and-messages-integration) and [Messages](../MESSAGES.md)
offline APIs. Only `sync`, `publish`, `rotate`, `retire`, `retry` and
`revoke submit` contact the [services](../server/README.md).

**Experimental plaintext storage.** The SQLite database, write-ahead log
and backups can contain private signing and decryption seeds. Keep the
whole directory private. New databases use mode 0600 on Unix. Use
consistent backups, including the audit history. Restoring an older copy
can silently undo revocations and alerts. Pruning does not securely erase
old pages, backups or copies in other processes.

## Local profile

Create `actual-trash.toml` in the working directory or pass
`--config PATH`. Paths inside the profile resolve relative to that file.
Command arguments resolve relative to the working directory. Use a
separate database for each profile.

```toml
database = "client.db"
ca = "roots.pem"
threshold = 2
faults = 0
stale_after_seconds = 86400
# budget_bytes = 67108864
# submission_token = "submit.token"

[log]
url = "https://log.example/keys"
key = "log.vk"

[[witnesses]]
url = "https://w0.example/keys"
key = "w0.vk"

[[witnesses]]
url = "https://w1.example/keys"
key = "w1.vk"

[[witnesses]]
url = "https://w2.example/keys"
key = "w2.vk"
```

Obtain the raw 2,592-byte ML-DSA-87 verification keys and the PEM TLS trust
roots through a trusted channel. Use HTTPS base URLs without a trailing
slash. The database binds each key to its URL and records the witness
policy. Changing those pins requires a separate policy transition. The CLI
reads the public keys on every invocation. It loads TLS roots separately
at initialization and for network operations.

The example requires two of three witnesses and assumes zero compromised
witnesses. `faults` defaults to zero. For an explicitly unwitnessed
deployment, omit the witness tables and set `threshold = 0`. A successful
sync then warns about disabled witnessing and reports `no-witnesses`.

For an [invitation-only log](../server/README.md#optional-submission-authentication),
set `submission_token` to the path of the private token file. The CLI
reads the file only when submitting an event. If the log returns HTTP 401
for a publication, correct the file, sync and retry the pending publication.
Use `revoke submit --without-token FILE` to submit an active identity's
certificate even after losing access to the token.

## Comparing witness policies

Before changing witness keys or thresholds, collect every profile that
may still be in use, including those of offline clients. Compare the
current profile with proposed and historical profiles in one invocation.

```sh
actual-trash --config current.toml check-policy --shared-faults 1 proposed.toml old.toml
```

Supply a bound on the number of shared witnesses that could be compromised
or lose their durable state across the transition. The same bound applies
to every pair in this invocation. All profiles must pin the same log key.
Profile 0 is the selected configuration. The remaining profiles are
numbered from 1 in argument order.

The command compares every pair of profiles. It reports the minimum number
of shared keys between two signing quorums and between each profile's
minimum fresh response set and the other's signing quorum. All three
minima must exceed the bound. An incompatible pair or an unwitnessed
policy gives exit code 3. Invalid pins or configuration give exit code 2.
The command only reads profiles and public keys. It leaves stores and
pins unchanged. It cannot establish that witnesses actually retained
their signing records. See [KEYS.md §10.2](../KEYS.md#102-checkpoint-cadence-cdn-caching-and-witness-cross-check-retries).

## Operation and recovery

- `init` creates a new store. `status` reports local log size, freshness,
  last verified sync time in Unix seconds, staleness and identity state.
  `sync --budget N` overrides the optional per-invocation download budget.
  If updates are deferred, repeat with a sufficient budget. Check for
  `freshness=verified` and the expected confirmations.
- `identity generate` prints the new ID. `identity import [FILE]` takes
  exactly 32 raw signing seed bytes. Restoring a signing seed alone leaves
  past decryption keys and audit records unrecovered. `identity list`
  shows registration, pending publications, retention and alerts.
- `contact add NAME ID` pins an ID verified out of band. `contact list`
  shows recipient readiness. `contact remove NAME ID` requires an exact
  match. A name cannot silently change identities.
- `publish ID` registers a new identity with a fresh encryption key.
  `--signing-only` omits that key. `rotate ID` enables or rotates encryption
  and `retire ID` returns to signing only. Each saves the signed event
  and any new key before submission. Admission and queueing both require
  a later `sync` to confirm the exact event.
- After an interrupted submission, run `sync` and inspect `status`.
  `retry ID` resends the saved bytes. If a competing event was logged,
  inspect `alerts` and the latest state before using `--replace-pending`
  on `publish`, `rotate` or `retire`. Replacement keeps the old authorization
  and applies the retired key limit to its decryption key.
- A rate-limited submission exits with code 4 and reports HTTP 429 and
  the server's `Retry-After` value when provided. Wait for that interval,
  sync, then use `retry ID` if still pending. Resubmit a revocation with
  `revoke submit FILE`. The CLI never schedules automatic submission retries.
- `alerts` lists unexpected publications, key mismatches and revocations.
  Investigate each event before using `review ID INDEX` to acknowledge
  its exact log index. Unreviewed events and key mismatches block signing
  and encryption. Review alone cannot repair a missing key.
- `retention ID [COUNT]` reads or sets the retired key limit (default 2).
  Lowering the limit prunes immediately. `prune ID` discards all retired
  keys without changing the limit. Delayed messages may become unreadable.
- `revoke export ID -o FILE` writes a permanent revocation certificate.
  Protect it offline. Anyone holding it can submit it. `revoke import FILE`
  applies it to this store immediately. `revoke submit FILE` sends it to
  the log independently. Preserve the exact text with no trailing newline.

## Backing up publication authorizations

Keep a trusted offline copy of each identity's authorization history
alongside its revocation certificate. Update the backup after each new
publication attempt, including failed submissions. Use a new output name
each time. The backup includes pending and superseded publication hashes.
It contains no private keys.

```sh
actual-trash identity export-authorizations "$id" -o alice.auth
```

For recovery, initialize a **new** profile pinned to the same log. Import
the signing seed and its matching trusted backup before the first sync.

```sh
actual-trash init
id=$(actual-trash identity import alice.seed)
actual-trash identity import-authorizations "$id" alice.auth
actual-trash sync
actual-trash alerts
```

**Only import backups from your own trusted storage.** The checksum
detects accidental corruption. Anyone who can replace the file can add
hashes that suppress alerts for unexpected publications. Imports merge
the exact hashes atomically and stop once the client has ingested any
events. A stale backup can leave legitimate events needing review.
Restoring the history cannot recover decryption keys, pending submissions
or prior review decisions. Investigate mismatches before using a recovered
identity. See [KEYS.md §10.4](../KEYS.md#104-hardware-key-recovery-and-archival-verification).

## Message I/O

Input defaults to stdin and binary output to stdout. Use `-` explicitly
for a pipe. A detached signature and its file cannot both use stdin.
Binary and sensitive output requires a pipe, redirection or `-o FILE`.
Named outputs use a temporary file in the destination directory and
never replace an existing path. Check the exit status before using
streamed ciphertext or signatures.

`authenticate` prints the authenticated payload length. `verify` accepts
flat and indexed signatures, checks pinned contacts and local identities,
and prints the verified length. Use `--signer ID` to require a specific
identity or `-o FILE` to copy verified bytes. `decrypt` and indexed `verify`
accept `--range OFFSET[:LENGTH]` in bytes, through EOF when length is
omitted. Ranges require seekable input files and default to stdout.
Only the requested range is authenticated by a range read. Decryption
and verified copies stage output until the entire request succeeds.

Keep stderr local. It carries signer and receiver details, freshness
warnings and error diagnostics. Interactive use permits unchecked senders
with a warning. `--automated` withholds unchecked input and returns a
generic message rejection. It does not conceal timing or local I/O errors.

Exit codes are 0 for success, 1 for local I/O or store errors, 2 for
usage or configuration errors, 3 for rejected operations, and 4 for
network failures or incomplete sync.

## Recipes

For an interactive [local QA session](../qa/README.md), run `qa/run.py`
from the workspace root, then `qa/at.py demo` in another terminal.
The launcher provisions Alice and Bob and preserves state across restarts.

For a self-contained run, execute `python3 -B cli/tests/live.py` from the
workspace root. It builds the binaries, starts a temporary HTTPS log and
three witnesses on loopback, and tests recovery after a restart. It creates
fresh protocol keys and uses public test credentials for TLS only.
The [deployment guide](../server/DEPLOYMENT.md) uses your own TLS credentials.
Keep user signing seeds separate from the pinned log and witness keys.
The client refuses to import those operator keys as user identities.

For a running deployment, prepare `alice.toml` and `bob.toml` with the
same pins and different database paths. Run in a private directory.

```sh
alice() { actual-trash --config alice.toml "$@"; }
bob() { actual-trash --config bob.toml "$@"; }

alice init
bob init
alice_id=$(alice identity generate)
bob_id=$(bob identity generate)
alice revoke export "$alice_id" -o alice.revoke
bob revoke export "$bob_id" -o bob.revoke
alice contact add Bob "$bob_id"
bob contact add Alice "$alice_id"
alice publish "$alice_id" --signing-only
bob publish "$bob_id"
alice sync
bob sync
```

Repeat sync as needed until both publications are confirmed and Bob
is ready in `alice contact list`. The following commands work offline.

```sh
printf 'hello Bob\n' > note
alice encrypt --from "$alice_id" --to Bob note -o message
bob authenticate message
bob decrypt message -o received
cmp note received
alice sign --from "$alice_id" --indexed note -o note.sig
bob verify --signature note.sig --signer "$alice_id" note
bob verify --signature note.sig --range 6:3 note -o name
```

To rotate Bob's key, run `bob rotate "$bob_id"`. Sync both profiles until
Bob confirms the rotation and Alice sees the new checkpoint. The old
message will decrypt with a retired key under the default retention
policy. `bob retire "$bob_id"` followed by sync disables new encryption
to Bob. To permanently revoke Alice, use `alice revoke import alice.revoke`
and `alice revoke submit alice.revoke`, then sync both profiles.
