# Actual Trash CLI

Build the standalone client with
`cargo build --locked --release -p actual-trash-cli --bin actual-trash`.
The examples assume `target/release` is on your PATH. The CLI uses the
[Keys client](../KEYS.md#8-local-state-and-messages-integration) and [Messages](../MESSAGES.md)
offline APIs. Only `sync`, `publish`, `rotate`, `retire`, `retry` and
`revoke submit` contact the [services](../server/README.md).

## Client storage

**Experimental plaintext storage.** A client store is a private directory.
Its profiles and backups can contain signing seeds, decryption seeds and
contact names. On Unix the directory is created with mode 0700 and files
with mode 0600. On Windows provision a private parent directory. Use local
storage that honors flushes. Never link, rename or replace individual files.

The store has four permanent files. Each commit writes a complete profile
to the empty one of `profile.0` and `profile.1`, synchronizes it, then
truncates and synchronizes the old profile. Readers and writers lock
`profile.0`, even when it is empty. The profile selects one of `view.0`
and `view.1` by generation, length and digest. A sync that advances the
log first writes and synchronizes the inactive view. Local changes reuse
the committed view. The view holds the reduced identity map and Merkle
frontier, followed by a disposable partial tile cache.

Back up all four files together with the client idle. A complete newer
profile may survive an interrupted update. On restart, the client checks
the selected profile and its view before clearing the other profile.
A missing file, incompatible format or damaged committed view prevents
opening the store. After a storage error, stop all users of the store,
establish storage health, then reopen and inspect pending publications
before retrying. Never combine files from different backups. Restoring
an older backup can silently undo revocations or alerts. Truncation and
key pruning cannot securely erase prior copies or storage blocks.

## Local profile

Create `actual-trash.toml` in the working directory or pass
`--config PATH`. Paths inside the profile resolve relative to that file.
Command arguments resolve relative to the working directory. Use a
separate store for each profile.

```toml
store = "client.store"
ca = "roots.pem"
threshold = 2
faults = 0
stale_after_seconds = 86400
witnesses = ["w0.vk", "w1.vk", "w2.vk"]
# budget_bytes = 67108864
# submission_token = "submit.token"

[log]
url = "https://log.example/keys"
key = "log.vk"
```

Obtain the raw 2,592-byte ML-DSA-87 verification keys and the PEM TLS trust
roots through a trusted channel. Use HTTPS base URLs without a trailing
slash. The store binds the log key and URL, witness keys and threshold
policy. Only the log needs witness addresses. Changing those pins requires a
separate policy transition. The CLI reads the public keys on every invocation.
It loads TLS roots separately at initialization and for network operations.

For HTTPS the client races HTTP/3 over QUIC against HTTP/2 or HTTP/1.1
over TCP on the configured port. Both handshakes verify the configured
hostname with the supplied roots. Only the winning connection carries
the request. UDP can be blocked without preventing TCP access. There is
no early data or automatic replay after dispatch.

For a [trusted development cluster](../qa/README.md), use explicit
`http://` URLs and omit `ca` if every endpoint is plaintext. Clients use
HTTP/2 with prior knowledge on these URLs. Plaintext exposes bearer
tokens and traffic to network observers. The client never
falls back from HTTPS to HTTP.

The example requires two of three witnesses and assumes zero compromised
witnesses. `faults` defaults to zero. For an explicitly unwitnessed
deployment, omit the witness list and set `threshold = 0`. A successful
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
or lose their durable state across the transition. For freshness, include
witnesses whose clocks could exceed the assumed error bound when signing.
A shared time source can affect several witnesses at once. The same bound
applies to every pair in this invocation. All profiles must pin the same log key.
Profile 0 is the selected configuration. The remaining profiles are
numbered from 1 in argument order.

The command compares every pair of profiles. It reports the minimum number
of shared keys between two signing quorums. That minimum must exceed the
bound. An incompatible pair or an unwitnessed policy gives exit code 3.
Invalid pins or configuration give exit code 2.
The command only reads profiles and public keys. It leaves stores and
pins unchanged. It cannot establish that witnesses actually retained
their signing records. See [KEYS.md §10.2](../KEYS.md#102-checkpoint-publication-clocks-and-witness-operations).

## Operation and recovery

- `init` creates a new store. `status` reports local log size, freshness,
  last verified quorum observation in Unix seconds, staleness and identity state.
  `sync --budget N` overrides the optional per-invocation download budget.
  If updates are deferred, repeat with a sufficient budget.
- `sync` checks the log's checkpoint and event tiles. Check for
  `freshness=verified` and the expected confirmations. A quorum must have
  signed within five minutes of commit. Future signatures do not count.
  A sync that reports `stale-checkpoint` or `clock-error` exits with code 4.
  It still commits valid updates, including revocations, and preserves the
  previous observation time. Offline staleness uses `stale_after_seconds`
  independently. Check the system clock if it
  regresses or the observed age looks wrong.
- `identity generate` creates a software key and prints the new ID.
  For device keys, see [Hardware signing](#hardware-signing).
  `identity import [FILE]` takes exactly 32 raw signing seed bytes.
  Restoring a signing seed alone leaves
  past decryption keys and audit records unrecovered. `identity list`
  shows the signing provider, registration, pending publications,
  retention and alerts without contacting any device.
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
- `receiver-keys ID` lists the role and full public key hash of each local
  decryption key. For suspected compromise, `discard-key ID HASH` immediately
  removes that key from future local use and cancels any matching pending
  retry. Messages to it may become unreadable. An earlier submission can
  still appear in the log. Sync and rotate or retire the compromised key
  promptly. Discarding a key does not change the log or revoke the identity.
- `revoke export ID -o FILE` writes a permanent revocation certificate.
  Protect it offline. Anyone holding it can submit it. `revoke import FILE`
  applies it to this store immediately. `revoke submit FILE` sends it to
  the log independently. Preserve the exact text with no trailing newline.

## Hardware signing

Hardware support is experimental and opt-in. It covers participant
ML-DSA-87 signatures. All ML-KEM-1024 decryption keys remain in software,
including those belonging to a hardware signing identity. The CLI rejects
incompatible store formats.

Both providers sign the protocol message with its exact FIPS 204 context.
The client verifies the result against the enrolled public key before
accepting it. [Messages §3.1](../MESSAGES.md) and [Keys](../KEYS.md)
require 32 fresh bytes of hedging randomness for every signature.
The device APIs control this randomness. Verification and repeated
signing tests cannot establish its source or freshness. Treat both
providers as unqualified for that requirement pending vendor evidence.

### Secure Enclave

Use an unlocked Mac with a Secure Enclave, macOS 26 or newer, and
Xcode or Command Line Tools with the corresponding Swift SDK.
After initializing the profile, run

```sh
cargo build --locked --release -p actual-trash-cli --features secure-enclave
id=$(actual-trash identity generate secure-enclave)
actual-trash revoke export "$id" -o mac.revoke
```

The client store generates the key with user presence required for each
private operation, including the enrollment challenge. Its public API
does not accept externally generated Secure Enclave keys. The store
contains the public key and an
opaque [CryptoKit key representation](https://developer.apple.com/documentation/cryptokit/secureenclave/mldsa87/privatekey).
Protect that representation and back up the store. Restore only trusted
backups. CryptoKit's ML-DSA API exposes no way to inspect the original
access policy when reopening a key. Recovery requires
the original Secure Enclave and its usable device-bound data. A new Mac
cannot recover the identity from a store copy.

The [vendored CryptoKit binding](../vendor/cryptokit-rs/LOCAL.md) supplies
the operation description to the macOS authentication dialog. The CLI
also prints it when stderr is a terminal. Check the operation and the first
12 hex digits of the signing ID. The CLI quotes filenames and contact
nicknames. Shortened filenames retain the final extension when it fits.
Shortened nicknames are followed by the first 12 hex digits of the
recipient ID. Encryption lists up to two distinct recipients and otherwise
shows a count. These labels are local hints. They cannot
authenticate the file contents or the recipients.

Canceling the dialog exits 1 with `Secure Enclave authentication canceled`.
The CLI distinguishes interruptions and failed authentication when macOS
identifies the cause. An unclassified signing failure reports
`Secure Enclave signing did not complete`. The CLI never retries automatically.

### YubiKey

Use a USB YubiKey with PIV enabled, firmware 6 or later and ML-DSA-87
support. This provider uses the beta [Yubico SDK](https://developers.yubico.com/yubikey-manager/Release_Notes.html)
and has been tested with simulated PIV responses. Physical validation
is pending. Linux builds need PC/SC development headers
(`libpcsclite-dev` on Debian or Ubuntu) and a running PC/SC service
for device access. Close other programs holding the card.

```sh
cargo build --locked --release -p actual-trash-cli --features yubikey
id=$(actual-trash identity generate yubikey --serial 12345678 --slot 9c)
actual-trash revoke export "$id" -o token.revoke
```

Replace the serial with the device's decimal serial. The slot defaults
to `9c`. Generation requires an empty slot and prompts on the controlling
terminal for the hexadecimal PIV management key. Each signature requires
the PIV PIN and a touch. The CLI checks the [PIN length](https://docs.yubico.com/software/yubikey/tools/authenticator/auth-guide/piv-certificates.html)
locally (6–8 Unicode code points, at most 8 UTF-8 bytes). It makes one
PIN attempt and reports the remaining count returned by the token on
failure. A wrong PIN can consume a device retry. The CLI never resets
a token or overwrites a key.

To use a key already generated on the token, including after generation
succeeded but local enrollment failed, run

```sh
id=$(actual-trash identity attach yubikey --serial 12345678 --slot 9c)
```

Check the ID against your trusted record when recovering an identity.
Import seeds and attach existing tokens before the first log event is
ingested. After that point the store can only attach keys for owners
already tracked during replay. You can still generate new identities.
If token generation succeeded but enrollment failed in a synced profile,
attach the key in a fresh profile and replay the log there.
The CLI checks slot metadata for on-device generation, ML-DSA-87 and
both PIN and touch policies set to `always`. It verifies possession with
a fresh challenge. It relies on the connected device for the metadata
and does not validate a manufacturer attestation chain.

### Using and recovering a hardware identity

Use `--features secure-enclave,yubikey` to include both providers on macOS.
Select an identity as usual with `--from ID` for `sign` and `encrypt`, or
by ID for `publish`, `rotate`, `retire` and `revoke export`. A missing or
mismatched device fails the operation. There is no software fallback.
`encrypt` with either device stages ciphertext in a temporary file until
the signature succeeds, including when writing to stdout. Allow enough
disk space for the entire ciphertext. Canceling leaves stdout empty.
Software encryption continues to stream to stdout.
`--automated` rejects device enrollment and signing before any prompt.
Verification, authentication, decryption, sync, retry and submission of
an existing revocation certificate work without either provider.

Keep the offline revocation certificate safe from anyone who could
submit it. Back up the authorization history after each publication
attempt. If the key is lost permanently, use the certificate to revoke
the old identity and distribute a new ID through a trusted channel.

## Backing up publication authorizations

Keep a trusted offline copy of each identity's authorization history
alongside its revocation certificate. Update the backup after each new
publication attempt, including failed submissions. Use a new output name
each time. The backup includes pending and superseded publication hashes.
It contains no private keys.

```sh
actual-trash identity export-authorizations "$id" -o alice.auth
```

For software recovery, initialize a **new** profile pinned to the same
log. Import the signing seed and its matching trusted backup before the
first sync. For YubiKey recovery, replace the seed import below with
`identity attach yubikey` using the original serial and slot.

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

## Testing hardware providers

Unit, property and fuzz tests use simulated signers and disposable store
records. They require no hardware or unlocked session. Run
`cargo test --locked -p actual-trash-cli --features yubikey` to exercise
the PIV protocol with simulated USB cards.

Run [Secure Enclave QA](../qa/SECURE-ENCLAVE.md) manually on an unlocked Mac.
For physical YubiKey QA, use a disposable profile and an empty test slot.
Generate an identity, export its certificate, sign a file, then unplug and
reconnect the device. Attaching the same slot must return the same ID.
Cancel a second signing attempt and check that no output file appears.
Verify the first signature in a separate process without the provider.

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
same pins and different store paths. Run in a private directory.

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
