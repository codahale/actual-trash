# Actual Trash CLI

Build the standalone client with
`cargo build --locked --release -p actual-trash-cli --bin actual-trash`.
The examples assume `target/release` is on your PATH. The CLI uses the
[Keys client](../KEYS.md#8-local-state-and-messages-integration) and [Messages](../MESSAGES.md)
offline APIs. Only `sync`, `publish`, `rotate`, `retire`, `retry` and
`revoke submit` contact the [services](../server/README.md).

## Client storage

**Experimental plaintext storage.** The client store and its backups can
contain signing seeds, decryption seeds, contact names and signed events.
Use disposable keys and data. On Unix the client creates a private
directory with mode 0700 and files with mode 0600. On Windows provision
a private parent directory. Use local storage that honors flushes and
atomic replacement. Never link, rename or replace individual files.

The store keeps a `profile` and a separate `lock` file. The client checks
for intervening changes under the lock, writes a new profile to a temporary
file, flushes it, replaces the old profile and synchronizes the directory.
The profile holds the latest verified checkpoint and its Merkle frontier,
tracked contacts, owner audits, authorizations, keys and revocations.
It also records enough evidence to finish applying an interrupted
revocation or owner restriction offline.

Back up the entire directory with the client idle. Protect backups against
tampering and rollback. A valid older copy can silently lose revocations,
publication records and keys. After an uncertain write, stop users of the
store, check storage health and reopen with `status` before retrying.
Replacing a profile or pruning a key cannot erase prior copies or storage
blocks.

## Local profile

Create `actual-trash.toml` in the working directory or pass `--config PATH`.
Paths in this file resolve relative to it. Command arguments resolve
relative to the working directory. Give each profile a separate store.

```toml
store = "client.store"
ca = "roots.pem"
directories = ["https://directory.example", "https://mirror.example"]
witnesses = ["w0.vk", "w1.vk", "w2.vk"]
threshold = 2
faults = 0
stale_after_seconds = 86400
# submission_token = "submit.token"

[log]
url = "https://log.example/keys"
key = "log.vk"
```

Obtain the raw 2,592-byte ML-DSA-87 verification keys and PEM TLS trust
roots through a trusted channel. Pin the same fixed policy as the log,
witnesses and directories. The example needs two of three witnesses
and assumes zero faulty witnesses. A policy with four witnesses,
`threshold = 3` and `faults = 1` tolerates one faulty witness.
A quorum is mandatory even at genesis.
See [Keys §6.1](../KEYS.md#61-checkpoint-wire-format-and-verification).

Use one or more directory URLs. The store binds the log key and URL,
the directory URLs in order, the witness keys, threshold and fault bound.
Keep the public key files available even for offline commands. The client
needs no witness addresses. It submits events to the log and reads only
from the selected directory. It follows no redirects.

For HTTPS use base URLs without a trailing slash. The client races HTTP/3
over QUIC against HTTP/2 or HTTP/1.1 over TCP on the configured port. Both
handshakes verify the hostname with the supplied roots. Only the winning
connection carries the request. UDP can be blocked without preventing TCP
access. There is no early data or automatic replay after dispatch.

For a [trusted development cluster](../qa/README.md), use explicit
`http://` URLs and omit `ca` if every endpoint is plaintext. Clients use
HTTP/2 with prior knowledge on these URLs. Plaintext exposes credentials
and lookups to network observers. The client never falls back from HTTPS
to HTTP.

For an [invitation-only log](../server/README.md#optional-submission-authentication),
set `submission_token` to the path of the private token file. Only the log
receives the credential. After HTTP 401, check the file, sync and retry
the exact publication. Use `revoke submit ID --without-token FILE` to submit
a revocation without reading the token.

## Identities and contacts

Run `init` once to create a new store. `identity generate` creates a software
signing key and prints its ID. Save a [revocation certificate](#revocation)
before publishing. For device keys, see [Hardware signing](#hardware-signing).
`identity import [FILE]` reads exactly 32 raw signing seed bytes and starts
[owner recovery](#backing-up-publication-authorizations) for a newly imported
identity. `identity list` shows local identities without contacting a device.

Authenticate each ID out of band. It consists of 128 lowercase hexadecimal
characters. `contact add NAME ID` pins it under a private nickname.
All names for one ID share a contact record. Use `contact list` to check
recipient readiness and `contact remove NAME ID` to remove an exact binding.
Adding a name alone supplies no key or verified observation.

## Synchronization

`sync` uses the first directory in the profile. To switch to the second,
run `sync --directory 1`. Each invocation starts with a fresh checkpoint
request to the selected directory. A lagging directory cannot roll back
the local pin. No read falls back to the log.

| Command | Requested work |
|---|---|
| `sync` | Refresh all contacts and audit every local identity. |
| `sync --contacts` | Refresh contacts without fetching owner histories. |
| `sync --contact ID` | Refresh the bucket containing a tracked contact. |
| `sync --owner ID` | Refresh the bucket and audit this local identity. |

Each bucket refresh updates all tracked contacts in that bucket together.
Requests reveal fingerprint prefixes and bucket versions to the directory.
A changed owner history requires a separate request that reveals the full
ID and both history heads. Even a contact refresh can discover an
unaudited change to a local identity. Run `sync --owner ID` to check it.

The client pins the verified checkpoint before any bucket lookup. A failed
group proof, bucket read or audit triggers a warning. The client continues
independent lookups at the same checkpoint and exits with code 4. A local
write failure stops the refresh. The pin, successful bucket commits and
completed audits survive either failure. Verified revocations and evidence
of new owner history take effect even on an interrupted refresh.

Use `status` to inspect local state. The first `size` is the pinned log
size. Each contact and owner has its own coverage size, `freshness`,
last verified observation in Unix seconds and `stale` flag.

For `verified`, a quorum must have signed within the five minutes preceding
that commit. Future signatures do not count. A `stale-checkpoint` or
`clock-error` result causes `sync` to exit with code 4. Valid updates
still commit, but the last verified observation stays unchanged.
Check the system clock and retry. Offline age uses the signed observation
and `stale_after_seconds`, independently of the five-minute window.

### Recovering the checkpoint

Use `export-pin --output FILE` to save the latest pinned checkpoint in
trusted storage. If that pin is lost or damaged, use `restore-pin FILE`
with a trusted copy of the latest checkpoint, then run `sync`. The client
verifies the certificate and reconstructs a missing frontier from the
directory. Restoring the pin grants no fresh observations.

If the latest pin is irretrievable, `reset-pin --accept-loss` explicitly
allows a replacement on the next sync. **Continuity with the lost
checkpoint cannot be verified.** The client keeps the configured pins,
contact and owner records, outstanding restrictions and revocations.
It checks the replacement against surviving checkpoints and known sizes.
This command cannot repair loss of the whole profile.

## Publishing and retrying

- `publish ID` registers an encryption key. Use `publish ID --signing-only`
  to register without one.
- `rotate ID` enables encryption or changes the key. `retire ID` returns
  the identity to signing only.
- Each command saves the exact signed event, its authorization hash and
  any new receiver key before submitting. Back up the authorizations
  after every attempt, including a failed submission.

An `admitted` response means the log durably accepted those bytes. Save
the 128 hexadecimal characters after `hash=`. Run `sync --owner ID`,
then `publication ID HASH` to check that particular signed event.

| Field | Meaning when true |
|---|---|
| `authorized` | The client has the original authorization hash. |
| `included` | A completed owner audit found this exact publication. |
| `effective` | At least one occurrence changed the binding. |
| `current` | The last completed audit names it as the active publication, including a retirement. |
| `confirmed` | It was current at a verified owner audit and no revocation or owner restriction applies. |

Inclusion and effectiveness survive supersession and revocation. A false
flag does not prove that an event will stay absent. Several authorized
publications can name the same predecessor. Only one can take effect.

After a timeout or interruption, sync and inspect `status`. Use
`retry ID HASH` for an eligible saved event. This rechecks the predecessor
and any required receiver key, then sends the same bytes. Signing again
can produce a competing publication. If another event won, construct any
further change from the newly audited state. An HTTP 429 indicates rate
limiting. Wait before retrying. The CLI never schedules submission retries.

`alerts` reports problems that need attention. An incomplete audit,
pending recovery or unresolved publication blocks encryption, detached
signing, new publications and retries under that identity. Owner audits,
revocation, decryption and verification remain available subject to the
usual sender checks. See [owner recovery](#backing-up-publication-authorizations)
for unexpected publications.

### Receiver keys

`receiver-keys ID` lists each decryption key's role and full public key
hash. Use `retention ID [COUNT]` to read or set the retired key limit
(default 2). Lowering the limit prunes immediately. `prune ID` removes all
retired keys without changing the limit. A key stays available while its
publication can still become current. Pruning may make delayed messages
unreadable.

On suspected receiver key compromise, `discard-key ID HASH` removes that
key from local use and cancels matching retries. Use the **public key
hash** from `receiver-keys` here. The authorization history remains intact.
Already released bytes can still take effect. If the key is or becomes
current, rotate or retire it promptly against the audited state.
Discarding a key does not revoke the identity.

### Revocation

`revoke export ID -o FILE` saves the first certificate retained for this
identity or creates a new one if none is on file. Preparing one does not
activate it. Protect the file offline. Anyone with a copy can submit it.
Preserve the exact text without a trailing newline.

`revoke import FILE` applies the certificate locally, even for an untracked
ID. `revoke submit ID [FILE]` checks that the certificate matches the
intended ID before applying it locally and sending it to the log.
Supply the ID independently, even when submitting for someone else.
Omit the file to read the certificate from stdin.
A failed submission cannot undo local revocation.

The client retains each distinct certificate you import or submit.
`revoke list ID` prints their full event hashes, one per line. Use
`revoke export ID --hash HASH -o FILE` to export a specific certificate.
Retry with the same file or use `revoke submit ID --hash HASH` to send
the exact retained bytes. Both commands reject a hash that is missing
or belongs to another identity.

Look for `revoked in log` during sync of the contact or owner.
Even a stale audit can establish this terminal state. If the log first
recorded another certificate for the same identity, that result cannot
tell you whether your submission was included.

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
Attaching a token as a new owner starts recovery, even in a store that
has already synchronized. Restore the original authorization hashes and
run `sync --owner ID` before using the identity to sign or publish.

The CLI checks slot metadata for on-device generation, ML-DSA-87 and
both PIN and touch policies set to `always`. It verifies possession with
a fresh challenge. It relies on the connected device for the metadata
and does not validate a manufacturer attestation chain.

### Using and recovering a hardware identity

Use `--features secure-enclave,yubikey` to include both providers on macOS.
Select an identity as usual with `--from ID` for `sign` and `encrypt`, or
by ID for `publish`, `rotate`, `retire` and `revoke export`. A missing or
mismatched device prevents new signatures. There is no software fallback.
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

**Only import backups from your own trusted storage.** The checksum
detects accidental corruption. Anyone who can replace the file can add
hashes that suppress alerts for unexpected publications. Imports merge
the original authorizations for this log and identity. An import alone
cannot resolve an unknown occurrence.

For software recovery in a new store, configure the same log and witness
policy. This example assumes you originally imported `alice.seed` and
kept the seed, authorizations and latest pinned checkpoint. For keys
created with `identity generate`, back up the store itself. The CLI has
no seed export command. For YubiKey recovery, replace the seed import
with `identity attach yubikey` using the original serial and slot.

```sh
actual-trash init
id=$(actual-trash identity import alice.seed)
actual-trash restore-pin alice.checkpoint
actual-trash identity import-authorizations "$id" alice.auth
actual-trash sync --owner "$id"
actual-trash alerts
```

In an existing store, if the completed audit or publication records were
lost, first run `identity recover ID`. This starts replay at the beginning
of that owner's history while preserving the global pin, revocations and
surviving publication records. Merge trusted authorization backups with
`identity import-authorizations ID FILE` and run `sync --owner ID`.

A stale audit can reconstruct history, including ineffective publications.
Only a verified owner audit can resolve occurrences whose exact hashes
have been restored and complete recovery. An owner without authorization
records can finish recovery only if the history contains no publications.
There is no manual dismissal. If a publication is unknown despite intact
records or you cannot recover its original authorization, **treat the
signing key as compromised and revoke the identity immediately**.

Neither replay nor the authorization backup recovers lost decryption keys
or the signed bytes for a missing retry. If the current public key has no
matching private key, the owner cannot decrypt new messages sent to it.
Rotate or retire it as soon as the owner audit permits. See
[Keys §10.4](../KEYS.md#104-hardware-key-recovery-and-archival-verification).

## Message I/O

All message and signature operations run offline. Each takes one local
snapshot and clock sample at the start. A later sync or revocation
affects the next operation. The CLI warns when an observation is stale
or the last refresh committed without a fresh quorum. A key may have
changed or been revoked since the client last checked it.

- `encrypt --from ID --to NAME` requires a completed owner audit with a
  verified observation for the sender and a ready key for each recipient.
  Repeat `--to` for multiple contacts. Use `--self` to include the sender.
  Every local recipient, even one selected by nickname, needs an eligible
  owner audit and the private key matching its audited encryption key.
  A single ineligible recipient prevents encryption.
- `sign --from ID` can use a newly generated signing-only identity offline
  before its first owner audit, with a warning. Once you authorize an
  encryption publication, you must complete an owner audit before signing,
  even if submission failed or you deleted the receiver key.
- `authenticate` and `decrypt` consider known contacts and local identities
  by default. Repeat `--sender ID` to supply an exact set, including an ID
  you verified separately. `--no-senders` selects an empty set and rejects
  every message. The receiver tries retained keys, including pending and
  retired keys. Revoking a recipient leaves those keys usable to decrypt
  messages from acceptable senders.
- A revoked sender or signer causes rejection. Local interactive use
  permits an authenticated sender without verified coverage with an
  explicit warning. `--automated` rejects unchecked senders and hides
  message rejection details. Keep stderr local. It can reveal identities,
  receiver key use, freshness and I/O errors. Timing can still reveal
  recipient membership.

Input defaults to stdin and binary output to stdout. Use `-` explicitly
for a pipe. A detached signature and its file cannot both use stdin.
Binary and sensitive output requires a pipe, redirection or `-o FILE`.
Named outputs use a temporary file in the destination directory and
never replace an existing path. Use a trusted temporary directory with
space for staged plaintext. Check the exit status before using streamed
ciphertext or signatures.

`authenticate` prints the authenticated payload length. `verify` accepts
flat and indexed signatures, checks pinned contacts and local identities,
and prints the verified length. Use `--signer ID` to require a specific
identity or `-o FILE` to copy verified bytes. `decrypt` and indexed `verify`
accept `--range OFFSET[:LENGTH]` in bytes, through EOF when length is
omitted. Ranges require seekable input files and default to stdout.
Only the requested range is authenticated by a range read. Decryption
and verified copies stage output until the entire request succeeds.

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
workspace root. It uses disposable loopback services and tests recovery
after a restart. The [deployment guide](../server/DEPLOYMENT.md) uses
your own TLS credentials. Keep user signing seeds separate from the
pinned log and witness keys. The client refuses to import those operator
keys as user identities.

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
alice identity export-authorizations "$alice_id" -o alice.auth
bob publish "$bob_id"
bob identity export-authorizations "$bob_id" -o bob.auth
alice sync
bob sync
```

The log needs a quorum and the directory needs time to replicate.
Repeat sync as needed until each owner has confirmed its publication,
Bob is ready in `alice contact list` and Bob has a verified observation
for Alice. Save the pinned checkpoints. The following commands work
offline.

```sh
alice export-pin -o alice.checkpoint
bob export-pin -o bob.checkpoint
printf 'hello Bob\n' > note
alice encrypt --from "$alice_id" --to Bob note -o message
bob authenticate --sender "$alice_id" message
bob decrypt message -o received
cmp note received
alice sign --from "$alice_id" --indexed note -o note.sig
bob verify --signature note.sig --signer "$alice_id" note
bob verify --signature note.sig --range 6:3 note -o name
```

To rotate Bob's key, run `bob rotate "$bob_id"` and save a new authorization
backup. Sync both profiles until Bob confirms the rotation and Alice
refreshes Bob's contact at that checkpoint or later. The old message
will decrypt with a retired key under the default retention policy.
`bob retire "$bob_id"` followed by publication and refresh disables new
encryption to Bob. To permanently revoke Alice, use
`alice revoke submit "$alice_id" alice.revoke`, then sync both profiles.
