# Log and witness services

These experimental services implement [KEYS.md §§6–7](../KEYS.md#7-network-protocol).
Build both with `cargo build --release -p actual-trash-server --bins`.
The examples assume `target/release` is on your PATH. Follow the
[deployment guide](DEPLOYMENT.md) to start with an empty directory.
See the [client CLI guide](../cli/README.md) for client profiles and a
local exercise with one log and three witnesses.

Initialization and serving take a raw 32-byte ML-DSA-87 signing seed. Peers are pinned
by raw 2,592-byte ML-DSA-87 verifying keys. Protect the seed files and the
separate PEM TLS private keys with operating system access controls.
Use a different signer for each role. `actual-trash-keygen generate log.seed`
creates a plaintext seed and `actual-trash-keygen public log.seed log.vk`
exports its public key. Both print the same 128-digit hexadecimal fingerprint
as `actual-trash-keygen fingerprint log.vk`. Every output path must be new.
Supply the optional `--signing-vk` to either service to check its own signer
against a trusted copy of the public key before initialization or startup.

## Witness

Provision a new witness and log pair exactly once. Use a separate state
file per log and an existing, private checkpoint directory per witness.
Keep that directory on durable storage independent of primary backups.
Never initialize a previously used pair to replace missing or damaged state.

```sh
actual-trash-witness --signing-seed w0.seed --checkpoint-dir /records/w0 \
  --log log.vk=/state/log.db init

actual-trash-witness --signing-seed w0.seed --checkpoint-dir /records/w0 \
  --log log.vk=/state/log.db serve --listen 0.0.0.0:8443 \
  --tls-cert w0-chain.pem --tls-key w0-key.pem
```

Repeat `--log KEY_FILE=STATE` at serve time to witness additional provisioned
logs. Each log must have a distinct public key. The witness serves only
`POST /cosign`. Clients pin its verification key and receive timestamped
cosignatures from the log. Protect and monitor the witness clock. If time
is unavailable or earlier than the previous signing time for that log, the
witness returns HTTP 503. See [KEYS.md §6.2](../KEYS.md#62-validating-witness-procedure).

### Witness storage

Each pair uses two fixed-size files. The primary file at the configured
`--log` path has two 16 KiB slots containing the latest checkpoint body,
its log signature when present, and the last complete signed response.
The independent file at `--checkpoint-dir/<log-id>` has two 4 KiB slots
containing the checkpoint body and the corresponding primary slot digest.
Both files bind the log and witness keys. Each has an adjacent empty
`.lock` file for exclusive ownership. Use canonical paths in trusted local
directories without hard links. Leave the files and locks in place while
serving. Use only one writer for each pair.

Slots alternate by generation. Each slot has a SHA-512 checksum. An advance
writes and synchronizes the primary slot, then writes and synchronizes its
independent record before signing. Saving the signed response repeats that
sequence with the next generation at the same tree size. A retry of the same
body within 60 seconds returns the exact committed reply. At 60 seconds
or later the witness durably records a new timestamp and signature. A larger
consistent body can be signed immediately.

Use storage that honors flushes and protects the other slot during an
interrupted overwrite. Initialization synchronizes the files and parent
directories. Normal commits neither resize nor rename the files. Checksums
detect damage but cannot authenticate backups.

Stop the writer before copying the primary file. Preserve the independent
record separately and keep it current. The locks contain no backup state.

## Log

The example uses two signatures from three witnesses, tolerating zero
compromised witnesses. The journal header binds the log key and witness
policy. The `--db` argument names this journal. Clients use
[four-file stores](../cli/README.md#client-storage).

Use the same configuration on restart. Before planning a change, run
[`actual-trash check-policy`](../cli/README.md#comparing-witness-policies)
against all client profiles that may coexist. The witness URLs are HTTPS base
URLs without a trailing slash, query or fragment. Supply the PEM trust
anchors that authenticate their TLS certificates.

```sh
actual-trash-log --db log.db --signing-seed log.seed --threshold 2 \
  --witness w0.vk=https://w0.example:8443 \
  --witness w1.vk=https://w1.example:8443 \
  --witness w2.vk=https://w2.example:8443 init

actual-trash-log --db log.db --signing-seed log.seed --threshold 2 \
  --witness w0.vk=https://w0.example:8443 \
  --witness w1.vk=https://w1.example:8443 \
  --witness w2.vk=https://w2.example:8443 serve --listen 0.0.0.0:8443 \
  --tls-cert log-chain.pem --tls-key log-key.pem --ca roots.pem
```

Both roles accept an optional `--base-path /keys` after `serve`. They use
TLS 1.3 with the AWS-LC provider. HTTPS binds TCP for HTTP/2 and HTTP/1.1
and UDP on the same address and port for HTTP/3. Both binds must succeed
before startup reports readiness. With port zero, the server selects one
port for both transports. Allow inbound UDP to make HTTP/3 reachable.
A reverse proxy can terminate each transport independently.

The log contacts witnesses directly and checks their hostnames. Publication
starts immediately. The log checks for growth every `--interval-seconds`
(default 60, range 1 to 60) and renews an idle checkpoint every minute.
Pending advances take priority and retry with backoff. A successful event
submission confirms durable admission. Clients confirm inclusion during sync.

A checkpoint holds at most 256 witness entries. With more configured witnesses,
the log keeps the 256 newest verified timestamps it receives for that body.
A witness with a clock ahead of the client can displace a usable signature
and leave the client short of a fresh quorum.

Clients reuse their log connection. The publisher can reuse a witness connection
when retrying with a consistency proof. Transport errors never trigger an
automatic replay. Both servers limit TCP and QUIC to 128 connections in
total, with up to 16 concurrent requests per HTTP/2 or HTTP/3 connection.
The handshake timeout is 10 seconds. Requests, idle connections and
shutdown draining each have a 30 second limit.

## Development without TLS

On either server, replace `--tls-cert` and `--tls-key` with `--plaintext`
for a trusted development network. The listener accepts HTTP/1.1 and
HTTP/2 with prior knowledge. Specify `http://` URLs for plaintext peers
at initialization and startup. Omit the log's `--ca` when all witnesses
use HTTP. Signatures and pin checks still apply, but the network can
expose bearer tokens and withhold fresh replies. See the
[local recipe](../qa/README.md) for a disposable deployment.

## Optional submission authentication

For a small invited group, generate a shared bearer token in a private
directory and distribute it separately to clients. For example, run
`(umask 077 && set -C && openssl rand -hex 32 > submit.token)`.
Supply `--submission-token submit.token` after `serve`. The file contains
64 lowercase hex digits with one optional final LF. The log reads it at
startup. Omit the option to keep ordinary submissions open.

Publish and unregistered Revoke require the token when enabled. Missing,
incorrect or duplicate credentials receive HTTP 401 before signature
verification and consume no durable allowance. A correctly framed Revoke
for an active identity can proceed without credentials, including for a
signing-only identity. Signature checks and peer throttling still apply.
Log reads and witness requests remain public.

The token grants group access. Anyone with a copy can use that access.
Keep it out of logs and command arguments. To rotate it, update clients
and restart the log with the replacement file.

## Log admission limits

The log accepts optional limits after `serve`. For example, add
`--window-seconds 3600 --max-publications 100 --max-per-identity 4 --max-per-ip 60`
to the log invocation above. Each omitted cap is disabled. All four options
take positive integers. The window defaults to 3,600 seconds and aligns to
Unix time independently of checkpoint publication.

| Submission | Durable limits | IP attempt limit |
| --- | --- | --- |
| Register, rotate, enable or retire encryption | Global and per identity | Ordinary |
| Revoke an unregistered identity | Global and per identity | Ordinary |
| Revoke an active identity, including signing only | Exempt | Separate emergency allowance |

The example permits 100 ordinary admissions per hour, at most four per
identity. Each client tailing this log downloads at most 886,500 bytes of
new ordinary entries per hour at the largest current event size, including
four framing bytes per entry. Allow additional bandwidth for active
revocations, checkpoints, tile overlap, retries and transport. Fixed
windows allow bursts on either side of a boundary. Size the identity cap
to leave room for emergency rotation after a routine update.

The log verifies the signature, rechecks the transition under the append
lock and commits the counters with the event. Rejected submissions consume
no durable quota. Use the same flags on every restart.
Limits are runtime settings. Changing them cannot retroactively
count events accepted while a limit was off. An open window keeps its
stored end across restarts and clock regression.

`--max-per-ip` counts attempts before signature verification, including
invalid signatures. It uses the socket peer and ignores forwarding headers.
Clients behind a NAT or reverse proxy share the same allowance. Each
allowance tracks up to 4,096 addresses in memory and evicts the oldest
entry when full. Restarting clears those counters. The log reserves lookup
and verification capacity for revocations during ordinary worker
saturation. An unregistered identity cannot use reserved verification.

An exhausted limit returns HTTP 429 with a `Retry-After` delay in seconds.
Busy workers return HTTP 503. The listener, TLS handshake capacity and
journal writer remain shared. Public deployments still need appropriate
network controls. See
[KEYS.md §10.1](../KEYS.md#101-log-admission-abuse-controls-and-priority-revocation-lane).

## Journal and backups

Run one writer in a private, trusted local directory. Prepare the directory
on durable storage before initialization. Use a single canonical path
without hard links. The adjacent `.lock` file is empty and coordinates
writer ownership. Leave both names in place while the log is open.
`init` creates a new journal exclusively. It never resets an existing file.

Each admission appends the framed event and its quota charge together.
The log appends a signed checkpoint before contacting witnesses and a
separate record for each reply accepted toward initial publication. The
reply that reaches quorum publishes the checkpoint. The writer synchronizes
each record before exposing the change or starting another append. Use
storage that honors flushes and protects previously written bytes during
interrupted appends.

Startup replays the entire history, including signatures. The log keeps the
identity map, event offsets and lengths, and hash tiles in memory. Event
bodies stay on disk. The log serves the checkpoint as soon as it reaches
quorum. Later replies for that body and subsequent renewals update the
served cosignatures and ETag in memory. On restart, the log recovers the
original quorum and resumes renewal even if no events arrive. An expired
quorum is valid for audit but cannot establish client freshness.

For an 8,865-byte framed event the journal uses 8,949 bytes plus 4,838
bytes per signed checkpoint and 4,774 bytes per cosignature. A round
covering many events pays that publication cost once.

To back up the log, stop the writer and copy the journal at `--db`.
The ownership lock contains no backup state. Keep the public pins and
recent verified checkpoint evidence separately. See [witness storage](#witness-storage)
for the separate witness backup procedure.

## Offline log audit

Run a full audit periodically and on a restored backup **before starting
the log**. Keep the trusted public keys and a recent binary response from
the log's `GET /checkpoint` independently of the backup. Keep previous
checkpoints until the new one has passed verification.

```sh
actual-trash-log --db log.db --signing-vk log.vk --threshold 2 --faults 0 \
  --witness w0.vk --witness w1.vk --witness w2.vk \
  audit --checkpoint /records/log.checkpoint
```

Use the original pins and policy. Audit accepts public key files alone,
rejects signing seeds and makes no network requests. It captures a read-only
prefix under the journal lock, validates the checksum chain, and replays
events, identity transitions, quota charges, checkpoint bodies and
cosignatures from genesis. It checks the retained checkpoint against
its exact prefix. A live audit can overlap appends on Unix. On Windows
it holds a shared journal lock during replay, which delays appends.

On success, `size` and `root` describe the full committed tree. `active`
includes signing-only identities. `revoked` counts permanent revocations.
`published`, `pending` and `retained` give the corresponding checkpoint
sizes or `none`. Events beyond `published` have passed replay but still
await publication. On failure the command exits unsuccessfully with a
diagnostic. Journal record numbers start at one, byte offsets at zero.
Keep the service stopped, preserve the failed snapshot and investigate
or audit another backup.

The retained checkpoint must verify under the pinned policy. The saved
publication must cover at least that tree size. Audit checks the prefix
independently of the cosignature timestamps. Omitting `--checkpoint` permits
an internally consistent older backup to pass. Even a successful anchored
audit cannot detect loss of a later suffix without newer evidence. Reconcile
the latest known state before resuming signing.

Audit never repairs a file. It reports a damaged tail even when normal
writer recovery could discard it.

## Restart and recovery

Stop with Ctrl-C or SIGTERM on Unix. Restart with `serve`. Before listening,
the writer verifies the journal and synchronizes the recovered prefix.
It resumes any incomplete round before signing another checkpoint.

Only one append can be in flight. On startup a short or checksum-invalid
suffix of at most one maximum record (8,949 bytes) is treated as an
interrupted append. The writer reports and truncates it. Bad headers,
longer damaged suffixes, invalid checksummed records and read failures
prevent startup. A complete valid record is retained even if a client
never received the response.

A failed write or synchronization stops the writer. Preserve the journal
and establish storage health before attempting recovery. A damaged final
committed record can look like an interrupted append if storage loses
synchronized bytes. A clean truncation at a record boundary can also go
undetected. If loss is suspected, reconcile independent evidence before
resuming signing. Never recreate a missing journal under the same log key.

### Witness recovery

The witness checks both files before listening. A torn inactive slot can
be ignored when the surviving primary and independent record agree. If
the primary is exactly one generation ahead, recovery checks the transition
and every intact independent record against the available primary history,
including any saved signed response. Only then does it write and synchronize
the missing independent update. An unsigned advance remains binding even
when the last signing record covers an older body.

An independent record ahead of the primary, conflicting digests, missing
files, or an ambiguous history prevent startup. A storage failure during
service disables that pair until restart. Establish storage health before
reopening. Restoring both files to an older snapshot defeats rollback
detection. If the latest durable state cannot be established, stop signing
under that witness key for the affected logs. Retire the key for all logs
when the extent of the loss is unknown. Never use `init` or the log's
public checkpoint to recover state. See [§6.2](../KEYS.md#62-validating-witness-procedure).
