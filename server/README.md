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

Provision a new witness and log pair exactly once. Use a separate database
per log and an existing, private checkpoint directory per witness. Keep
that directory on durable storage independent of the database backups.

```sh
actual-trash-witness --signing-seed w0.seed --checkpoint-dir /records/w0 \
  --log log.vk=/state/log.db init

actual-trash-witness --signing-seed w0.seed --checkpoint-dir /records/w0 \
  --log log.vk=/state/log.db serve --listen 0.0.0.0:8443 \
  --tls-cert w0-chain.pem --tls-key w0-key.pem
```

Repeat `--log KEY_FILE=DB` at serve time to witness additional provisioned
logs. Each log must have a distinct public key. Clients must reach the
witness over direct, end-to-end HTTPS. Terminate TLS at the witness
origin and bypass shared caches.

## Log

The example uses two signatures from three witnesses, tolerating zero
compromised witnesses. The log pins the keys and threshold in SQLite.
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
HTTP/1.1 over TLS 1.3 with the verified-garbage provider. The log contacts
witnesses directly and checks their hostnames. Publication starts immediately
and normally repeats every 60 seconds (`--interval-seconds`). Pending rounds
retry with backoff. A successful event submission confirms durable admission.
Clients confirm inclusion during witnessed freshening.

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
lock and commits the counters with the event. Rejections and rolled-back
appends consume no durable quota. Existing log databases upgrade in place
to schema version 2 with empty counters. Back up the database before
upgrading. Use the same flags on every restart and for all writers to the
same log. Limits are runtime settings. Changing them cannot retroactively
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
SQLite writer remain shared. Public deployments still need appropriate
network controls. See
[KEYS.md §10.1](../KEYS.md#101-log-admission-abuse-controls-and-priority-revocation-lane).

## Offline log audit

Run a full audit periodically and on a restored backup **before starting
the log**. Use a consistent SQLite backup or a stopped log with its WAL
preserved. Keep the trusted public keys and a recent binary response from
the log's `GET /checkpoint` independently of the backup. Keep previous
checkpoints until the new one has passed verification.

```sh
actual-trash-log --db log.db --signing-vk log.vk --threshold 2 --faults 0 \
  --witness w0.vk --witness w1.vk --witness w2.vk \
  audit --checkpoint /records/log.checkpoint
```

Use the original pins and policy. Audit accepts public key files alone,
rejects signing seeds and makes no network requests. It opens one read-only
snapshot, checks SQLite integrity, verifies each signed event and transition
from genesis, and compares all event slots, hash slots, identities and
frontier roots. It checks the published, partially witnessed and retained
checkpoints against their respective prefixes. It checks basic admission
counter consistency. Signed events have no admission timestamps, so replay
cannot reconstruct historical quota usage.

On success, `size` and `root` describe the full committed tree. `active`
includes signing-only identities. `revoked` counts permanent revocations.
`published`, `pending` and `retained` give the corresponding checkpoint
sizes or `none`. Events beyond `published` have passed replay but still
await publication. On failure the command exits unsuccessfully with a
diagnostic. Event indices start at zero. Tile slots start at one and
level −1 holds events. Keep the service stopped, preserve the failed
snapshot and investigate or audit another backup.

The retained checkpoint must verify under the pinned policy and the saved
publication must be at least that recent. Omitting `--checkpoint` permits
an internally consistent older backup to pass. Even a successful anchored
audit cannot detect loss of a later suffix without newer evidence. Reconcile
the latest known state before resuming signing.

Audit never migrates or repairs the database. It supports log schemas 1
and 2. SQLite may need to create WAL and shared memory sidecars in the
working directory. Use a separate working copy for read-only archival
media. Replay retains one state per identity. A long read transaction on
a live log can delay WAL reclamation.

## Restart and recovery

Stop with Ctrl-C or SIGTERM on Unix. Restart with `serve`. Use one canonical
local path per store, preserve SQLite WAL files and locks, and take consistent
backups. The log reopens any incomplete round before signing another checkpoint.

A witness commits the new body to its main database, records it independently
in the checkpoint directory, signs, then commits the response. An interrupted
advance can leave the main database ahead of the independent record. The
previous signed response remains readable until the new response commits.

A missing record, a database behind the signing record, or a conflicting
body at the same size prevents startup. Restoring both stores to an older
snapshot defeats this check. If the latest durable state cannot be established,
stop signing under that witness key for the affected logs. Retire the key for
all logs when the extent of the loss is unknown. Never use `init` or the log's
public checkpoint to recover state. See [§6.2](../KEYS.md#62-blind-witness-procedure).
