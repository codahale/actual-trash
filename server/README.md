# Key distribution services

The [deployment guide](DEPLOYMENT.md) runs a log, three witnesses, one
directory and two clients on loopback. For a disposable cluster with
generated TLS credentials, use the [QA launcher](../qa/README.md).
Build the experimental services with
`cargo build --release --locked -p actual-trash-server --bins`.

| Service | Network interface | Durable state |
| --- | --- | --- |
| `actual-trash-log` | Accepts `POST /submit/event`. Serves `GET /checkpoint` and `GET /events/{start}/{end}`. Calls witnesses. | Private SQLite database and independent rollback record |
| `actual-trash-witness` | Accepts `POST /cosign`. Initiates no protocol requests. | A primary file and independent signing record for each log |
| `actual-trash-directory` | Polls the log. Serves checkpoint, extension, proof, bucket and audit reads. | Its own SQLite database with serving snapshots and private replay progress |

[Clients](../cli/README.md) submit signed events to the log and read
exclusively from their configured directories. A directory can start with
empty storage and public configuration. It needs no account at the log,
shared files or protocol signing key.

## Trust and provisioning

Generate a separate ML-DSA-87 key on the log host and on each witness
host. Run the following in a private directory, changing the name for each
signer. Each command prints the same 128-digit lowercase hex fingerprint.

```sh
umask 077
actual-trash-keygen generate log.seed
actual-trash-keygen public log.seed log.vk
actual-trash-keygen fingerprint log.vk
```

The seed contains **32 plaintext secret bytes**. Each public key is 2,592
raw bytes. Creation refuses existing destinations. Distribute only the
public keys and compare fingerprints over a trusted channel. Pass
`--signing-vk` alongside `--signing-seed` to detect a seed mismatch.

Before running `init`, independently establish first use of the log key
or, for a witness, the specific pair of log and witness keys. For example,
generate a fresh signer for this deployment, record its fingerprint and
assignment outside the service's restore domain, and keep exclusive
custody through initialization. A witness already serving another log
needs evidence of first use with this log.

If the key or pair has already been used or its history is uncertain,
stop and follow [restart and recovery](#restart-and-recovery). Both
signing services refuse `init` if either configured record survives.
They cannot detect prior use from empty paths after total state loss
or a change of paths.

Every role independently pins the same log key, witness set, signature
threshold `k` and fault bound `f` from genesis. Each witness includes
itself. For `n` distinct witnesses require `1 ≤ k ≤ n ≤ 256`, `0 ≤ f < k`
and `2k − n > f`. The log key cannot double as a witness. Keep the
policy fixed even during an outage. For public deployments,
[KEYS.md §10.2](../KEYS.md#102-checkpoint-publication-clocks-and-witness-operations)
recommends three signatures from four independently operated witnesses
with `--faults 1`. The two-of-three exercise assumes zero faulty witnesses.

A quorum can certify a body indefinitely. For a fresh client observation,
at least `k` timestamps on that body must be at most 300 seconds old and
no later than the client's clock at the bucket or owner audit commit.
Monitor client and witness clock drift, publication backlog, directory lag
and fresh signatures separately. A valid older checkpoint can still convey
a revocation.

## Transport and caching

All three listeners support TLS 1.3. Supply `--listen HOST:PORT` with a
numeric IP address, `--tls-cert` with a leaf-first PEM chain and `--tls-key`
with its PEM private key. Keep TLS keys separate from protocol seeds.
Allow TCP for HTTP/1.1 and HTTP/2 and UDP on the same port for HTTP/3.
Both binds must succeed. Port zero chooses a shared ephemeral port.

For a path prefix, add `--base-path /keys` after `serve` and include it in
the corresponding base URL. Use HTTPS URLs without a trailing slash,
query or fragment. Supply PEM trust anchors with `--ca` for the log's
connections to witnesses and the directory's connection to the log.

On a trusted development network only, `--plaintext` replaces the listener's
two TLS flags. Point callers at explicit `http://` URLs and omit `--ca` for
plaintext upstreams. Plaintext uses TCP only and exposes bearer tokens.

Proxies must preserve binary bodies, paths and status codes. Allow up to
64 MiB per witness request and forward early responses while the caller
is still uploading. A witness `409` carries its durable size in eight bytes.
Avoid redirects on both POST endpoints. Errors, submission replies and
witness replies use `no-store`. Checkpoints have a five-second cache lifetime
with mandatory revalidation. Event intervals, extensions, group proofs and
numbered buckets are immutable. Owner history responses use
`private, no-store`.

## Log admission and publication

`init` reserves genesis. On `serve`, provide each witness as
`--witness FILE=BASE_URL`. The log saves each reservation before signing
and saves the signature before distribution. It publishes as soon as a
quorum signs, including at genesis. Until then, reads see the last published
prefix or HTTP 404 if none exists. The log can continue admitting events.
After an idle period, the first durable admission starts a fixed
`--batch-delay-ms` timer (1–60,000 ms, default 50). Subsequent arrivals
do not extend it. At quorum the publisher drains any remaining backlog
without a further accumulation delay. An idle log requests fresh
cosignatures every minute, including while accumulating a batch.

The log sends each new proposal to every witness, with up to four advance
uploads at a time. Queued first attempts continue after quorum. The next
reservation waits until all first attempts have obtained upload capacity.
Admission and idle renewal can continue during that wait.

`serve --max-batch-bytes` caps each new reservation at 4 MiB by default.
Specify a byte count from 2,097,152 through 67,108,864. The limit includes
the header and room for the largest catch-up proof under the witness policy.
Use smaller batches for slower links. Monitor the gap between admitted
and published events separately from HTTP acknowledgement latency.
Track certification rate and HTTP 503 responses under sustained load.
The batch delay only controls the wait after idle. It cannot bound
inclusion latency when admissions outpace publication. See the
[checkpoint publication benchmarks](benches/storage/PUBLICATION.md)
for measurements with four validating witnesses.
A restart with a lower limit still finishes the exact pending reservation,
which can require up to 64 MiB per request.
Connection setup has a 10 second deadline. During a transfer, each 64 KiB
of body data renews the 30 second timeout. Allow for both transfer time and
witness validation when sizing batches.

The log groups up to 128 verified submissions for a single database
commit and one sync of the independent record. It waits up to 1 ms from
the first queued entry to fill a group. A preceding commit can delay
the next group further. Publications and revocations have separate
verification and queue capacity. A full queue returns 503. Admission
does not wait for a witness or the next checkpoint.

A successful submission is an empty HTTP 200 after durable admission or
recognition of the same bytes. After a lost response, retry the exact
event at the same log. A competing or ineffective publication can enter
the log and the owner's audit history. Check inclusion, effectiveness and
the current binding separately after directory sync.

### Optional submission authentication

To restrict publications to an invited group, create a private token file
and distribute it separately to clients.

```sh
(umask 077 && set -C && openssl rand -hex 32 > submit.token)
```

Add `--submission-token submit.token` after `serve` on the log. The file
contains 64 lowercase hex digits with an optional final LF. Missing,
incorrect or duplicate credentials on a publication receive HTTP 401.
Omitting the option permits public submissions. **Every valid revocation
can be submitted without the token**, including for a previously unpublished
identity. Keep the token out of logs. Rotate it by updating clients and
restarting the log with the replacement file.

### Log admission limits

For example, add these options to the log's `serve` command.

```text
--window-seconds 3600 --max-publications 100 --max-revocations 20
--max-per-identity 4 --max-per-ip 60
```

The caps are optional positive integers. Windows align to Unix time and
default to 3,600 seconds. Publications and revocations have separate
aggregate caps, per-identity counts, peer attempt counts and verification
workers. New admissions consume durable allowances in the append transaction.
Retries of identical bytes consume no additional admission quota.

Peer attempts include authentication failures and retries. The log uses
the socket peer address, so NAT and reverse proxies can group clients.
Each event type tracks up to 4,096 addresses in memory. A restart clears
peer counters. A rate limit returns HTTP 429 with `Retry-After`. Exhausted
workers return HTTP 503. Listener and storage capacity remain shared.

## Directory replication and lookup privacy

`serve --log-url URL` fetches a certified checkpoint and authenticates
consecutive event intervals against that target. Each completed batch
updates private state. Only a fully verified replay exposes the new
checkpoint and data together. The default delay between polls is five
seconds. Set `--interval-seconds` to a positive integer to change it.
After a restart the directory resumes any saved target first.

The directory answers [all five reads](../KEYS.md#75-directory-read-endpoints)
from local snapshots, retaining superseded versions for at least ten
minutes. A missing version fails the read. A cache miss, failed request
or new client must never trigger upstream traffic or change the polling
schedule. Keep replication independent of request processing.

The log and its caches see replication progress, timing and volume.
Submissions reveal the submitted key to the log. Directory operators and
their intermediaries can see requested prefixes and timing. Owner audit
paths carry positions that reveal the **complete fingerprint and both
history heads** through the public log. Keep
access logs, telemetry and caches within the same trust boundary. To keep
lookups local, run a directory locally and configure only local directories
on the client. See [KEYS.md §10.5](../KEYS.md#105-deployment-timing-and-network-privacy-hygiene).

## Storage and backups

Use one writer per store and trusted local directories with stable,
canonical paths. Leave adjacent `.lock` files in place and avoid hard
links. Use storage that honors flushes. Stop the service before copying its
data. Preserve the original pins and protect each seed separately.

The log and directory each use a private SQLite database in WAL mode
with full synchronous commits. Use a local filesystem. After stopping the
service, copy the database **together with its adjacent `-wal` file if
present**. The WAL can contain acknowledged writes. Restore the pair into
a clean directory under matching names. SQLite rebuilds the `-shm` index.
Never mix files from different snapshots or delete an outstanding WAL.

The server checkpoints the WAL in the background and after directory
replay batches. Monitor disk usage, checkpoint failures, admission
latency and publication backlog. Slow directory readers retain the map
versions they need while allowing WAL space to be reused. See the
[storage benchmarks](benches/storage/RESULTS.md).

The log's `--independent` file tracks the committed generation and digest,
including admissions beyond the published prefix, the publication and any
pending reservation. Keep it current **outside the log database's backup and
restore domain**. A saved public checkpoint alone cannot detect loss of an
unpublished admission or reservation.

### Witness storage

Use one `--log KEY_FILE=STATE` per log. The primary file contains two
24 KiB slots. The existing `--checkpoint-dir` directory holds an independent
file named by the log fingerprint, with two 4 KiB slots. Keep these files
in separate restore domains. The witness validates direct advances against
authenticated prior leaves and can catch up to a certified base. It keeps
a frontier, signing state and recovery evidence without a full directory.

Catch-up, direct advancement and signing commit separately. Each writes
the primary before its independent record. A failed signing attempt leaves
the installed target in force. A successful retry on that body within 60
seconds returns the saved response. An unavailable or regressing signing
clock causes HTTP 503 even on a cache hit.

## Offline log audit

Stop the log first. Use public keys, the independent record and optionally
an independently retained binary checkpoint. Do not supply a signing seed
or witness URLs.

```sh
actual-trash-log --db log.sqlite --independent records/log \
    --signing-vk log.vk --threshold 2 --faults 0 \
    --witness w0.vk --witness w1.vk --witness w2.vk \
    audit --checkpoint retained.checkpoint
```

Audit checks every admission, the event and subtree indexes, replay of the
published map and histories, saved signatures, reservations and agreement
with the independent record. It verifies a retained checkpoint against its
prefix regardless of age. Audit copies the stopped database and any
WAL into a temporary directory for recovery. Allow space for that copy and
a separate replay database. Audit leaves the source files and independent
record unchanged and makes no network requests.
The output reports the number `admitted` and the `published` and `pending`
sizes, with `none` for an absent checkpoint.

## Restart and recovery

Stop with Ctrl-C or SIGTERM on Unix. Keep the same paths and pins when
restarting with `serve`. Reserve `init` for
[first use](#trust-and-provisioning) of a log key or witness and log pair.
A new directory can initialize against an existing log at any time.

- **Log.** Startup replays admissions, verifies publication and reconstructs
  any outstanding reservation. It can finish a single interrupted independent
  record update when the verified database names the exact predecessor.
  If continuity is uncertain, keep admission, signing and publication stopped.
  Preserve all surviving evidence and run an offline audit before resuming
  from a backup.
- **Witness.** Provision one log per `init`. To serve several logs under
  the same policy, repeat `--log KEY_FILE=STATE` with distinct state files.
  A valid signature by this witness on a certified checkpoint
  ahead of its durable state halts signing for that pair, including cached
  replies. While stopped, specify exactly one log and use `export` to write
  the local binary record to stdout. An export alone cannot establish
  continuity. Use `restore --confirmed-record FILE` only on a halted pair
  with an independently confirmed, complete latest signing record. A halted
  export or a public checkpoint cannot serve as that record.
- **Directory.** Network outages and bad proofs trigger retries. Invalid
  authenticated events or disagreement with the signed map halt replay
  while the last verified snapshot remains available. Stop the process,
  [preserve the database and WAL](#storage-and-backups), then run
  `status` with the same pins. Investigate the reported target and batch
  start. Use `recover --log-url URL --ca FILE`
  to replay that exact target from the last serving checkpoint. Only a
  successful installation clears the halt.

  On startup the directory checks the saved cursor against its event
  prefix, map root and target. If only the private replay state is
  inconsistent, the directory can discard it and resume from the last
  complete snapshot. If the serving state is damaged or a pending
  authenticated check cannot be resolved, startup fails. Preserve the
  database and restore a consistent copy that includes any outstanding
  check or halt before retrying.

Restoring a primary file and its independent record to the same older
point defeats rollback detection. If loss or rollback cannot be ruled out,
retire the affected signing key. Never initialize replacement state under
that key.
