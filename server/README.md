# Log and witness services

These experimental services implement [KEYS.md §§6–7](../KEYS.md#7-network-protocol).
Build both with `cargo build --release -p actual-trash-server --bins`.
The examples assume `target/release` is on your PATH. Follow the
[deployment guide](DEPLOYMENT.md) to start with an empty directory.
See the [client CLI guide](../cli/README.md) for client profiles and a
local exercise with one log and three witnesses.

Each process takes a raw 32-byte ML-DSA-87 signing seed. Peers are pinned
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
Use the same configuration on restart. The witness URLs are HTTPS base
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

The listeners cap simultaneous connections and blocking jobs. Public deployments
still need operator admission controls under [§10.1](../KEYS.md#101-log-admission-abuse-controls-and-priority-revocation-lane).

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
