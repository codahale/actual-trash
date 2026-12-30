# Provision a log, three witnesses and two clients

To automate the whole setup with generated loopback TLS credentials,
run [`qa/run.py`](../qa/README.md) from the workspace root.

This exercise runs the shipped binaries on loopback. Each service gets a
fresh ML-DSA-87 signing seed. The two-of-three policy assumes zero compromised
witnesses. A single host is useful for testing. For an operational deployment,
use independently administered witnesses and protect their checkpoint records
separately from primary state backups. See [KEYS.md §10](../KEYS.md#10-operational-guidance-non-normative).

## Prerequisites

From the workspace root, build both packages and add the executables to PATH.

```sh
cargo build --release --locked -p actual-trash-server -p actual-trash-cli --bins
export PATH="$PWD/target/release:$PATH"
```

Set `TLS` to an absolute path containing externally provisioned PEM files.
Provide `roots.pem` and one certificate chain and private key per service,
named `log-chain.pem`, `log-key.pem`, `w0-chain.pem`, `w0-key.pem`, and so on for
`w1` and `w2`. Each leaf certificate must cover the IP address `127.0.0.1`.
Put the leaf first in each chain. Use the appropriate DNS names and
certificates when deploying on separate hosts. The TLS keys are separate
from the protocol signing seeds.

Run the remaining blocks in a single `sh` or Bash session in an empty
private directory. The examples use ports 9443–9446. The seeds, client
databases, WAL files and backups can contain **plaintext private keys**.

## Create the protocol keys once

```sh
umask 077
for name in log w0 w1 w2
do
    actual-trash-keygen generate "$name.seed"
    actual-trash-keygen public "$name.seed" "$name.vk"
    actual-trash-keygen fingerprint "$name.vk"
done
```

Each group prints the same fingerprint three times. The four groups must
have distinct fingerprints. Each seed is 32 raw bytes and each verification
key is 2,592 raw bytes. Both creation commands refuse existing destinations.
If export fails, keep the seed and retry `public` with a new output path.

For separate hosts, generate each seed on its own host. Distribute the
`.vk` files and compare the printed fingerprints with the operators through
a trusted channel. Keep the seeds on their respective hosts. The log needs
all three witness keys, each witness needs the log key, and the clients
need all four public keys. The examples also pin each service's own public
key with `--signing-vk` to catch a swapped seed before creating any state.
This check covers the local signer. A witnessed sync checks signatures
against the configured peer pins.

## Initialize durable state once

The log uses one [journal](README.md#journal-and-backups) at `log.db`
and an empty writer lock at `log.db.lock`. Run only one log process.
Each [witness](README.md#witness-storage) uses a primary state file and an
independent record in a separate checkpoint directory. Keep that directory
outside the primary backup's restore domain. Each file has an empty
ownership lock. Provision both locations on durable local storage.
These two small launch scripts keep the pins the same for initialization
and restart.

```sh
cat > witness.sh <<'EOF'
name=$1
shift
exec actual-trash-witness --signing-seed "$name.seed" --signing-vk "$name.vk" \
    --checkpoint-dir "$name-records" --log "log.vk=$name.db" "$@"
EOF

cat > log.sh <<'EOF'
exec actual-trash-log --signing-seed log.seed --signing-vk log.vk --db log.db \
    --threshold 2 --faults 0 --witness w0.vk=https://127.0.0.1:9444 \
    --witness w1.vk=https://127.0.0.1:9445 --witness w2.vk=https://127.0.0.1:9446 "$@"
EOF

for name in w0 w1 w2
do
    mkdir "$name-records"
    sh witness.sh "$name" init
done
sh log.sh init
```

## Start the services

These commands run each service in a separate background process. Wait for
all four listening addresses. The log publishes immediately and then every
two seconds for this exercise.
The exercise leaves quotas disabled. To test a bounded deployment,
add the [admission flags](README.md#log-admission-limits) after
`sh log.sh serve` in `start_services` and keep them across restarts.

```sh
start_services() {
    for i in 0 1 2
    do
        sh witness.sh "w$i" serve --listen "127.0.0.1:$((9444+i))" \
            --tls-cert "$TLS/w$i-chain.pem" --tls-key "$TLS/w$i-key.pem" &
        witness_pids="$witness_pids $!"
    done
    sh log.sh serve --listen 127.0.0.1:9443 --tls-cert "$TLS/log-chain.pem" \
        --tls-key "$TLS/log-key.pem" --ca "$TLS/roots.pem" --interval-seconds 2 &
    log_pid=$!
}

stop_services() {
    kill "$log_pid" $witness_pids
    wait
    witness_pids=
}

witness_pids=
start_services
```

## Configure the clients

```sh
cp "$TLS/roots.pem" roots.pem
for user in alice bob
do
    cat > "$user.toml" <<EOF
database = "$user.db"
ca = "roots.pem"
threshold = 2
faults = 0
stale_after_seconds = 86400

[log]
url = "https://127.0.0.1:9443"
key = "log.vk"

[[witnesses]]
url = "https://127.0.0.1:9444"
key = "w0.vk"

[[witnesses]]
url = "https://127.0.0.1:9445"
key = "w1.vk"

[[witnesses]]
url = "https://127.0.0.1:9446"
key = "w2.vk"
EOF
done

alice() { actual-trash --config alice.toml "$@"; }
bob() { actual-trash --config bob.toml "$@"; }
alice init
bob init
alice_id=$(alice identity generate)
bob_id=$(bob identity generate)
alice contact add Bob "$bob_id"
bob contact add Alice "$alice_id"
alice publish "$alice_id" --signing-only
bob publish "$bob_id"
```

In a real exchange, verify each contact's ID out of band before pinning
it. Admission leaves a pending event until a witnessed sync confirms it.
Repeat this block until both profiles report `size=2 freshness=verified`,
both identities show `pending=false`, and Alice sees Bob as `ready`.

```sh
alice sync
bob sync
alice status
bob status
alice contact list
```

## Check recovery and offline delivery

After both clients have synced, allow a publication interval for the log
to collect the replies and save its published checkpoint. Keep this file
independently of log backups in an operational deployment.

```sh
curl --fail --silent --show-error --cacert roots.pem \
    https://127.0.0.1:9443/checkpoint -o retained.checkpoint
```

Stop the four services and audit the log using only the public keys.

```sh
stop_services
actual-trash-log --db log.db --signing-vk log.vk --threshold 2 --faults 0 \
    --witness w0.vk --witness w1.vk --witness w2.vk \
    audit --checkpoint retained.checkpoint
```

Expect `size=2`, `active=2`, `revoked=0`, `published=2` and `retained=2`. If the
[audit](README.md#offline-log-audit) fails, leave the services stopped.
After a successful audit, try offline delivery and restart with the same
pins and stores. Run only `serve` on restart. Wait for the four listeners
before syncing again.

```sh
printf 'hello Bob\n' > note
alice encrypt --from "$alice_id" --to Bob note -o message
bob decrypt message -o received
cmp note received
start_services
```

```sh
alice sync
bob sync
stop_services
```

Both clients should report the same verified size. See the
[client guide](../cli/README.md) for rotation, alert review and revocation.
Follow the [recovery guidance](README.md#restart-and-recovery) if a witness
cannot reconcile its primary state with its independent signing record.
