# Run a log, three witnesses, a directory and two clients

This loopback exercise uses the shipped binaries and your own TLS
certificates. For generated test credentials, run
[`qa/run.py`](../qa/README.md) instead.

The three witnesses validate advances. The log needs two signatures to
publish. This policy allows one unavailable witness and assumes zero
faulty witnesses, including clock faults. The directory independently
replays the log. Alice and Bob submit to the log and read from the
directory. They can exchange a file with all five services stopped.

**Use disposable keys and data.** One machine provides no independent
protection against restoring all records to the same earlier point.
For a deployment on separate hosts, generate each seed on its own host,
use independently operated witnesses and keep the log and witness rollback
records outside the corresponding primary restore domains. See the
[service guide](README.md#trust-and-provisioning).

## Prerequisites

From the workspace root, build the executables and put them on PATH.

```sh
cargo build --release --locked -p actual-trash-server -p actual-trash-cli --bins
export PATH="$PWD/target/release:$PATH"
```

Set the shell variable `TLS` to the absolute path of a directory containing
`roots.pem` and one PEM certificate chain and private key per listener.
Use the names `log`, `w0`, `w1`, `w2` and `directory` with suffixes
`-chain.pem` and `-key.pem`. Each leaf certificate must cover the IP
address `127.0.0.1` and come first in its chain. Keep TCP and UDP ports
9443–9447 free. The checkpoint check uses curl.

Run the remaining blocks in order in a single POSIX shell in an empty
private directory. The seeds, stores and backups can contain **plaintext
private keys**.

## Provision the signers once

```sh
umask 077
cp "$TLS/roots.pem" roots.pem
for name in log w0 w1 w2
do
    actual-trash-keygen generate "$name.seed"
    actual-trash-keygen public "$name.seed" "$name.vk"
    actual-trash-keygen fingerprint "$name.vk"
done
```

Each group prints the same fingerprint three times. The four groups must
be distinct. The directory needs only the four public keys for protocol
verification. On separate hosts, authenticate the fingerprints out of
band and distribute the complete witness set and log public key to every
role, including each witness.

## Initialize durable state once

Use these small launch scripts to keep the pins and paths consistent.
Each witness owns a separate primary file and an independent record
named for the log fingerprint. The log and directory own separate SQLite
databases. The log's independent record is the file `records/log`.

```sh
mkdir records
cat > witness.sh <<'EOF'
name=$1
shift
exec actual-trash-witness --signing-seed "$name.seed" --signing-vk "$name.vk" \
    --log "log.vk=$name.state" --checkpoint-dir "records/$name" \
    --witness w0.vk --witness w1.vk --witness w2.vk --threshold 2 --faults 0 "$@"
EOF

cat > log.sh <<'EOF'
exec actual-trash-log --db log.sqlite --independent records/log \
    --signing-seed log.seed --signing-vk log.vk --threshold 2 --faults 0 \
    --witness w0.vk=https://127.0.0.1:9444 \
    --witness w1.vk=https://127.0.0.1:9445 \
    --witness w2.vk=https://127.0.0.1:9446 "$@"
EOF

cat > directory.sh <<'EOF'
exec actual-trash-directory --db directory.sqlite --log-key log.vk \
    --witness w0.vk --witness w1.vk --witness w2.vk --threshold 2 --faults 0 "$@"
EOF

for name in w0 w1 w2
do
    mkdir "records/$name"
    sh witness.sh "$name" init
done
sh log.sh init
sh directory.sh init
```

The log reserves genesis. Each witness starts at its own locally
constructed genesis. The directory starts empty. Do not rerun these
commands on restart.

## Start the five services

The example checks for growth and polls the log every two seconds.
Submission tokens and caps are disabled. To enable them, pass the
[admission options](README.md#log-admission-limits) after `sh log.sh serve`
and keep the settings consistent across restarts.

```sh
start_services() {
    witness_pids=
    for i in 0 1 2
    do
        sh witness.sh "w$i" serve --listen "127.0.0.1:$((9444+i))" \
            --tls-cert "$TLS/w$i-chain.pem" --tls-key "$TLS/w$i-key.pem" &
        witness_pids="$witness_pids $!"
    done
    sh log.sh serve --listen 127.0.0.1:9443 --tls-cert "$TLS/log-chain.pem" \
        --tls-key "$TLS/log-key.pem" --ca roots.pem --interval-seconds 2 &
    log_pid=$!
    sh directory.sh serve --listen 127.0.0.1:9447 \
        --tls-cert "$TLS/directory-chain.pem" --tls-key "$TLS/directory-key.pem" \
        --log-url https://127.0.0.1:9443 --ca roots.pem --interval-seconds 2 &
    directory_pid=$!
}

stop_services() {
    kill "$directory_pid" "$log_pid" $witness_pids
    wait
}

start_services
```

Wait for all five listening addresses. A listener can be up before a
checkpoint is available. Repeat the following check until the directory
returns HTTP 200. An initial 404 is expected while the log obtains a
genesis quorum or the directory waits for its first successful poll.

```sh
curl --silent --show-error --cacert roots.pem --output /dev/null \
    --write-out '%{http_code}\n' https://127.0.0.1:9447/checkpoint
```

## Configure Alice and Bob

Each client uses its own local store, the log on port 9443 for submissions
and the directory on port 9447 for every read.

```sh
for user in alice bob
do
    cat > "$user.toml" <<EOF
store = "$user.store"
ca = "roots.pem"
directories = ["https://127.0.0.1:9447"]
witnesses = ["w0.vk", "w1.vk", "w2.vk"]
threshold = 2
faults = 0
stale_after_seconds = 86400

[log]
url = "https://127.0.0.1:9443"
key = "log.vk"
EOF
done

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
```

In a real exchange, authenticate the IDs before adding contacts. Keep
revocation certificates private and offline. Anyone holding one can
permanently revoke that identity.

## Publish and verify

Alice registers a signing-only identity. Bob registers an encryption key.
Keep the event hash printed for each publication. Back up the authorization
records even if a submission is interrupted.

```sh
alice publish "$alice_id" --signing-only
bob publish "$bob_id"
alice identity export-authorizations "$alice_id" -o alice.auth
bob identity export-authorizations "$bob_id" -o bob.auth
```

An admission acknowledges the exact bytes. The log still needs a witnessed
checkpoint and the directory must replay it. Repeat only the refresh and
inspection commands until both profiles report `size=2`, each owner and
contact has `freshness=verified`, and Bob is ready in Alice's contact list.

```sh
alice sync
bob sync
alice status
bob status
alice contact list
```

Use `alice publication "$alice_id" HASH` and
`bob publication "$bob_id" HASH`, substituting the corresponding hashes.
Each should show `included=true`, `effective=true`, `current=true` and
`confirmed=true`. For an uncertain delivery, follow the
[exact retry procedure](../cli/README.md#publishing-and-retrying).

## Stop, audit and exchange a file offline

Retain the directory's exact binary certificate. In an operational
deployment keep a verified copy independently of the log backups.

```sh
curl --fail --silent --show-error --cacert roots.pem \
    https://127.0.0.1:9447/checkpoint -o retained.checkpoint
stop_services
sh directory.sh status
actual-trash-log --db log.sqlite --independent records/log \
    --signing-vk log.vk --threshold 2 --faults 0 \
    --witness w0.vk --witness w1.vk --witness w2.vk \
    audit --checkpoint retained.checkpoint
```

Expect `serving=2 halted=false` from the directory and
`admitted=2 published=2 pending=none` from the log. If either check fails,
leave the services stopped and follow the
[recovery guide](README.md#restart-and-recovery).

With the services stopped, Alice can encrypt to Bob and Bob can check
Alice's signature and decrypt.

```sh
printf 'hello Bob\n' > note
alice encrypt --from "$alice_id" --to Bob note -o message
bob authenticate --sender "$alice_id" message
bob decrypt --sender "$alice_id" message -o received
cmp note received
```

## Restart with the same pins

```sh
start_services
```

Wait for the five listeners, then repeat the directory checkpoint check.
Run the final refresh and stop the services.

```sh
alice sync
bob sync
stop_services
```

The log size stays at two. Idle renewals update signatures without adding
events. See the [client guide](../cli/README.md) for rotation, revocation
and owner recovery.
