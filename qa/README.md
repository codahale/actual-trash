# Local Keys ecosystem

From the workspace root on macOS or Linux, run the following with Cargo,
Python 3 and OpenSSL 3 or 4 on PATH. The scripts use only the Python
standard library. On macOS, put a Homebrew OpenSSL ahead of LibreSSL.

```sh
qa/run.py
```

For a certificate-free loopback cluster, run `qa/run.py --plaintext` in a
fresh QA directory. This mode skips OpenSSL and uses HTTP for all five
services. Use the same flag on restart. Only use disposable
credentials on a trusted network. An observer can read the submission
token and an intermediary can interfere with submissions and renewals.

Wait for `QA ready`. Leave the launcher running and open a second terminal
in the workspace.

```sh
qa/at.py status
qa/at.py demo
qa/at.py audit
```

A new setup reports a checkpoint of size 2, two active identities and
two ready contacts. Look for `freshness=verified` on each owner and contact.
The demo sends binary data from Alice to Bob, checks
authentication and decryption, then verifies an indexed detached signature.
All three commands work with the services stopped.

For an interactive test of hardware signing on an unlocked Mac, follow
[Secure Enclave QA](SECURE-ENCLAVE.md) in a separate disposable directory.
Normal tests and CI never run that procedure.

## What runs

The launcher builds the debug binaries and starts a log, three validating
witnesses and a directory on ephemeral HTTPS loopback ports. The log and
each witness get distinct ML-DSA-87 keys. All services share a local TLS
certificate. Only the test profiles and services trust the generated CA.
The clients pin the log and all three witnesses with a two-of-three
threshold and zero assumed faults.

Clients submit to the log, which requires a bearer token for publications.
The directory polls the log, verifies the certificate and replays the
events. It has no protocol signing key. Clients fetch checkpoints, proofs
and owner histories from the directory.

The launcher registers Alice and Bob, pins their contacts, saves initial
authorization backups and revocation certificates, waits for publication,
and syncs both clients. It checks the directory certificate against offline
replay and saves it in `target/qa/retained`.

The log holds its database open exclusively. The QA wrapper runs `audit`
on a disposable copy, checks the independent log record before and after,
and retries if a commit raced the copy. Use this only for the small QA
cluster. Restarting the launcher audits the stopped database directly.

**Use disposable data.** The private directory contains plaintext keys,
tokens, databases, rollback records, client stores and backups. Anyone
holding a revocation certificate can revoke that identity. Storing all
records on one host lets you exercise restart and recovery but provides no
independent protection against a rollback of the whole directory. Never
install the QA CA as a system root.

## Try a rotation

`qa/at.py alice` and `qa/at.py bob` pass through [CLI commands](../cli/README.md),
including stdin, stdout and exit codes. An argument of `@me` expands to the
selected user's initial identity. File arguments are relative to your shell.

```sh
printf 'delayed message\n' | qa/at.py alice encrypt --from @me --to Bob -o target/qa/delayed
qa/at.py bob rotate @me
qa/at.py bob status
qa/at.py sync
qa/at.py bob decrypt target/qa/delayed
qa/at.py bob identity export-authorizations @me -o target/qa/bob-rotated.auth
```

Bob's rotation stays pending until his owner audit confirms it. The shared
`sync` command waits for the directory to reach the admitted log size,
syncs both clients and updates the retained checkpoint after verification.
Use the hash printed by `rotate` with `qa/at.py bob publication @me HASH`
to check that exact event. The delayed message uses a retired key.
Output files must be new. Update authorization backups after each
publication attempt if you plan to test recovery.

## Try a permanent revocation

After this exercise Alice cannot send another authenticated message under
this identity. The emergency submission uses the unauthenticated lane.

```sh
qa/at.py alice revoke submit @me --without-token target/qa/alice.revoke
qa/at.py sync
qa/at.py bob contact list
qa/at.py audit
```

## Stop, resume or start fresh

Press Ctrl-C in the first terminal to stop all five services. Run
`qa/run.py` again to audit the log and reopen the services on
their original ports. Startup fails if a port is occupied or the checkpoint
fails verification. Use a new directory for an independent setup.
The default `target/qa` is disposable and removed by `cargo clean`.

```sh
qa/run.py --dir target/another-qa --check
qa/at.py --dir target/another-qa demo
```

`--check` stops the services after startup verification. Use
`python3 -B qa/test.py` to exercise the lifecycle in a temporary directory,
including refusal to reopen damaged state.

Run `python3 -B cli/tests/live.py` to exercise a second, independently
polling directory. The test publishes with both directories and one
witness offline, then requires that witness in the next quorum. It checks
that selecting an unavailable or lagging directory preserves the pin,
switches explicitly to the current directory and exchanges a message
during a full outage.

The larger directory tests run separately from `cargo xtask ci`. The first
command compares a split and restart at 800 active identities with full
replay and checks cold and incremental reads through 1,200 revocations.
The second measures disk replay and proof generation on 4,096 signed events.

```sh
cargo test --locked --release -p actual-trash-server --test coverage -- --ignored
cargo test --locked --release -p actual-trash-server --lib signed_replay_scale -- --ignored --nocapture
```

For a manual deployment with your own credentials, see the
[deployment guide](../server/DEPLOYMENT.md).
