# Local Keys ecosystem

From the workspace root on macOS or Linux, run the following with Cargo,
Python 3 and OpenSSL 3 or 4 on PATH. The scripts use only the Python
standard library. On macOS, put a Homebrew OpenSSL ahead of LibreSSL.

```sh
qa/run.py
```

For a certificate-free loopback cluster, run `qa/run.py --plaintext` in a
fresh QA directory. This mode skips OpenSSL and uses HTTP for the log and
all three witnesses. Use the same flag on restart. Only use disposable
credentials on a trusted network. An observer can read the submission
token and an intermediary can replay signed witness checkpoints.

Wait for `QA ready`. Leave the launcher running and open a second terminal
in the workspace.

```sh
qa/at.py status
qa/at.py demo
qa/at.py audit
```

A new setup reports a verified log of size 2, two active identities and
two ready contacts. The demo sends binary data from Alice to Bob, checks
authentication and decryption, then verifies an indexed detached signature.
All three commands work with the services stopped.

For an interactive test of hardware signing on an unlocked Mac, follow
[Secure Enclave QA](SECURE-ENCLAVE.md) in a separate disposable directory.
Normal tests and CI never run that procedure.

## What runs

The launcher builds the debug binaries and provisions an HTTPS log and
three witnesses on ephemeral loopback ports. Each role gets a fresh
ML-DSA-87 key. The services share a local TLS certificate. The generated
CA is trusted only by the test profiles and services. The log requires
a bearer token for ordinary submissions. The clients pin the log and
all three witnesses with a two-of-three threshold and zero assumed faults.

The launcher registers Alice and Bob, pins their contacts, saves initial
authorization backups and revocation certificates, waits for publication,
and syncs both clients. It checks the published root against offline replay
and saves a verified checkpoint in `target/qa/retained`.

**Use disposable data.** The private directory contains plaintext keys,
tokens, the log journal, witness files, client stores and backups. Anyone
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

Bob's rotation stays pending until sync confirms it. The shared `sync`
command waits for the published head, syncs both clients and updates the
retained checkpoint after verification. The delayed message uses a retired
key. Output files must be new. Update authorization backups after each
publication attempt if you plan to test recovery.

## Try a permanent revocation

After this exercise Alice cannot send another authenticated message under
this identity. The emergency submission uses the unauthenticated lane.

```sh
qa/at.py alice revoke submit --without-token target/qa/alice.revoke
qa/at.py sync
qa/at.py bob contact list
qa/at.py audit
```

## Stop, resume or start fresh

Press Ctrl-C in the first terminal to stop all four services. Run
`qa/run.py` again to audit the log journal and reopen the services on
their original ports. Startup fails if a port is occupied or the checkpoint
fails verification. Use a new directory for an independent setup or if the
old setup used SQLite for a log, witness or client. The default `target/qa` is
disposable and removed by `cargo clean`.

```sh
qa/run.py --dir target/another-qa --check
qa/at.py --dir target/another-qa demo
```

`--check` stops the services after startup verification. Use
`python3 -B qa/test.py` to exercise the lifecycle in a temporary directory,
including refusal to reopen damaged state. For a manual deployment with
your own credentials, see the [deployment guide](../server/DEPLOYMENT.md).
