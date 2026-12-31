"""Run the complete client recipe against disposable local HTTPS services."""

import re
import secrets
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "qa"))
from cluster import (ROOT, audit, build, published, serve_directory, serve_witness, services,
                     stop, write_profile)

if not __debug__:
    raise RuntimeError("The live CLI test requires Python assertions")


def fixtures(name):
    data = (ROOT / "vectors" / name).read_text(encoding="ascii")
    return dict(line.split(" = ", 1) for line in data.splitlines())


def provision(root, bins):
    (root / "server.token").write_text(secrets.token_hex(32), encoding="ascii")
    (root / "client.token").write_text(secrets.token_hex(32), encoding="ascii")
    # The only static credentials are the test HTTPS certificate and key.
    tls = fixtures("https.txt")
    for field in ("ca", "chain", "key"):
        (root / field).write_bytes(bytes.fromhex(tls[field]))

    def keygen(*args):
        return subprocess.check_output([bins["actual-trash-keygen"], *args], cwd=root, timeout=15)

    ids = set()
    for who in ("log", "w0", "w1", "w2", "alice"):
        seed, vk = f"{who}.seed", f"{who}.vk"
        fingerprint = keygen("generate", seed)
        assert keygen("public", seed, vk) == fingerprint
        assert keygen("fingerprint", vk) == fingerprint
        assert fingerprint not in ids
        ids.add(fingerprint)


def exercise(stack, root, bins):
    cli = bins["actual-trash"]
    # One admission window covers both processes. Kill them abruptly to
    # exercise crash recovery instead of graceful shutdown.
    limits = ("--window-seconds", "4294967295", "--max-publications", "6",
              "--max-per-identity", "3", "--max-revocations", "2")
    children = []
    options = {"children": children, "crash": True}
    endpoints = services(stack, root, bins, limits=limits, **options)
    url, witnesses, directory = endpoints
    second = serve_directory(stack, root, bins, url, db="second.db", **options)
    directories = (directory, second)
    witness0, witness1, _, log, replica0, replica1 = children
    for user in ("alice", "bob", "monitor"):
        write_profile(root, user, url, *directories)

    def run(user, *args, data=b"", expect=(0,), diagnostic=None):
        result = subprocess.run([cli, "--config", f"{user}.toml", *args],
                                cwd=root, input=data, capture_output=True, timeout=30)
        if result.returncode not in expect:
            raise RuntimeError(f"{user} {args} exited {result.returncode}: {result.stderr!r}")
        if result.returncode and result.stdout and args[0] != "sync":
            raise RuntimeError("unexpected output on rejection")
        if diagnostic is not None and diagnostic not in result.stderr:
            raise RuntimeError(f"{user} {args} missing {diagnostic!r} in {result.stderr!r}")
        return result.stdout

    def sync(user, size, *args, confirm=None, index=0):
        checkpoint = published(root, directories[index], size)
        selection = ("--directory", str(index)) if index else ()
        lines = run(user, "sync", *selection, *args).splitlines()
        assert lines[0] == f"size={size}".encode(), lines
        records = [line for line in lines if line.startswith((b"contact ", b"owner "))]
        assert records and all(line.endswith(b" freshness=verified") for line in records), lines
        if confirm:
            owner, event = confirm
            assert f"confirmed {owner} hash={event}".encode() in lines, lines
            assert run(user, "publication", owner, event) == (
                b"authorized=true included=true effective=true current=true confirmed=true\n")
        return checkpoint

    def failed_read(size, diagnostic):
        status = run("alice", "status")
        pin = run("alice", "export-pin", "-o", "-")
        assert int.from_bytes(pin[64:72], "big") == size
        assert not run("alice", "sync", "--directory", "0", expect=(4,), diagnostic=diagnostic)
        assert run("alice", "export-pin", "-o", "-") == pin
        assert run("alice", "status") == status

    def event_hash(output):
        result, = re.findall(rb"\bhash=([0-9a-f]{128})\b", output)
        return result.decode()

    for user in ("alice", "bob", "monitor"):
        run(user, "init")
    alice = run("alice", "identity", "import", "alice.seed").decode().strip()
    bob = run("bob", "identity", "generate").decode().strip()
    assert run("monitor", "identity", "import", "alice.seed").decode().strip() == alice
    run("alice", "publish", alice, expect=(3,))
    sync("alice", 0)
    sync("monitor", 0)
    run("alice", "contact", "add", "Bob", bob)
    run("bob", "contact", "add", "Alice", alice)
    run("alice", "revoke", "export", alice, "-o", "alice.cert")
    run("alice", "publish", alice, "--signing-only", expect=(4,), diagnostic=b"HTTP 401")
    status = run("alice", "status")
    assert b"pending=true" in status
    first = event_hash(status)
    (root / "client.token").write_bytes((root / "server.token").read_bytes())
    for _ in range(2):
        assert event_hash(run("alice", "retry", alice, first)) == first
    initial = event_hash(run("bob", "publish", bob))
    (root / "retained").write_bytes(sync("alice", 2, confirm=(alice, first)))
    sync("bob", 2, "--contacts")
    status = run("bob", "status")
    assert b"pending=true" in status and b"audit-incomplete=true" in status
    sync("bob", 2, confirm=(bob, initial))
    # Both directories caught up independently. Publication must proceed
    # with neither online and only witnesses 1 and 2 available.
    published(root, second, 2)
    for process in (replica0, replica1, witness0):
        stop(process, crash=True)
    # A second device signs against the same predecessor. Both events are
    # admitted, but only the first registration takes effect. Both devices
    # must resolve the other's publication, including the ineffective one.
    conflict = event_hash(run("monitor", "publish", alice))
    published(root, url, 3)
    serve_directory(stack, root, bins, url, second, db="second.db", **options)
    published(root, second, 3)
    # The other configured origin is current. A failed selection must not
    # use it implicitly. Select it explicitly to extend the current pin.
    failed_read(2, b"transport failure")
    for user in ("alice", "monitor"):
        run(user, "identity", "export-authorizations", alice, "-o", user + ".auth")
    for user, other, index in (("monitor", "alice", 0), ("alice", "monitor", 2)):
        sync(user, 3, index=1)
        assert f"index={index}".encode() in run(user, "alerts")
        run(user, "rotate", alice, expect=(3,))
        assert run(user, "identity", "import-authorizations", alice, other + ".auth") == b"added=1\n"
        run(user, "sign", "--from", alice, data=b"test", expect=(3,))
        sync(user, 3, "--owner", alice, confirm=(alice, first), index=1)
        assert not run(user, "alerts")
    assert run("monitor", "publication", alice, conflict) == (
        b"authorized=true included=true effective=false current=false confirmed=false\n")
    assert run("monitor", "sign", "--from", alice, data=b"test")

    def send(body):
        return run("alice", "encrypt", "--from", alice, "--to", "Bob", data=body)

    old = send(b"delayed")
    # Witness 0 missed size 3. With witness 1 stopped, a certificate for
    # size 4 requires witness 0 to catch up and validate the rotation.
    stop(witness1, crash=True)
    rotated = event_hash(run("bob", "rotate", bob))
    serve_witness(stack, root, bins, 0, witnesses[0], **options)
    sync("alice", 4, index=1)
    new = send(b"after rotation")
    # With the log offline, the restarted directory can serve only its
    # previous certificate. No race against its next poll is possible.
    stop(log, crash=True)
    serve_directory(stack, root, bins, url, directory, **options)
    published(root, directory, 2)
    failed_read(4, b"verification failed")
    sync("alice", 4, index=1)
    profile = root / "bob.store" / "profile"
    offline = profile.with_name("offline")
    profile.rename(offline)
    try:
        assert not run("bob", "sync", expect=(1,))
    finally:
        offline.rename(profile)
    # Stop the remaining servers without a graceful shutdown. Keep their original
    # keys, addresses, databases and independent records.
    stack.close()
    # During a full outage Alice can still use the last verified binding.
    # Bob has the matching receiver but has not yet audited his rotation.
    run("alice", "export-pin", "-o", "catchup")
    assert run("bob", "decrypt", data=send(b"offline"), diagnostic=b"key=Pending") == b"offline"
    assert run("bob", "decrypt", data=new, diagnostic=b"key=Pending") == b"after rotation"
    assert services(stack, root, bins, endpoints, limits=limits, **options) == endpoints
    serve_directory(stack, root, bins, url, second, db="second.db", **options)
    assert b"pending=true" in run("bob", "status")
    sync("bob", 4, confirm=(bob, rotated))
    sync("alice", 4)
    assert run("bob", "decrypt", data=old, diagnostic=b"warning: message encrypted to a retired key") == b"delayed"
    assert b"pruned=1" in run("bob", "prune", bob)
    run("bob", "decrypt", data=old, expect=(3,))
    assert run("bob", "authenticate", data=new) == b"14\n"
    run("alice", "sign", "--from", alice, "--indexed", "-o", "signature", data=b"hello")
    assert run("bob", "verify", "--signature", "signature", data=b"hello") == b"5\n"
    retired = event_hash(run("bob", "retire", bob))
    sync("bob", 5, confirm=(bob, retired))
    sync("alice", 5)
    run("alice", "encrypt", "--from", alice, "--to", "Bob", data=b"test", expect=(3,))
    # Bob's fourth publication is denied. The last global slot remains available to Alice.
    run("bob", "rotate", bob, expect=(4,), diagnostic=b"HTTP 429")
    sync("monitor", 5)
    remote = event_hash(run("monitor", "rotate", alice))
    sync("monitor", 6, confirm=(alice, remote))
    sync("alice", 6)
    assert b"index=5" in run("alice", "alerts")
    # All six ordinary admissions, across both server processes, count
    # toward one cap. Direct revocations have a separate lane even for an
    # identity that never registered.
    third = run("bob", "identity", "generate").decode().strip()
    run("bob", "publish", third, expect=(4,), diagnostic=b"HTTP 429")
    status = run("bob", "status")
    assert f"{third} state=unregistered pending=true".encode() in status
    retry = next(line for line in status.splitlines() if line.startswith(f"retry {third} ".encode()))
    run("bob", "retry", third, event_hash(retry), expect=(4,), diagnostic=b"HTTP 429")
    cert = run("bob", "revoke", "export", third)
    (root / "client.token").unlink()
    for _ in range(2):
        run("bob", "revoke", "submit", third, "--without-token", data=cert)
    run("alice", "revoke", "submit", alice, "--without-token", "alice.cert")
    (root / "latest").write_bytes(sync("bob", 8))
    assert b"revoked" in run("bob", "contact", "list")
    run("bob", "decrypt", data=new, expect=(3,))
    run("bob", "verify", "--signature", "signature", data=b"hello", expect=(3,))
    run("bob", "revoke", "submit", bob, "--without-token", data=run("bob", "revoke", "export", bob),
        expect=(4,), diagnostic=b"HTTP 429")
    assert f"{bob} state=revoked".encode() in run("bob", "status")
    stack.close()
    # Include the pin from the second directory with the recovered witness.
    for checkpoint in ("retained", "catchup", "latest"):
        assert audit(root, bins, checkpoint) == "admitted=8 published=8 pending=none"


if __name__ == "__main__":
    binaries = build()
    with TemporaryDirectory() as directory, ExitStack() as cleanup:
        work = Path(directory)
        provision(work, binaries)
        exercise(cleanup, work, binaries)
    print("Directory switching, witness catch-up, restart, submission, revocation and offline audit passed")
