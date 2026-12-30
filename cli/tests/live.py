"""Run the complete client recipe against disposable local HTTPS services."""

import secrets
import sqlite3
import subprocess
import sys
import time
from contextlib import ExitStack, closing
from pathlib import Path
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "qa"))
from cluster import ROOT, build, published, services, write_profile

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
    limits = ("--window-seconds", "4294967295", "--max-publications", "5", "--max-per-identity", "3")
    children = []
    url, witnesses = services(stack, root, bins, children=children, limits=limits, crash=True)
    for user in ("alice", "bob", "monitor"):
        write_profile(root, user, url, witnesses)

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

    def sync(user, size, confirm=None):
        # An intermediate checkpoint can confirm a pending event before all
        # expected leaves are visible. The client reports each confirmation once.
        confirmed = False
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            result = run(user, "sync", expect=(0, 4))
            if confirm is not None and f"confirmed {confirm}".encode() in result.splitlines():
                confirmed = True
            if result.startswith(f"size={size} freshness=verified\n".encode()):
                if confirm is not None and not confirmed:
                    raise RuntimeError(f"{user} reached size {size} without confirming {confirm}")
                return
            time.sleep(0.15)
        raise RuntimeError(f"{user} did not reach verified size {size}")

    for user in ("alice", "bob", "monitor"):
        run(user, "init")
    sync("alice", 0)
    alice = run("alice", "identity", "import", "alice.seed").decode().strip()
    bob = run("bob", "identity", "generate").decode().strip()
    run("monitor", "identity", "import", "alice.seed")
    run("alice", "contact", "add", "Bob", bob)
    run("bob", "contact", "add", "Alice", alice)
    run("alice", "revoke", "export", alice, "-o", "alice.cert")
    run("alice", "publish", alice, "--signing-only", expect=(4,), diagnostic=b"HTTP status 401")
    assert b"pending=true" in run("alice", "status")
    (root / "client.token").write_bytes((root / "server.token").read_bytes())
    run("alice", "retry", alice)
    run("bob", "publish", bob)
    sync("alice", 2, confirm=alice)
    (root / "retained").write_bytes(published(root, url, 2))
    assert b"budget-deferred" in run("bob", "sync", "--budget", "1", expect=(4,))
    assert b"pending=true" in run("bob", "status")
    sync("bob", 2, confirm=bob)
    # A second device with a cold cache loses the race to register Alice.
    run("monitor", "publish", alice, expect=(4,))
    sync("monitor", 2)
    assert b"index=0" in run("monitor", "alerts")
    assert b"pending=true" in run("monitor", "status")
    run("monitor", "sign", "--from", alice, data=b"test", expect=(3,))
    run("monitor", "review", alice, "0")
    assert run("monitor", "sign", "--from", alice, data=b"test")

    def send(body):
        return run("alice", "encrypt", "--from", alice, "--to", "Bob", data=body)

    old = send(b"delayed")
    run("bob", "rotate", bob)
    sync("alice", 3)
    new = send(b"after rotation")
    # Report witness diagnostics even if the local commit then fails.
    children[0].kill()
    children[0].wait(timeout=10)
    with closing(sqlite3.connect(root / "bob.db")) as db:
        db.execute("CREATE TRIGGER fail_sync BEFORE UPDATE OF checkpoint ON head "
                   "BEGIN SELECT RAISE(ABORT, 'failed sync'); END")
        assert not run("bob", "sync", expect=(1,), diagnostic=b"warning: witness ")
        db.execute("DROP TRIGGER fail_sync")
    # Stop the remaining servers without a graceful shutdown. Keep their original
    # keys, addresses, log journal, witness state and independent records.
    stack.close()
    assert services(stack, root, bins, (url, witnesses), children=[], limits=limits, crash=True) == (url, witnesses)
    assert b"pending=true" in run("bob", "status")
    assert run("bob", "decrypt", data=new, diagnostic=b"key=Pending") == b"after rotation"
    sync("bob", 3, confirm=bob)
    assert run("bob", "decrypt", data=old, diagnostic=b"warning: message encrypted to a retired key") == b"delayed"
    assert b"pruned=1" in run("bob", "prune", bob)
    run("bob", "decrypt", data=old, expect=(3,))
    assert run("bob", "authenticate", data=new) == b"14\n"
    run("alice", "sign", "--from", alice, "--indexed", "-o", "signature", data=b"hello")
    assert run("bob", "verify", "--signature", "signature", data=b"hello") == b"5\n"
    run("bob", "retire", bob)
    sync("bob", 4, confirm=bob)
    sync("alice", 4)
    run("alice", "encrypt", "--from", alice, "--to", "Bob", data=b"test", expect=(3,))
    # Bob's fourth publication is denied. The last global slot remains available to Alice.
    run("bob", "rotate", bob, expect=(4,), diagnostic=b"HTTP status 429 (Retry-After: ")
    sync("monitor", 4)
    run("monitor", "rotate", alice, expect=(3,))
    run("monitor", "rotate", alice, "--replace-pending")
    sync("monitor", 5, confirm=alice)
    sync("alice", 5)
    assert b"index=4" in run("alice", "alerts")
    # The five ordinary admissions span both server processes. Explicit
    # retries remain pending and an unregistered revocation pays the same cap.
    third = run("bob", "identity", "generate").decode().strip()
    run("bob", "publish", third, expect=(4,), diagnostic=b"HTTP status 429 (Retry-After: ")
    run("bob", "retry", third, expect=(4,), diagnostic=b"Retry-After: ")
    assert f"{third} state=unregistered pending=true".encode() in run("bob", "status")
    cert = run("bob", "revoke", "export", third)
    run("bob", "revoke", "submit", data=cert, expect=(4,), diagnostic=b"Retry-After: ")
    (root / "client.token").unlink()
    run("bob", "revoke", "submit", "--without-token", data=cert, expect=(4,), diagnostic=b"HTTP status 401")
    run("alice", "revoke", "submit", "--without-token", "alice.cert")
    sync("bob", 6)
    assert b"revoked" in run("bob", "contact", "list")
    run("bob", "decrypt", data=new, expect=(3,))
    run("bob", "verify", "--signature", "signature", data=b"hello", expect=(3,))
    head = published(root, url, 6)
    stack.close()
    audit = [bins["actual-trash-log"], "--db", "log.db", "--signing-vk", "log.vk",
             "--threshold", "2", "--witness", "w0.vk", "--witness", "w1.vk",
             "--witness", "w2.vk", "audit", "--checkpoint", "retained"]
    report = subprocess.check_output(audit, cwd=root, timeout=15)
    assert report == (f"size=6 root={head[72:136].hex()} active=1 revoked=1 "
                      "published=6 pending=none retained=2\n").encode()


if __name__ == "__main__":
    binaries = build()
    with TemporaryDirectory() as directory, ExitStack() as cleanup:
        work = Path(directory)
        provision(work, binaries)
        exercise(cleanup, work, binaries)
    print("Provisioning, authenticated submission, restart, priority revocation and offline audit passed")
