"""Run the complete client recipe against disposable local HTTPS services."""

import json
import queue
import secrets
import ssl
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, closing
from http.client import HTTPSConnection
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

if not __debug__:
    raise RuntimeError("The live CLI test requires Python assertions")


def build():
    # Resolve the actual executables even with a custom Cargo target directory.
    build = subprocess.run(
        ["cargo", "build", "--locked", "-p", "actual-trash-cli", "-p", "actual-trash-server",
         "--bins", "--message-format=json-render-diagnostics"],
        cwd=ROOT, stdout=subprocess.PIPE, check=True,
    )
    return {event["target"]["name"]: event["executable"]
            for event in map(json.loads, build.stdout.splitlines()) if event.get("executable")}


def fixtures(name):
    data = (ROOT / "vectors" / name).read_text(encoding="ascii")
    return dict(line.split(" = ", 1) for line in data.splitlines())


def stop(process):
    if process.poll() is None:
        process.kill()
    process.wait()


def serve(stack, root, command, *args, previous=None):
    address = urlsplit(previous).netloc if previous else "127.0.0.1:0"
    process = subprocess.Popen(
        [*command, "serve", "--listen", address, "--tls-cert", "chain",
         "--tls-key", "key", "--base-path", "/keys", *args],
        cwd=root, stderr=subprocess.PIPE, text=True,
    )
    stack.callback(stop, process)
    ready = queue.Queue()

    def read():
        with process.stderr as lines:
            for line in lines:
                if line.startswith("listening on "):
                    ready.put(line.split()[-1])
                else:
                    print(line, file=sys.stderr, end="")
        ready.put(None)

    threading.Thread(target=read, daemon=True).start()
    url = ready.get(timeout=20)
    if not url:
        raise RuntimeError(f"{command[0]} exited during startup")
    return url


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


def services(stack, root, bins, previous=None):
    log = [bins["actual-trash-log"], "--signing-seed", "log.seed", "--signing-vk", "log.vk",
           "--db", "log.db", "--threshold", "2"]
    witnesses = []
    for i in range(3):
        cmd = [bins["actual-trash-witness"], "--checkpoint-dir", f"records-{i}",
               "--signing-seed", f"w{i}.seed", "--signing-vk", f"w{i}.vk", "--log", f"log.vk=w{i}.db"]
        if previous is None:
            (root / f"records-{i}").mkdir()
            subprocess.run([*cmd, "init"], cwd=root, check=True, timeout=15)
        url = serve(stack, root, cmd, previous=previous[1][i] if previous else None)
        witnesses.append(url)
        log.extend(["--witness", f"w{i}.vk={url}"])
    if previous is None:
        subprocess.run([*log, "init"], cwd=root, check=True, timeout=15)
    # A single long window covers the entire test including the restart.
    url = serve(stack, root, log, "--ca", "ca", "--interval-seconds", "1",
                "--submission-token", "server.token",
                "--window-seconds", "4294967295", "--max-publications", "5", "--max-per-identity", "3",
                previous=previous[0] if previous else None)
    return url, witnesses


def exercise(stack, root, bins):
    cli = bins["actual-trash"]
    url, witnesses = services(stack, root, bins)

    def published(size):
        # Witness responses can reach the client before the log publishes.
        endpoint = urlsplit(url)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(root / "ca"))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            with closing(HTTPSConnection(endpoint.netloc, timeout=5, context=context)) as conn:
                conn.request("GET", endpoint.path + "/checkpoint")
                reply = conn.getresponse()
                data = reply.read()
                if reply.status == 200 and int.from_bytes(data[64:72], "big") == size:
                    return data
            time.sleep(0.1)
        raise RuntimeError(f"log did not publish size {size}")

    for user in ("alice", "bob", "monitor"):
        profile = (f"database='{user}.db'\nca='ca'\nthreshold=2\nfaults=0\nstale_after_seconds=3600\n"
                   "submission_token='client.token'\n"
                   f"[log]\nkey='log.vk'\nurl='{url}'\n")
        for i, witness in enumerate(witnesses):
            profile += f"[[witnesses]]\nkey='w{i}.vk'\nurl='{witness}'\n"
        (root / f"{user}.toml").write_text(profile, encoding="utf-8")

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
    (root / "retained").write_bytes(published(2))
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
    # Stop all four servers without a graceful shutdown. Keep their original
    # keys, addresses, databases and independent witness records.
    stack.close()
    assert services(stack, root, bins, (url, witnesses)) == (url, witnesses)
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
    head = published(6)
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
