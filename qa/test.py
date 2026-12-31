"""Exercise the documented manual QA commands on a disposable cluster."""
import json
import queue
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

HERE = Path(__file__).resolve().parent

if not __debug__:
    raise RuntimeError("The QA test requires Python assertions")


def invoke(root, script, *args, data=b"", expect=0):
    result = subprocess.run([sys.executable, "-B", HERE / script, "--dir", root, *args],
                            input=data, capture_output=True, timeout=90)
    if result.returncode != expect:
        raise RuntimeError(f"{args} exited {result.returncode}: {result.stderr!r}")
    return result


@contextmanager
def running(root):
    process = subprocess.Popen([sys.executable, "-B", HERE / "run.py", "--dir", root],
                               stdout=subprocess.PIPE, text=True)
    ready = queue.Queue()

    def read():
        with process.stdout as lines:
            for line in lines:
                if line.startswith("QA ready in "):
                    ready.put(True)
        ready.put(False)

    threading.Thread(target=read, daemon=True).start()
    try:
        if not ready.get(timeout=120):
            raise RuntimeError("QA services failed to start")
        yield
    finally:
        process.terminate()
        if process.wait(timeout=45):
            raise RuntimeError("QA services failed to stop cleanly")


def exercise(root):
    def at(*args, **kwargs):
        return invoke(root, "at.py", *args, **kwargs).stdout

    with running(root):
        manifest = (root / "qa.json").read_bytes()
        assert b"already running" in invoke(root, "run.py", "--check", expect=1).stderr
        assert at("status").count(b"\tready\n") == 2
        log, witnesses, directory = json.loads(manifest)
        assert len(set([log, directory, *witnesses])) == 5
        assert b"admitted=2 published=2 pending=none" in at("audit")
        old = at("alice", "encrypt", "--from", "@me", "--to", "Bob", data=b"delayed\0")
        at("bob", "rotate", "@me")
        assert b"pending=true" in at("bob", "status")
        synced = at("sync")
        assert synced.count(b"size=3\n") == 2 and synced.count(b"freshness=verified") >= 4
        assert b"pending=false" in at("bob", "status")
    assert b"admitted=3 published=3 pending=none" in at("audit")
    assert int.from_bytes((root / "retained").read_bytes()[64:72], "big") == 3
    assert b"verified Alice" in at("demo")
    assert at("bob", "decrypt", data=old) == b"delayed\0"
    with running(root):
        assert (root / "qa.json").read_bytes() == manifest
        at("alice", "revoke", "submit", "@me", "--without-token", root / "alice.revoke")
        synced = at("sync")
        assert synced.count(b"size=4\n") == 2 and synced.count(b"freshness=verified") >= 4
        assert b"revoked" in at("bob", "contact", "list")
    assert b"admitted=4 published=4 pending=none" in at("audit")
    assert int.from_bytes((root / "retained").read_bytes()[64:72], "big") == 4
    invoke(root, "run.py", "--check")
    (root / "retained").write_bytes(b"damaged")
    invoke(root, "run.py", "--check", expect=1)
    assert (root / "retained").read_bytes() == b"damaged"
    (root / "qa.json").unlink()
    assert b"nonempty" in invoke(root, "run.py", "--check", expect=1).stderr


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory) / "QA with spaces")
        plain = Path(directory) / "plaintext"
        for _ in range(2):
            result = invoke(plain, "run.py", "--check", "--plaintext")
            assert result.stdout.count(b"size=2\n") == 2 and result.stdout.count(b"freshness=verified") >= 4
            assert b"Log http://" in result.stdout and b"Directory http://" in result.stdout
        assert not any((plain / name).exists() for name in ("ca", "chain", "key"))
        assert b"verified Alice" in invoke(plain, "at.py", "demo").stdout
    print("QA provisioning, offline use, restart, rotation, revocation and checkpoint checks passed")
