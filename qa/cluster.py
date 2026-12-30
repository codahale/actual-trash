"""Loopback launcher shared by the manual QA scripts and HTTPS tests."""
import json
import queue
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "target" / "qa"


def build():
    # Resolve the actual executables even with a custom Cargo target directory.
    build = subprocess.run(
        ["cargo", "build", "--locked", "-p", "actual-trash-cli", "-p", "actual-trash-server",
         "--bins", "--message-format=json-render-diagnostics"],
        cwd=ROOT, stdout=subprocess.PIPE, check=True,
    )
    return {event["target"]["name"]: event["executable"]
            for event in map(json.loads, build.stdout.splitlines()) if event.get("executable")}


def stop(process, crash):
    if process.poll() is None:
        if crash:
            process.kill()
        else:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
    process.wait()


def serve(stack, root, command, *args, previous=None, children, crash, plaintext=False):
    address = "127.0.0.1:0"
    scheme = "http" if plaintext else "https"
    tls = ["--plaintext"] if plaintext else ["--tls-cert", "chain", "--tls-key", "key"]
    if previous is not None:
        port = urlsplit(previous).port
        if not port or previous != f"{scheme}://127.0.0.1:{port}/keys":
            raise ValueError("expected a pinned loopback service")
        address = f"127.0.0.1:{port}"
    process = subprocess.Popen(
        [*command, "serve", "--listen", address, *tls, "--base-path", "/keys", *args],
        cwd=root, stderr=subprocess.PIPE, text=True, start_new_session=True,
    )
    stack.callback(stop, process, crash)
    children.append(process)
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
    try:
        url = ready.get(timeout=20)
    except queue.Empty:
        raise RuntimeError(f"{command[0]} listener timed out") from None
    if not url:
        raise RuntimeError(f"{command[0]} exited during startup")
    if previous and previous != url:
        raise RuntimeError(f"unexpected listener {url}")
    return url


def services(stack, root, bins, previous=None, *, children, limits=(), crash=False, plaintext=False):
    log = [bins["actual-trash-log"], "--signing-seed", "log.seed", "--signing-vk", "log.vk",
           "--db", "log.db", "--threshold", "2"]
    witnesses = []
    for i in range(3):
        cmd = [bins["actual-trash-witness"], "--checkpoint-dir", f"records-{i}",
               "--signing-seed", f"w{i}.seed", "--signing-vk", f"w{i}.vk", "--log", f"log.vk=w{i}.db"]
        if previous is None:
            (root / f"records-{i}").mkdir()
            subprocess.run([*cmd, "init"], cwd=root, check=True, timeout=15)
        url = serve(stack, root, cmd, previous=previous[1][i] if previous else None,
                    children=children, crash=crash, plaintext=plaintext)
        witnesses.append(url)
        log.extend(["--witness", f"w{i}.vk={url}"])
    if previous is None:
        subprocess.run([*log, "init"], cwd=root, check=True, timeout=15)
    ca = [] if plaintext else ["--ca", "ca"]
    url = serve(stack, root, log, *ca, "--interval-seconds", "1",
                "--submission-token", "server.token",
                *limits,
                previous=previous[0] if previous else None, children=children, crash=crash, plaintext=plaintext)
    return url, witnesses


def published(root, url, size):
    # Witness responses can reach the client before the log publishes.
    endpoint = urlsplit(url)
    if endpoint.scheme == "http":
        connection = HTTPConnection
        options = {}
    else:
        connection = HTTPSConnection
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(root / "ca"))
        options = {"context": context}
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        with closing(connection(endpoint.netloc, timeout=5, **options)) as conn:
            conn.request("GET", endpoint.path + "/checkpoint")
            reply = conn.getresponse()
            data = reply.read()
            if reply.status == 200 and int.from_bytes(data[64:72], "big") == size:
                return data
        time.sleep(0.1)
    raise RuntimeError(f"log did not publish size {size}")


def write_profile(root, user, url, witnesses):
    ca = "ca='ca'\n" if url.startswith("https://") else ""
    profile = (f"store='{user}.store'\n{ca}threshold=2\nfaults=0\nstale_after_seconds=3600\n"
               "submission_token='client.token'\n"
               f"[log]\nkey='log.vk'\nurl='{url}'\n")
    for i, witness in enumerate(witnesses):
        profile += f"[[witnesses]]\nkey='w{i}.vk'\nurl='{witness}'\n"
    (root / f"{user}.toml").write_text(profile, encoding="utf-8")


def client(root, bins, user, *args, data=b""):
    return subprocess.check_output([bins["actual-trash"], "--config", root / (user + ".toml"), *args],
                                   input=data, timeout=45)


def audit(root, bins, retained="retained"):
    args = [bins["actual-trash-log"], "--db", "log.db", "--signing-vk", "log.vk",
            "--threshold", "2", "--witness", "w0.vk", "--witness", "w1.vk",
            "--witness", "w2.vk", "audit"]
    if retained is not None:
        args.extend(["--checkpoint", retained])
    return subprocess.check_output(args, cwd=root, timeout=45).decode().strip()


def sync(root, bins, url, *, initial=False):
    # Establish the committed size before waiting for its publication.
    report = dict(item.split("=") for item in audit(root, bins, None if initial else "retained").split())
    size = int(report["size"])
    checkpoint = published(root, url, size)
    if checkpoint[72:136].hex() != report["root"]:
        raise RuntimeError("published root disagrees with offline replay")
    for user in ("alice", "bob"):
        result = client(root, bins, user, "sync").decode()
        if not result.startswith(f"size={size} freshness=verified\n"):
            raise RuntimeError(f"{user} did not verify size {size}")
        print(f"{user} {result}", end="")
    # Verify the new checkpoint before replacing the previously retained one.
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        candidate = Path(scratch) / "checkpoint"
        candidate.write_bytes(checkpoint)
        print(audit(root, bins, candidate))
        candidate.replace(root / "retained")
