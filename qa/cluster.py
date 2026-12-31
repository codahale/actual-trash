"""Loopback launcher shared by the manual QA scripts and HTTPS tests."""
import json
import queue
import shutil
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
WITNESSES = ("w0.vk", "w1.vk", "w2.vk")
POLICY = ("--threshold", "2", "--faults", "0")
PINS = (*POLICY, *(arg for key in WITNESSES for arg in ("--witness", key)))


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


def serve_witness(stack, root, bins, index, previous=None, **options):
    records = f"records-{index}"
    command = [bins["actual-trash-witness"], "--checkpoint-dir", records,
               "--signing-seed", f"w{index}.seed", "--signing-vk", WITNESSES[index],
               "--log", f"log.vk=w{index}.db", *PINS]
    if previous is None:
        (root / records).mkdir()
        subprocess.run([*command, "init"], cwd=root, check=True, timeout=15)
    return serve(stack, root, command, previous=previous, **options)


def serve_directory(stack, root, bins, log, previous=None, *, db="directory.db", **options):
    command = [bins["actual-trash-directory"], "--db", db, "--log-key", "log.vk", *PINS]
    if previous is None:
        subprocess.run([*command, "init"], cwd=root, check=True, timeout=15)
    ca = ["--ca", "ca"] if log.startswith("https://") else []
    return serve(stack, root, command, *ca, "--log-url", log, "--interval-seconds", "1",
                 previous=previous, **options)


def services(stack, root, bins, previous=None, *, children, limits=(), crash=False, plaintext=False):
    log = [bins["actual-trash-log"], "--signing-seed", "log.seed", "--signing-vk", "log.vk",
           "--db", "log.db", "--independent", "log.guard", *POLICY]
    options = {"children": children, "crash": crash, "plaintext": plaintext}
    ca = [] if plaintext else ["--ca", "ca"]
    witnesses = []
    for i, key in enumerate(WITNESSES):
        url = serve_witness(stack, root, bins, i, previous[1][i] if previous else None, **options)
        witnesses.append(url)
        log.extend(["--witness", f"{key}={url}"])
    if previous is None:
        subprocess.run([*log, "init"], cwd=root, check=True, timeout=15)
    url = serve(stack, root, log, *ca, "--interval-seconds", "1",
                "--submission-token", "server.token", *limits,
                previous=previous[0] if previous else None, **options)
    if previous is None:
        published(root, url, 0)
    replica = serve_directory(stack, root, bins, url, previous[2] if previous else None, **options)
    return url, witnesses, replica


def published(root, url, size):
    # A directory can lag the witnessed checkpoint and can return 404 at startup.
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
            if reply.status == 200 and len(data) >= 216 and int.from_bytes(data[64:72], "big") == size:
                return data
        time.sleep(0.1)
    raise RuntimeError(f"{url} did not serve size {size}")


def write_profile(root, user, url, *directories):
    ca = "ca='ca'\n" if url.startswith("https://") else ""
    profile = (f"store='{user}.store'\n{ca}threshold=2\nfaults=0\nstale_after_seconds=3600\n"
               "submission_token='client.token'\n"
               f"witnesses={list(WITNESSES)!r}\ndirectories={list(directories)!r}\n"
               f"[log]\nkey='log.vk'\nurl='{url}'\n")
    (root / f"{user}.toml").write_text(profile, encoding="utf-8")


def client(root, bins, user, *args, data=b""):
    return subprocess.check_output([bins["actual-trash"], "--config", root / (user + ".toml"), *args],
                                   input=data, timeout=45)


def audit(root, bins, retained="retained", *, live=False):
    def check(db, record):
        args = [bins["actual-trash-log"], "--db", db, "--independent", record,
                "--signing-vk", "log.vk", *PINS, "audit"]
        if retained is not None:
            args.extend(["--checkpoint", retained])
        return subprocess.run(args, cwd=root, timeout=45, capture_output=True, text=True)

    if live:
        # The log exclusively owns its files. Audit a disposable copy and
        # retry if a commit races the copy. Never use a live copy to serve.
        with tempfile.TemporaryDirectory(dir=root) as scratch:
            db = Path(scratch) / "snapshot"
            record = Path(scratch) / "guard"
            for _ in range(5):
                guard = (root / "log.guard").read_bytes()
                shutil.copyfile(root / "log.db", db)
                record.write_bytes(guard)
                result = check(db, record)
                if result.returncode == 0 and guard == (root / "log.guard").read_bytes():
                    return result.stdout.strip()
                time.sleep(0.1)
        raise RuntimeError(f"could not verify a stable log snapshot ({result.stderr.strip()})")
    result = check("log.db", "log.guard")
    if result.returncode:
        raise RuntimeError(f"log audit failed ({result.stderr.strip()})")
    return result.stdout.strip()


def sync(root, bins, directory, *, initial=False):
    report = audit(root, bins, None if initial else "retained", live=True)
    size = int(dict(item.split("=") for item in report.split())["admitted"])
    checkpoint = published(root, directory, size)
    for user in ("alice", "bob"):
        # After a long shutdown the directory may already serve this size
        # while the log is still collecting a fresh witness quorum.
        deadline = time.monotonic() + 15
        while True:
            try:
                result = client(root, bins, user, "sync").decode()
                break
            except subprocess.CalledProcessError as error:
                if b"freshness=stale-checkpoint" not in error.output or time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)
                checkpoint = published(root, directory, size)
        lines = result.splitlines()
        records = [line for line in lines if line.startswith(("owner ", "contact "))]
        if (not lines or lines[0] != f"size={size}" or len(records) < 2
                or any("freshness=verified" not in line for line in records)):
            raise RuntimeError(f"{user} did not verify its records at size {size}: {result}")
        print(f"{user} {result}", end="")
    # Full offline replay with public pins checks the exact directory
    # certificate before replacing the previous retained checkpoint.
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        candidate = Path(scratch) / "checkpoint"
        candidate.write_bytes(checkpoint)
        print(audit(root, bins, candidate, live=True))
        candidate.replace(root / "retained")
