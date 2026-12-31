#!/usr/bin/env python3
"""Build, provision and supervise a persistent loopback log, three witnesses and a directory."""
import argparse
import fcntl
import json
import os
import secrets
import signal
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

sys.dont_write_bytecode = True
from cluster import DEFAULT, audit, build, client, published, services, sync, write_profile


def certificates(root):
    # Private to this QA directory. Use fresh TLS material, never install a
    # system trust root, and use distinct protocol signers for every role.
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, timeout=20)

    openssl("req", "-x509", "-newkey", "ed25519", "-nodes", "-days", "365",
            "-keyout", "ca.key", "-out", "ca", "-subj", "/CN=Local QA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign")
    openssl("req", "-new", "-newkey", "ed25519", "-nodes", "-keyout", "key",
            "-out", "leaf.csr", "-subj", "/CN=localhost")
    (root / "leaf.ext").write_text(
        "basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:127.0.0.1\n"
        "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n", encoding="ascii")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca", "-CAkey", "ca.key",
            "-set_serial", "2", "-days", "365", "-extfile", "leaf.ext", "-out", "chain")


def provision(root, bins):
    token = secrets.token_hex(32)
    for name in ("server.token", "client.token"):
        (root / name).write_text(token, encoding="ascii")

    def keygen(*args):
        return subprocess.check_output([bins["actual-trash-keygen"], *args],
                                       cwd=root, timeout=15).decode().strip()

    for role in ("log", "w0", "w1", "w2", "alice", "bob"):
        seed = role + ".seed"
        identity = keygen("generate", seed)
        if identity != keygen("public", seed, role + ".vk"):
            raise RuntimeError(f"{role} verification key mismatch")
        (root / (role + ".id")).write_text(identity + "\n", encoding="ascii")


def enroll(root, bins, url, directory):
    published(root, directory, 0)
    for user, contact in (("alice", "bob"), ("bob", "alice")):
        write_profile(root, user, url, directory)
        own = (root / (user + ".id")).read_text().strip()
        peer = (root / (contact + ".id")).read_text().strip()
        client(root, bins, user, "init")
        if client(root, bins, user, "identity", "import", root / (user + ".seed")).decode().strip() != own:
            raise RuntimeError(f"{user} identity mismatch")
        client(root, bins, user, "contact", "add", contact.title(), peer)
        # Imported signing keys require a verified audit before first use.
        client(root, bins, user, "sync", "--owner", own)
        client(root, bins, user, "revoke", "export", own, "-o", root / (user + ".revoke"))
    for user in ("alice", "bob"):
        own = (root / (user + ".id")).read_text().strip()
        client(root, bins, user, "publish", own)
        client(root, bins, user, "identity", "export-authorizations", own, "-o", root / (user + ".auth"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=DEFAULT, help="private QA directory (default target/qa)")
    parser.add_argument("--check", action="store_true", help="stop after verifying the running cluster")
    parser.add_argument("--plaintext", action="store_true", help="use development HTTP without TLS or a CA")
    args = parser.parse_args()
    bins = build()
    os.umask(0o077)
    root = args.dir.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if root.stat().st_mode & 0o077:
        raise RuntimeError(f"{root} must be private (mode 0700)")
    with ExitStack() as stack:
        fd = os.open(root, os.O_RDONLY)
        stack.callback(os.close, fd)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError(f"{root} is already running") from None
        manifest = root / "qa.json"
        previous = None
        if manifest.exists():
            previous = json.loads(manifest.read_text())
            if not (isinstance(previous, list) and len(previous) == 3
                    and isinstance(previous[1], list) and len(previous[1]) == 3
                    and all(isinstance(url, str) for url in [previous[0], *previous[1], previous[2]])):
                raise ValueError("invalid QA manifest")
            audit(root, bins)
        elif any(root.iterdir()):
            raise RuntimeError(f"refusing to initialize nonempty directory {root}")
        else:
            if not args.plaintext:
                certificates(root)
            provision(root, bins)
        children = []
        url, witnesses, directory = services(stack, root, bins, previous, children=children,
                                               plaintext=args.plaintext)
        if previous is None:
            enroll(root, bins, url, directory)
        sync(root, bins, directory, initial=previous is None)
        if previous is None:
            for user in ("alice", "bob"):
                if (b"state=active pending=false" not in client(root, bins, user, "status")
                        or b"\tready\n" not in client(root, bins, user, "contact", "list")):
                    raise RuntimeError(f"{user} did not confirm both identities")
            with manifest.open("x", encoding="ascii") as out:
                json.dump([url, witnesses, directory], out)
        print(f"QA ready in {root}\nLog {url}\nDirectory {directory}\nWitnesses {' '.join(witnesses)}", flush=True)
        if args.check:
            return
        print("Use qa/at.py in another terminal. Press Ctrl-C to stop.", flush=True)
        while True:
            for child in children:
                if child.poll() is not None:
                    raise RuntimeError(f"{child.args[0]} exited with status {child.returncode}")
            time.sleep(0.25)


if __name__ == "__main__":
    def interrupt(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped QA services.", file=sys.stderr)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"QA failed ({error})")
