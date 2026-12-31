#!/usr/bin/env python3
"""Run a QA operation or pass a command to Alice's or Bob's actual-trash CLI."""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
from cluster import DEFAULT, ROOT, audit, client, sync


def demo(root, bins):
    sender = (root / "alice.id").read_text().strip()
    message = b"Hello, Bob!\x00\n"
    length = f"{len(message)}\n".encode()
    sealed = client(root, bins, "alice", "encrypt", "--from", sender, "--to", "Bob", data=message)
    if client(root, bins, "bob", "authenticate", "--automated", data=sealed) != length:
        raise RuntimeError("unexpected authenticated length")
    if client(root, bins, "bob", "decrypt", "--automated", data=sealed) != message:
        raise RuntimeError("decrypted message mismatch")
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        path = Path(scratch) / "signature"
        client(root, bins, "alice", "sign", "--from", sender, "--indexed", "-o", path, data=message)
        if client(root, bins, "bob", "verify", "--automated", "--signer", sender,
                  "--signature", path, data=message) != length:
            raise RuntimeError("unexpected verified length")
    print(f"Bob authenticated and decrypted {len(message)} bytes and verified Alice's indexed signature.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dir", type=Path, default=DEFAULT, help="QA directory (default target/qa)")
    parser.add_argument("command", choices=["status", "sync", "audit", "demo", "alice", "bob"])
    parser.add_argument("args", nargs=argparse.REMAINDER, help="client arguments (@me expands to your ID)")
    args = parser.parse_args()
    root = args.dir.resolve()
    manifest = root / "qa.json"
    if not manifest.is_file():
        parser.error(f"run qa/run.py to provision {root} first")
    # Locate the build without rebuilding or accessing the network for offline operations.
    metadata = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"], cwd=ROOT)
    debug = Path(json.loads(metadata)["target_directory"]) / "debug"
    bins = {name: debug / name for name in ("actual-trash", "actual-trash-log")}
    if args.command in ("alice", "bob"):
        user = args.command
        own = (root / f"{user}.id").read_text().strip()
        rest = [own if arg == "@me" else arg for arg in args.args]
        cli = bins["actual-trash"]
        os.execv(cli, [cli, "--config", root / f"{user}.toml", *rest])
    if args.args:
        parser.error(f"{args.command} takes no arguments")
    if args.command == "status":
        for user in ("alice", "bob"):
            print(user)
            print(client(root, bins, user, "status").decode(), end="")
            print(client(root, bins, user, "contact", "list").decode(), end="")
    elif args.command == "demo":
        demo(root, bins)
    elif args.command == "audit":
        print(audit(root, bins, live=True))
    else:
        sync(root, bins, json.loads(manifest.read_text())[2])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"QA failed ({error})")
