"""Run the same bounded Bolero checks locally and in GitHub Actions."""

import argparse
import json
import os
import re
import signal
import subprocess
import time
from pathlib import Path

BOLERO = ["cargo", "+stable", "bolero"]
PROJECT = ["-p", "actual-trash", "--sanitizer", "NONE"]
DEFAULT_SECONDS = 120
MAX_BYTES = 4096
MAX_FILES = 256


def run(command, log, deadline, stdout=None):
    # Cover Cargo, test setup and corpus replay as well as the engine itself.
    remaining = deadline - time.time()
    if remaining <= 0:
        return "skipped (deadline)"
    with log.open("w") as output, subprocess.Popen(
        command, stdout=stdout or output, stderr=output, start_new_session=True
    ) as process:
        try:
            code = process.wait(timeout=min(600, remaining))
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            return "timed out"
    return f"exit {code}" if code else "passed"


def discover(report, deadline):
    raw = report / "targets.jsonl"
    with raw.open("w") as output:
        result = run(BOLERO + ["list"] + PROJECT, report / "list.log", deadline, output)
    if result != "passed":
        raise SystemExit(f"Bolero discovery failed ({result})")

    names = set()
    for line in raw.read_text().splitlines():
        if not line.strip():
            continue
        target = json.loads(line)
        name = target["test"]
        if target["package"] != "actual-trash" or not re.fullmatch(r"\w+(::\w+)*", name):
            raise SystemExit(f"Unexpected target: {target}")
        if name in names:
            raise SystemExit(f"Duplicate target: {name}")
        names.add(name)

    # The CLI can return a partial list when a test fails during discovery.
    # Require all reviewed library and integration tests, and run new ones too.
    baseline = {}
    for line in Path(__file__).with_name("bolero-targets.txt").read_text().splitlines():
        if not line.strip():
            continue
        entry = re.fullmatch(r"(\S+)(?:\s+([1-9]\d*))?", line.strip())
        if not entry or entry[1] in baseline:
            raise SystemExit(f"Invalid or duplicate Bolero target entry: {line}")
        baseline[entry[1]] = int(entry[2] or DEFAULT_SECONDS)
    missing = sorted(set(baseline) - names)
    if not names or missing:
        raise SystemExit(f"Incomplete Bolero discovery. Missing: {missing}")
    return {name: baseline.get(name, DEFAULT_SECONDS) for name in sorted(names)}


def snapshot(corpus, destination):
    # libFuzzer filenames are content hashes. Keep a deterministic subset
    # without modifying the full local corpus or truncating any test input.
    files = sorted(p for p in corpus.iterdir() if p.is_file() and p.stat().st_size <= MAX_BYTES)
    destination.mkdir(parents=True)
    for path in files[:MAX_FILES]:
        (destination / path.name).write_bytes(path.read_bytes())
    return len(files), min(len(files), MAX_FILES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directory", type=Path, help="fresh run directory, optionally containing corpus/"
    )
    parser.add_argument("--seconds", type=int, help="override the engine budget for every target")
    args = parser.parse_args()
    root = args.directory.resolve()
    if (args.seconds is not None and args.seconds <= 0) or " " in str(root):
        parser.error("use a positive duration and a path without spaces")
    deadline = int(os.environ.get("BOLERO_DEADLINE", time.time() + 80 * 60))
    report = root / "report"
    report.mkdir(parents=True, exist_ok=True)
    targets = discover(report, deadline)
    summary = report / "summary.md"

    def record(line):
        print(line, flush=True)
        with summary.open("a") as output:
            print(line, file=output)

    record(f"### Bolero results for {len(targets)} targets")
    record("| Target | Result | Budget (s) | Elapsed (s) | Executions | After replay | Corpus before | After | Saved |")
    record("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    failed = 0
    for name, budget in targets.items():
        seconds = args.seconds or budget
        slug = name.replace("::", "__")
        corpus = root / "corpus" / slug
        failures = report / slug / "failures"
        log = failures.parent / "run.log"
        corpus.mkdir(parents=True, exist_ok=True)
        failures.mkdir(parents=True)
        before = len(list(corpus.iterdir()))
        start = time.monotonic()
        command = [
            *BOLERO, "test", *PROJECT, "--engine", "libfuzzer",
            "-T", f"{seconds}s", "--timeout", "10s",
            "--max-input-length", str(MAX_BYTES), "--engine-args=-print_final_stats=1",
            "--corpus-dir", corpus, "--crashes-dir", failures, name,
        ]
        result = run(command, log, deadline)
        elapsed = time.monotonic() - start
        data = log.read_bytes() if log.exists() else b""
        # libFuzzer can report success after spending its entire budget
        # replaying the initial corpus. Require progress beyond INITED.
        initial = re.search(rb"^#(\d+)\s+INITED\b", data, re.MULTILINE)
        stats = re.search(rb"stat::number_of_executed_units:\s*(\d+)", data)
        runs = int(stats[1]) if stats else 0
        generated = max(0, runs - int(initial[1])) if initial else 0
        if result == "passed" and not generated:
            result = "no executions after replay"
        if result != "passed":
            failed += 1
        after, saved = snapshot(corpus, root / "snapshot" / slug)
        record(
            f"| `{name}` | {result} | {seconds} | {elapsed:.1f} | {runs} | {generated} | "
            f"{before} | {after} | {saved} |"
        )
    record(f"\n{len(targets) - failed} passed, {failed} failed or skipped.")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
