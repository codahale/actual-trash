"""Run the same bounded Bolero checks locally and in GitHub Actions."""

import argparse
import json
import os
import re
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

BOLERO = ["cargo", "+stable", "bolero"]
PACKAGES = ("actual-trash", "actual-trash-cli")
DEFAULT_SECONDS = 120
MAX_BYTES = 4096


@dataclass
class Progress:
    replayed: int = 0
    replay_seconds: float = 0
    runs: int = 0
    generated: int = 0
    generation_seconds: float = 0

    def capture(self, stream, log):
        # Time the engine phases directly. Cargo and fixture setup happen
        # before the seed message, sometimes taking longer than replay.
        start = ready = initial = None
        for line in stream:
            log.write(line)
            if line.startswith(b"INFO: seed corpus:"):
                start = time.monotonic()
            elif match := re.match(rb"^#(\d+)\s+INITED\b", line):
                ready = time.monotonic()
                initial = int(match[1])
                if start is not None:
                    self.replay_seconds = ready - start
                    # Exclude the empty callback. With no seed corpus the
                    # synthetic startup input also stays out of both rates.
                    self.replayed = initial - 1
            elif ready is not None and re.match(rb"^#\d+\s+DONE\b", line):
                self.generation_seconds = time.monotonic() - ready
            elif match := re.match(rb"stat::number_of_executed_units:\s*(\d+)", line):
                self.runs = int(match[1])
                if initial is not None:
                    self.generated = max(0, self.runs - initial)

    def result(self, seconds, before):
        if self.generation_seconds <= 0 or not self.runs:
            return "missing engine statistics"
        if self.replayed != before:
            return "incomplete corpus replay"
        if self.generation_seconds < seconds / 2 or self.generated < max(2, seconds):
            return "insufficient generation"
        return "passed"


def run(command, log, deadline, stdout=None, progress=None):
    # Cover Cargo, test setup and corpus replay as well as the engine itself.
    remaining = deadline - time.time()
    if remaining <= 0:
        return "skipped (deadline)"
    with log.open("wb") as output, subprocess.Popen(
        command,
        stdout=subprocess.PIPE if progress else stdout or output,
        stderr=subprocess.STDOUT if progress else output,
        start_new_session=True,
    ) as process, ThreadPoolExecutor(1) as pool:
        # Drain output while the original process group deadline stays in force.
        if progress:
            capture = pool.submit(progress.capture, process.stdout, output)
        try:
            code = process.wait(timeout=min(600, remaining))
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            return "timed out"
        if progress:
            capture.result()
    return f"exit {code}" if code else "passed"


def discover(report, deadline):
    raw = report / "targets.jsonl"
    with raw.open("w") as output:
        result = run(
            BOLERO + ["list", "--workspace", "--sanitizer", "NONE"],
            report / "list.log", deadline, stdout=output,
        )
    if result != "passed":
        raise SystemExit(f"Bolero discovery failed ({result})")

    names = {}
    for line in raw.read_text().splitlines():
        if not line.strip():
            continue
        target = json.loads(line)
        name = target["test"]
        if target["package"] not in PACKAGES or not re.fullmatch(r"\w+(::\w+)*", name):
            raise SystemExit(f"Unexpected target: {target}")
        if name in names:
            raise SystemExit(f"Duplicate target: {name}")
        names[name] = target["package"]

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
    missing = sorted(baseline.keys() - names.keys())
    if not names or missing:
        raise SystemExit(f"Incomplete Bolero discovery. Missing: {missing}")
    return {name: (names[name], baseline.get(name, DEFAULT_SECONDS)) for name in sorted(names)}


def snapshot(corpus, destination):
    # Hash order says nothing about coverage. Keep every bounded input.
    destination.mkdir(parents=True)
    files = [p for p in corpus.iterdir() if p.is_file()]
    saved = 0
    for path in files:
        if path.stat().st_size <= MAX_BYTES:
            (destination / path.name).write_bytes(path.read_bytes())
            saved += 1
    return len(files), saved


def rate(count, seconds):
    return f"{count / seconds:.1f}" if seconds and count else "—"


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
    record(
        "| Target | Result | Budget (s) | Elapsed (s) | Executions | Replayed | Replay (s) | "
        "Replay/s | After replay | Generation (s) | New/s | Corpus before | After | Saved |"
    )
    record("|---|---|" + "---:|" * 12)
    failed = 0
    for name, (package, budget) in targets.items():
        seconds = args.seconds or budget
        slug = name.replace("::", "__")
        corpus = root / "corpus" / slug
        failures = report / slug / "failures"
        log = failures.parent / "run.log"
        corpus.mkdir(parents=True, exist_ok=True)
        failures.mkdir(parents=True)
        before = sum(p.is_file() for p in corpus.iterdir())
        start = time.monotonic()
        command = [
            *BOLERO, "test", "-p", package, "--sanitizer", "NONE", "--engine", "libfuzzer",
            "-T", f"{seconds}s", "--timeout", "10s",
            "--max-input-length", str(MAX_BYTES), "--engine-args=-print_final_stats=1",
            "--corpus-dir", corpus, "--crashes-dir", failures, name,
        ]
        progress = Progress()
        result = run(command, log, deadline, progress=progress)
        elapsed = time.monotonic() - start
        if result == "passed":
            result = progress.result(seconds, before)
        if result != "passed":
            failed += 1
        after, saved = snapshot(corpus, root / "snapshot" / slug)
        record(
            f"| `{name}` | {result} | {seconds} | {elapsed:.1f} | {progress.runs} | "
            f"{progress.replayed} | {progress.replay_seconds:.3f} | "
            f"{rate(progress.replayed, progress.replay_seconds)} | "
            f"{progress.generated} | {progress.generation_seconds:.2f} | "
            f"{rate(progress.generated, progress.generation_seconds)} | "
            f"{before} | {after} | {saved} |"
        )
    record(f"\n{len(targets) - failed} passed, {failed} failed or skipped.")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
