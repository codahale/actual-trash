"""Run the same bounded Bolero checks locally and in GitHub Actions."""

import argparse
import json
import os
import re
import shutil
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
    return read_targets(raw)


def read_targets(raw):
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
    if len({name.replace("::", "__") for name in names}) != len(names):
        raise SystemExit("Bolero target directories overlap")
    return {name: (names[name], baseline.get(name, DEFAULT_SECONDS)) for name in sorted(names)}


def partition(targets, count):
    # Every runner discovers independently, so break ties by name and shard number.
    shards = [{} for _ in range(count)]
    loads = [0] * count
    for name in sorted(targets, key=lambda name: (-targets[name][1], name)):
        index = loads.index(min(loads))
        shards[index][name] = targets[name]
        loads[index] += targets[name][1]
    return shards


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


def summarize(report, count, results, errors=()):
    passed = sum(row["passed"] for row in results.values())
    lines = [
        f"### Bolero results for {count} targets",
        "| Target | Result | Budget (s) | Elapsed (s) | Executions | Replayed | Replay (s) | "
        "Replay/s | After replay | Generation (s) | New/s | Corpus before | After | Saved |",
        "|---|---|" + "---:|" * 12,
        *(results[name]["row"] for name in sorted(results)),
        f"\n{passed} passed, {count - passed} failed or skipped.",
    ]
    print(lines[-1])
    for error in errors:
        print(error)
        lines.append(f"\n- {error}")
    (report / "summary.md").write_text("\n".join(lines) + "\n")
    return int(bool(errors) or passed != count)


def merge(root, count):
    report = root / "report"
    snapshot_dir = root / "snapshot"
    snapshot_dir.mkdir()
    targets = None
    results = {}
    errors = []
    for index in range(1, count + 1):
        shard = root / "shards" / f"bolero-shard-{index}"
        logs = report / f"shard-{index}"
        try:
            (shard / "report").rename(logs)
            discovered = read_targets(logs / "targets.jsonl")
            if targets is None:
                targets = discovered
                assignments = partition(targets, count)
                shutil.copyfile(logs / "targets.jsonl", report / "targets.jsonl")
            elif discovered != targets:
                raise ValueError("inconsistent target discovery")
        except (OSError, ValueError, KeyError, SystemExit) as error:
            errors.append(f"Shard {index}: {error}")
            continue

        # Only accept results from the assigned shard. Preserve completed targets
        # even when a sibling failed or the shard stopped before the next target.
        assigned = assignments[index - 1]
        expected = {name.replace("::", "__") for name in assigned}
        unexpected = {p.name for p in logs.iterdir() if p.is_dir()} - expected
        if unexpected:
            errors.append(f"Shard {index} ran unassigned targets: {sorted(unexpected)}")
        for name in assigned:
            slug = name.replace("::", "__")
            destination = report / slug
            try:
                (logs / slug).rename(destination)
                result = json.loads((destination / "result.json").read_text())
                if result["passed"]:
                    source = shard / "snapshot" / slug
                    if sum(p.is_file() for p in source.glob("*")) != result["saved"]:
                        raise ValueError("incomplete corpus")
                    if result["saved"]:
                        source.rename(snapshot_dir / slug)
                results[name] = result
            except (OSError, ValueError, KeyError) as error:
                errors.append(f"Shard {index}, {name}: {error}")
    return summarize(report, len(targets or {}), results, errors)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directory", type=Path, help="fresh run directory, optionally containing corpus/"
    )
    parser.add_argument("--seconds", type=int, help="override the engine budget for every target")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--shard", nargs=2, type=int, metavar=("INDEX", "COUNT"),
        help="run one of COUNT balanced shards, numbered from 1",
    )
    mode.add_argument(
        "--merge", type=int, metavar="COUNT", help="combine COUNT shard artifacts from shards/"
    )
    args = parser.parse_args()
    root = args.directory.resolve()
    if (args.seconds is not None and args.seconds <= 0) or " " in str(root):
        parser.error("use a positive duration and a path without spaces")
    if args.shard and not 1 <= args.shard[0] <= args.shard[1]:
        parser.error("shard index must be between 1 and the shard count")
    if args.merge is not None and (args.merge < 1 or args.seconds is not None):
        parser.error("use a positive shard count and no duration when merging")
    deadline = int(os.environ.get("BOLERO_DEADLINE", time.time() + 80 * 60))
    report = root / "report"
    report.mkdir(parents=True, exist_ok=True)
    if args.merge:
        return merge(root, args.merge)
    targets = discover(report, deadline)
    if args.shard:
        index, count = args.shard
        targets = partition(targets, count)[index - 1]
    print(f"### Bolero results for {len(targets)} targets", flush=True)
    results = {}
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
        if result == "passed":
            after, saved = snapshot(corpus, root / "snapshot" / slug)
        else:
            after = sum(p.is_file() for p in corpus.iterdir())
            saved = 0
        row = (
            f"| `{name}` | {result} | {seconds} | {elapsed:.1f} | {progress.runs} | "
            f"{progress.replayed} | {progress.replay_seconds:.3f} | "
            f"{rate(progress.replayed, progress.replay_seconds)} | "
            f"{progress.generated} | {progress.generation_seconds:.2f} | "
            f"{rate(progress.generated, progress.generation_seconds)} | "
            f"{before} | {after} | {saved} |"
        )
        print(row, flush=True)
        results[name] = {"passed": result == "passed", "saved": saved, "row": row}
        if args.shard:
            (log.parent / "result.json").write_text(json.dumps(results[name]))
    return summarize(report, len(targets), results)


if __name__ == "__main__":
    raise SystemExit(main())
