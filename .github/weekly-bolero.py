"""Run the same bounded Bolero checks locally and in GitHub Actions."""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Timer

BOLERO = ["cargo", "+stable", "bolero"]
PACKAGES = ("actual-trash", "actual-trash-cli")
MAX_BYTES = 4096
LOW_THROUGHPUT_PER_SEC = 10.0
REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclass
class Progress:
    replayed: int = 0
    replay_seconds: float = 0
    runs: int = 0
    generated: int = 0
    generation_seconds: float = 0

    def capture(self, stream, log, timer):
        # Time the engine phases directly. Cargo and fixture setup happen
        # before the seed message, sometimes taking longer than replay.
        start = ready = initial = None
        for line in stream:
            log.write(line)
            if line.startswith(b"INFO: seed corpus:"):
                start = time.monotonic()
            elif match := re.match(rb"^#(\d+)\s+INITED\b", line):
                ready = time.monotonic()
                timer.start()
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


def run(command, log, stdout=None, progress=None, timer=None):
    with log.open("wb") as output, subprocess.Popen(
        command,
        stdout=subprocess.PIPE if progress else stdout or output,
        stderr=subprocess.STDOUT if progress else output,
        start_new_session=True,
    ) as process, ThreadPoolExecutor(1) as pool:
        # Drain output while the timeout covers Cargo, setup, replay and generation.
        if progress:
            capture = pool.submit(progress.capture, process.stdout, output, timer)
        try:
            code = process.wait(timeout=600)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            return "timed out"
        if progress:
            capture.result()
    return f"exit {code}" if code else "passed"


def matrix():
    import yaml

    path = Path(__file__).with_name("workflows") / "weekly-bolero.yml"
    job = yaml.safe_load(path.read_text())["jobs"]["properties"]
    return targets_by_name(job["strategy"]["matrix"]["include"])


def targets_by_name(entries):
    targets = {}
    for entry in entries:
        name, package, seconds = entry["test"], entry["package"], entry["seconds"]
        if package not in PACKAGES or not re.fullmatch(r"\w+(::\w+)*", name):
            raise SystemExit(f"Unexpected target: {entry}")
        if type(seconds) is not int or seconds <= 0:
            raise SystemExit(f"Invalid budget for {name}: {seconds}")
        if name in targets:
            raise SystemExit(f"Duplicate target: {name}")
        targets[name] = (package, seconds)
    if not targets:
        raise SystemExit("Empty weekly Bolero matrix")
    if len({name.replace("::", "__") for name in targets}) != len(targets):
        raise SystemExit("Bolero target directories overlap")
    return targets


def check_discovery(report, targets):
    raw = report / "targets.jsonl"
    log = report / "list.log"
    with raw.open("w") as output:
        result = run(
            BOLERO + ["list", "--workspace", "--sanitizer", "NONE"],
            log, stdout=output,
        )
    if result != "passed":
        if log.exists():
            print(log.read_text())
        raise SystemExit(f"Bolero discovery failed ({result})")

    expected = {(package, name) for name, (package, _) in targets.items()}
    found = set()
    for line in raw.read_text().splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        target = (entry["package"], entry["test"])
        if target in found:
            raise SystemExit(f"Duplicate discovered target: {target}")
        found.add(target)
    if found != expected:
        raise SystemExit(
            "Update .github/workflows/weekly-bolero.yml to match cargo bolero list.\n"
            f"Missing from matrix: {sorted(found - expected)}\n"
            f"Not discovered: {sorted(expected - found)}"
        )
    print(f"Weekly matrix matches all {len(found)} discovered Bolero targets.")


def seed_committed_corpus(slug, corpus, repo_root=REPO_ROOT):
    """Copy any committed __fuzz__/<slug>/corpus/ regressions into the run corpus."""
    seen = {
        hashlib.sha256(p.read_bytes()).digest()
        for p in corpus.iterdir()
        if p.is_file()
    }
    seeded = 0
    for base in (repo_root / "src", repo_root / "tests", repo_root / "cli"):
        if not base.is_dir():
            continue
        for committed in base.glob(f"**/__fuzz__/{slug}/corpus"):
            if not committed.is_dir():
                continue
            for path in committed.iterdir():
                if not path.is_file() or path.stat().st_size > MAX_BYTES:
                    continue
                data = path.read_bytes()
                digest = hashlib.sha256(data).digest()
                if digest in seen:
                    continue
                dest = corpus / path.name
                if dest.exists():
                    dest = corpus / digest.hex()[:16]
                dest.write_bytes(data)
                seen.add(digest)
                seeded += 1
    return seeded


def minimize_corpus(package, name, corpus, failures, log, tmp_root):
    """Minimize the corpus with libFuzzer -merge=1 while preserving coverage."""
    files = [p for p in corpus.iterdir() if p.is_file()]
    if len(files) < 2:
        return corpus
    minimized = tmp_root / "minimized"
    minimized.mkdir()
    control = tmp_root / "merge.txt"
    command = [
        *BOLERO, "test", "-p", package, "--sanitizer", "NONE", "--engine", "libfuzzer",
        "--timeout", "10s", "--max-input-length", str(MAX_BYTES),
        "--engine-args=-merge=1",
        f"--engine-args=-merge_control_file={control}",
        "--corpus-dir", minimized,
        f"--engine-args={corpus}",
        "--crashes-dir", failures, name,
    ]
    status = run(command, log)
    if status == "passed" and any(p.is_file() for p in minimized.iterdir()):
        return minimized
    return corpus


def snapshot(corpus, destination):
    # Keep every bounded input from the (minimized) corpus.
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


def low_throughput_warning(result):
    if result["status"] != "passed" or not result["generation_seconds"]:
        return None
    per_sec = result["generated"] / result["generation_seconds"]
    if per_sec < LOW_THROUGHPUT_PER_SEC:
        return f"`{result['test']}` ran at {per_sec:.1f} new inputs/s (< {LOW_THROUGHPUT_PER_SEC:.0f}/s)"
    return None


def summary_row(result):
    replay_rate = rate(result["replayed"], result["replay_seconds"])
    generation_rate = rate(result["generated"], result["generation_seconds"])
    return (
        f"| `{result['test']}` | {result['status']} | {result['seconds']} | "
        f"{result['elapsed_seconds']:.1f} | {result['runs']} | "
        f"{result['replayed']} | {result['replay_seconds']:.3f} | {replay_rate} | "
        f"{result['generated']} | {result['generation_seconds']:.2f} | {generation_rate} | "
        f"{result['before']} | {result['after']} | {result['saved']} |"
    )


def summarize(report, targets, rows, passed, errors=(), warnings=()):
    with (report / "targets.jsonl").open("w") as output:
        for name, (package, _) in targets.items():
            print(json.dumps({"package": package, "test": name}), file=output)
    count = len(targets)
    lines = [
        f"### Bolero results for {count} targets",
        "| Target | Result | Budget (s) | Elapsed (s) | Executions | Replayed | Replay (s) | "
        "Replay/s | After replay | Generation (s) | New/s | Corpus before | After | Saved |",
        "|---|---|" + "---:|" * 12,
        *(rows[name] for name in sorted(rows)),
        f"\n{passed} passed, {count - passed} failed or skipped.",
    ]
    print(lines[-1])
    for warning in warnings:
        print(f"warning: {warning}")
        lines.append(f"\n- Warning: {warning}")
    for error in errors:
        print(error)
        lines.append(f"\n- {error}")
    (report / "summary.md").write_text("\n".join(lines) + "\n")
    return int(bool(errors) or passed != count)


def merge(root, targets):
    report = root / "report"
    snapshot_dir = root / "snapshot"
    snapshot_dir.mkdir()
    rows = {}
    passed = 0
    errors = []
    warnings = []
    for name, (package, seconds) in targets.items():
        slug = name.replace("::", "__")
        artifact = root / "targets" / f"bolero-target-{slug}"
        logs = report / slug
        try:
            (artifact / "report").rename(logs)
            result = json.loads((logs / "result.json").read_text())
            if (result["package"], result["test"], result["seconds"]) != (package, name, seconds):
                raise ValueError("result does not match the weekly matrix")
            row = summary_row(result)
            if result["status"] == "passed":
                source = artifact / "snapshot" / slug
                if sum(p.is_file() for p in source.glob("*")) != result["saved"]:
                    raise ValueError("incomplete corpus")
                if result["saved"]:
                    source.rename(snapshot_dir / slug)
                passed += 1
                if warning := low_throughput_warning(result):
                    warnings.append(warning)
            rows[name] = row
        except (OSError, ValueError, KeyError, TypeError) as error:
            errors.append(f"{name}: {error}")
    return summarize(report, targets, rows, passed, errors, warnings)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directory", type=Path, help="fresh run directory, optionally containing corpus/"
    )
    parser.add_argument("--seconds", type=int, help="override the generation budget for every target")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare the matrix with cargo bolero list")
    mode.add_argument("--merge", action="store_true", help="combine weekly target artifacts")
    mode.add_argument("--target", nargs=2, metavar=("PACKAGE", "TEST"), help="run one matrix entry")
    args = parser.parse_args()
    root = args.directory.resolve()
    if (args.seconds is not None and args.seconds <= 0) or " " in str(root):
        parser.error("use a positive duration and a path without spaces")
    if args.seconds is not None and (args.check or args.merge):
        parser.error("--seconds is only for test runs")
    report = root / "report"
    report.mkdir(parents=True, exist_ok=True)
    if args.target:
        package, name = args.target
        if args.seconds is None:
            parser.error("--target requires --seconds")
        targets = targets_by_name([{"package": package, "test": name, "seconds": args.seconds}])
    else:
        targets = matrix()
    if args.check:
        return check_discovery(report, targets)
    if args.merge:
        return merge(root, targets)
    rows = {}
    passed = 0
    warnings = []
    for name, (package, budget) in targets.items():
        seconds = args.seconds or budget
        slug = name.replace("::", "__")
        corpus = root / "corpus" / slug
        failures = (report if args.target else report / slug) / "failures"
        log = failures.parent / "run.log"
        merge_log = failures.parent / "merge.log"
        corpus.mkdir(parents=True, exist_ok=True)
        failures.mkdir(parents=True)
        seed_committed_corpus(slug, corpus)
        before = sum(p.is_file() for p in corpus.iterdir())
        start = time.monotonic()
        progress = Progress()
        with TemporaryDirectory(dir=root) as tmp:
            tmp_path = Path(tmp)
            stop_file = tmp_path / "stop"
            command = [
                *BOLERO, "test", "-p", package, "--sanitizer", "NONE", "--engine", "libfuzzer",
                "--timeout", "10s", "--max-input-length", str(MAX_BYTES),
                # No other worker writes this corpus. Reload would replay seeds after INITED.
                "--engine-args=-reload=0", "--engine-args=-print_final_stats=1",
                f"--engine-args=-stop_file={stop_file}",
                "--corpus-dir", corpus, "--crashes-dir", failures, name,
            ]
            # libFuzzer checks for a nonempty file between mutation batches.
            timer = Timer(seconds, stop_file.write_bytes, args=(b"1",))
            try:
                status = run(command, log, progress=progress, timer=timer)
            finally:
                timer.cancel()
                if timer.is_alive():
                    timer.join()
            elapsed = time.monotonic() - start
            if status == "passed":
                status = progress.result(seconds, before)
            if status == "passed":
                after = sum(p.is_file() for p in corpus.iterdir())
                source = minimize_corpus(package, name, corpus, failures, merge_log, tmp_path)
                _, saved = snapshot(source, root / "snapshot" / slug)
                passed += 1
            else:
                after = sum(p.is_file() for p in corpus.iterdir())
                saved = 0
        result = {
            "package": package, "test": name, "seconds": seconds, "status": status,
            "elapsed_seconds": elapsed, **asdict(progress),
            "before": before, "after": after, "saved": saved,
        }
        metrics = json.dumps(result)
        print(metrics, flush=True)
        if args.target:
            (report / "result.json").write_text(metrics + "\n")
            return int(status != "passed")
        if warning := low_throughput_warning(result):
            warnings.append(warning)
        rows[name] = summary_row(result)
    return summarize(report, targets, rows, passed, warnings=warnings)


if __name__ == "__main__":
    raise SystemExit(main())
