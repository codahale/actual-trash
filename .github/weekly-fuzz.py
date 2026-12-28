"""Run the same bounded cargo-fuzz checks locally and in GitHub Actions."""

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

FUZZ = ["cargo", "+nightly", "fuzz"]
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
    initial_cov: int = 0
    final_cov: int = 0
    initial_ft: int = 0
    final_ft: int = 0
    peak_rss_mb: int = 0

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
                if cov := re.search(rb"\bcov:\s*(\d+)", line):
                    self.initial_cov = int(cov[1])
                if ft := re.search(rb"\bft:\s*(\d+)", line):
                    self.initial_ft = int(ft[1])
                if start is not None:
                    self.replay_seconds = ready - start
                    # Exclude the empty callback. With no seed corpus the
                    # synthetic startup input also stays out of both rates.
                    self.replayed = initial - 1
            elif ready is not None and re.match(rb"^#\d+\s+DONE\b", line):
                self.generation_seconds = time.monotonic() - ready
                if cov := re.search(rb"\bcov:\s*(\d+)", line):
                    self.final_cov = int(cov[1])
                if ft := re.search(rb"\bft:\s*(\d+)", line):
                    self.final_ft = int(ft[1])
            elif match := re.match(rb"stat::number_of_executed_units:\s*(\d+)", line):
                self.runs = int(match[1])
                if initial is not None:
                    self.generated = max(0, self.runs - initial)
            elif match := re.match(rb"stat::peak_rss_mb:\s*(\d+)", line):
                self.peak_rss_mb = int(match[1])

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
        cwd=REPO_ROOT,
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

    path = Path(__file__).with_name("workflows") / "weekly-fuzz.yml"
    job = yaml.safe_load(path.read_text())["jobs"]["fuzz"]
    return targets_by_name(job["strategy"]["matrix"]["include"])


@dataclass(frozen=True)
class TargetConfig:
    seconds: int
    max_len: int = MAX_BYTES
    min_rate: float = LOW_THROUGHPUT_PER_SEC


def targets_by_name(entries):
    targets = {}
    for entry in entries:
        name, seconds = entry["target"], entry["seconds"]
        max_len = entry.get("max_len", MAX_BYTES)
        min_rate = entry.get("min_rate", LOW_THROUGHPUT_PER_SEC)
        if not isinstance(name, str) or not re.fullmatch(r"\w+", name):
            raise SystemExit(f"Unexpected target: {entry}")
        if type(seconds) is not int or seconds <= 0:
            raise SystemExit(f"Invalid budget for {name}: {seconds}")
        if type(max_len) is not int or max_len <= 0:
            raise SystemExit(f"Invalid max_len for {name}: {max_len}")
        if type(min_rate) not in (int, float) or min_rate < 0:
            raise SystemExit(f"Invalid min_rate for {name}: {min_rate}")
        if name in targets:
            raise SystemExit(f"Duplicate target: {name}")
        targets[name] = TargetConfig(seconds, max_len, float(min_rate))
    if not targets:
        raise SystemExit("Empty weekly fuzz matrix")
    return targets


def check_discovery(report, targets):
    raw = report / "targets.txt"
    log = report / "list.log"
    with raw.open("w") as output:
        result = run(FUZZ + ["list"], log, stdout=output)
    if result != "passed":
        if log.exists():
            print(log.read_text())
        raise SystemExit(f"cargo-fuzz discovery failed ({result})")

    expected = set(targets)
    found = set()
    for line in raw.read_text().splitlines():
        name = line.strip()
        if not name:
            continue
        if name in found:
            raise SystemExit(f"Duplicate discovered target: {name}")
        found.add(name)
    if found != expected:
        raise SystemExit(
            "Update .github/workflows/weekly-fuzz.yml to match cargo +nightly fuzz list.\n"
            f"Missing from matrix: {sorted(found - expected)}\n"
            f"Not discovered: {sorted(expected - found)}"
        )
    print(f"Weekly matrix matches all {len(found)} discovered fuzz targets.")


def target_dict(target, repo_root=REPO_ROOT):
    """Return fuzz/dicts/<target>.dict if committed for this target."""
    path = repo_root / "fuzz" / "dicts" / f"{target}.dict"
    return path if path.is_file() else None


def seed_committed_corpus(target, corpus, max_bytes=MAX_BYTES, repo_root=REPO_ROOT):
    """Copy any committed fuzz/corpus/<target>/ regressions into the run corpus."""
    committed = repo_root / "fuzz" / "corpus" / target
    if not committed.is_dir():
        return 0
    seen = {
        hashlib.sha256(p.read_bytes()).digest()
        for p in corpus.iterdir()
        if p.is_file()
    }
    seeded = 0
    for path in committed.iterdir():
        if not path.is_file() or path.stat().st_size > max_bytes:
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


def minimize_corpus(target, corpus, failures, log, tmp_root, max_bytes=MAX_BYTES):
    """Minimize the corpus with libFuzzer -merge=1 while preserving coverage."""
    files = [p for p in corpus.iterdir() if p.is_file()]
    if len(files) < 2:
        return corpus
    minimized = tmp_root / "minimized"
    minimized.mkdir()
    control = tmp_root / "merge.txt"
    command = [
        *FUZZ, "run", target, str(minimized), str(corpus), "--",
        "-merge=1",
        f"-merge_control_file={control}",
        f"-max_len={max_bytes}",
        "-timeout=10",
        f"-artifact_prefix={failures}/",
    ]
    status = run(command, log)
    if status == "passed" and any(p.is_file() for p in minimized.iterdir()):
        return minimized
    return corpus


def snapshot(corpus, destination, max_bytes=MAX_BYTES):
    # Keep every bounded input from the (minimized) corpus.
    destination.mkdir(parents=True)
    files = [p for p in corpus.iterdir() if p.is_file()]
    saved = 0
    for path in files:
        if path.stat().st_size <= max_bytes:
            (destination / path.name).write_bytes(path.read_bytes())
            saved += 1
    return len(files), saved


def rate(count, seconds):
    return f"{count / seconds:.1f}" if seconds and count else "—"


def low_throughput_warning(result, threshold=LOW_THROUGHPUT_PER_SEC):
    if threshold <= 0 or result["status"] != "passed" or not result["generation_seconds"]:
        return None
    per_sec = result["generated"] / result["generation_seconds"]
    if per_sec < threshold:
        return f"`{result['target']}` ran at {per_sec:.1f} new inputs/s (< {threshold:g}/s)"
    return None


def metric_range(initial, final):
    if not initial and not final:
        return "—"
    if initial:
        return f"{initial}->{final}"
    return str(final)


def summary_row(result):
    replay_rate = rate(result["replayed"], result["replay_seconds"])
    generation_rate = rate(result["generated"], result["generation_seconds"])
    cov = metric_range(result.get("initial_cov", 0), result.get("final_cov", 0))
    ft = metric_range(result.get("initial_ft", 0), result.get("final_ft", 0))
    rss = str(result["peak_rss_mb"]) if result.get("peak_rss_mb") else "—"
    return (
        f"| `{result['target']}` | {result['status']} | {result['seconds']} | "
        f"{result['elapsed_seconds']:.1f} | {result['runs']} | "
        f"{result['replayed']} | {result['replay_seconds']:.3f} | {replay_rate} | "
        f"{result['generated']} | {result['generation_seconds']:.2f} | {generation_rate} | "
        f"{cov} | {ft} | {rss} | "
        f"{result['before']} | {result['after']} | {result['saved']} |"
    )


def summarize(report, targets, rows, passed, errors=(), warnings=()):
    with (report / "targets.jsonl").open("w") as output:
        for name in targets:
            print(json.dumps({"target": name}), file=output)
    count = len(targets)
    lines = [
        f"### Fuzz results for {count} targets",
        "| Target | Result | Budget (s) | Elapsed (s) | Executions | Replayed | Replay (s) | "
        "Replay/s | After replay | Generation (s) | New/s | Cov | Ft | RSS (MB) | Corpus before | After | Saved |",
        "|---|---|" + "---:|" * 15,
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
    for name, config in targets.items():
        artifact = root / "targets" / f"fuzz-target-{name}"
        logs = report / name
        try:
            (artifact / "report").rename(logs)
            result = json.loads((logs / "result.json").read_text())
            if (result["target"], result["seconds"]) != (name, config.seconds):
                raise ValueError("result does not match the weekly matrix")
            row = summary_row(result)
            if result["status"] == "passed":
                source = artifact / "snapshot" / name
                if sum(p.is_file() for p in source.glob("*")) != result["saved"]:
                    raise ValueError("incomplete corpus")
                if result["saved"]:
                    source.rename(snapshot_dir / name)
                passed += 1
                if warning := low_throughput_warning(result, config.min_rate):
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
    parser.add_argument("--max-len", type=int, help="override the maximum input length in bytes")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="compare the matrix with cargo +nightly fuzz list")
    mode.add_argument("--merge", action="store_true", help="combine weekly target artifacts")
    mode.add_argument("--target", metavar="TARGET", help="run one matrix entry")
    args = parser.parse_args()
    root = args.directory.resolve()
    if (args.seconds is not None and args.seconds <= 0) or (
        args.max_len is not None and args.max_len <= 0
    ) or " " in str(root):
        parser.error("use positive durations/lengths and a path without spaces")
    if (args.seconds is not None or args.max_len is not None) and (args.check or args.merge):
        parser.error("--seconds and --max-len are only for test runs")
    report = root / "report"
    report.mkdir(parents=True, exist_ok=True)
    if args.target:
        if args.seconds is None:
            parser.error("--target requires --seconds")
        entry = {"target": args.target, "seconds": args.seconds}
        if args.max_len is not None:
            entry["max_len"] = args.max_len
        targets = targets_by_name([entry])
    else:
        targets = matrix()
    if args.check:
        return check_discovery(report, targets)
    if args.merge:
        return merge(root, targets)
    rows = {}
    passed = 0
    warnings = []
    for name, config in targets.items():
        seconds = args.seconds or config.seconds
        max_len = args.max_len or config.max_len
        corpus = root / "corpus" / name
        failures = (report if args.target else report / name) / "failures"
        log = failures.parent / "run.log"
        merge_log = failures.parent / "merge.log"
        corpus.mkdir(parents=True, exist_ok=True)
        failures.mkdir(parents=True)
        seed_committed_corpus(name, corpus, max_bytes=max_len)
        before = sum(p.is_file() for p in corpus.iterdir())
        start = time.monotonic()
        progress = Progress()
        with TemporaryDirectory(dir=root) as tmp:
            tmp_path = Path(tmp)
            stop_file = tmp_path / "stop"
            command = [
                *FUZZ, "run", name, str(corpus), "--",
                f"-max_len={max_len}",
                "-timeout=10",
                # No other worker writes this corpus. Reload would replay seeds after INITED.
                "-reload=0",
                "-print_final_stats=1",
                f"-stop_file={stop_file}",
                f"-artifact_prefix={failures}/",
            ]
            if dictionary := target_dict(name):
                command.append(f"-dict={dictionary}")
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
                source = minimize_corpus(name, corpus, failures, merge_log, tmp_path, max_bytes=max_len)
                _, saved = snapshot(source, root / "snapshot" / name, max_bytes=max_len)
                passed += 1
            else:
                after = sum(p.is_file() for p in corpus.iterdir())
                saved = 0
        result = {
            "target": name, "seconds": seconds, "status": status,
            "elapsed_seconds": elapsed, **asdict(progress),
            "before": before, "after": after, "saved": saved,
        }
        metrics = json.dumps(result)
        print(metrics, flush=True)
        if args.target:
            (report / "result.json").write_text(metrics + "\n")
            return int(status != "passed")
        if warning := low_throughput_warning(result, config.min_rate):
            warnings.append(warning)
        rows[name] = summary_row(result)
    return summarize(report, targets, rows, passed, warnings=warnings)


if __name__ == "__main__":
    raise SystemExit(main())
