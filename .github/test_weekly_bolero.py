import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

weekly = importlib.import_module("weekly-bolero")


class WeeklyBolero(unittest.TestCase):
    def test_timeout_stops_the_process_group(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(weekly.subprocess, "Popen") as popen,
            patch.object(weekly.os, "killpg") as killpg,
        ):
            process = popen.return_value.__enter__.return_value
            process.wait.side_effect = weekly.subprocess.TimeoutExpired(["cargo"], 600)
            self.assertEqual(weekly.run(["cargo"], Path(tmp) / "run.log"), "timed out")
            process.wait.assert_called_once_with(timeout=600)
            killpg.assert_called_once_with(process.pid, weekly.signal.SIGKILL)

    def test_matrix_rejects_invalid_entries(self):
        target = {"package": "actual-trash", "test": "tests::sample", "seconds": 120}
        for entries in (
            [], [target, target], [target, dict(target, test="tests__sample")],
            [dict(target, seconds=0)], [dict(target, seconds=True)],
        ):
            with self.subTest(entries=entries), self.assertRaises(SystemExit):
                weekly.targets_by_name(entries)

    def test_discovery_requires_exact_packages_and_names(self):
        targets = {"lib": ("actual-trash", 120), "cli": ("actual-trash-cli", 60)}
        lib = {"package": "actual-trash", "test": "lib"}
        cli = {"package": "actual-trash-cli", "test": "cli"}

        def run(command, log, stdout):
            self.assertIn("list", command)
            self.assertIn("--workspace", command)
            for entry in entries:
                print(json.dumps(entry), file=stdout)
            return "passed"

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(weekly, "run", run),
            patch("sys.stdout", new_callable=io.StringIO),
        ):
            entries = [cli, lib]
            weekly.check_discovery(Path(tmp), targets)
            for entries, message in [
                ([], "Not discovered.*lib"),
                ([lib], "Not discovered.*cli"),
                ([lib, cli, dict(lib, test="new")], "Missing from matrix.*new"),
                ([lib, dict(cli, package="actual-trash")], "Not discovered.*actual-trash-cli"),
                ([lib, cli, cli], "Duplicate discovered target"),
            ]:
                with self.subTest(entries=entries), self.assertRaisesRegex(SystemExit, message):
                    weekly.check_discovery(Path(tmp), targets)

    def test_matrix_merges_only_complete_passing_targets(self):
        targets = {"tests::long": ("actual-trash", 180), "short": ("actual-trash-cli", 60)}

        def run(command, log, progress=None, timer=None):
            name = command[-1]
            package, seconds = targets[name]
            self.assertEqual(command[command.index("-p") + 1], package)
            self.assertNotIn("-T", command)
            if "--engine-args=-merge=1" in command:
                return "passed"
            self.assertIn("--engine-args=-reload=0", command)
            self.assertEqual(command[command.index("--timeout") + 1], "10s")
            self.assertEqual(timer.interval, seconds)
            log.write_text(name)
            if scenario == "failed" and name == "short":
                (log.parent / "failures" / "crash").write_bytes(b"failure")
                return "exit 1"
            corpus = command[command.index("--corpus-dir") + 1]
            (corpus / "input").write_text(name)
            progress.runs = 2 + seconds * 2
            progress.generated = seconds * 2
            progress.generation_seconds = seconds
            return "passed"

        def invoke(directory, *args):
            with patch("sys.argv", ["weekly-bolero.py", str(directory), *args]):
                return weekly.main()

        for scenario in ("passed", "failed", "missing", "truncated", "mismatched", "incomplete"):
            with (
                self.subTest(scenario=scenario),
                tempfile.TemporaryDirectory() as tmp,
                patch.object(weekly, "run", run),
                patch("sys.stdout", new_callable=io.StringIO),
            ):
                root = Path(tmp)
                first = root / "targets/bolero-target-tests__long"
                second = root / "targets/bolero-target-short"
                code = invoke(first, "--target", "actual-trash", "tests::long", "--seconds", "180")
                self.assertEqual(code, 0)
                metrics = json.loads((first / "report/result.json").read_text())
                self.assertEqual(metrics["status"], "passed")
                self.assertEqual(metrics["generated"], 360)
                self.assertEqual(metrics["generation_seconds"], 180)
                self.assertNotIn("row", metrics)
                self.assertFalse((first / "report/summary.md").exists())
                self.assertFalse((first / "report/targets.jsonl").exists())
                if scenario != "missing":
                    code = invoke(second, "--target", "actual-trash-cli", "short", "--seconds", "60")
                    self.assertEqual(code, int(scenario == "failed"))
                if scenario == "truncated":
                    (second / "snapshot/short/input").unlink()
                if scenario == "mismatched":
                    wrong = (first / "report/result.json").read_bytes()
                    (second / "report/result.json").write_bytes(wrong)
                if scenario == "incomplete":
                    path = second / "report/result.json"
                    metrics = json.loads(path.read_text())
                    del metrics["generated"]
                    path.write_text(json.dumps(metrics))

                with patch.object(weekly, "matrix", return_value=targets):
                    self.assertEqual(invoke(root, "--merge"), int(scenario != "passed"))
                snapshot = root / "snapshot"
                self.assertEqual((snapshot / "tests__long/input").read_text(), "tests::long")
                self.assertEqual((snapshot / "short").exists(), scenario == "passed")
                report = root / "report"
                self.assertEqual((report / "tests__long/run.log").read_text(), "tests::long")
                self.assertEqual(
                    [json.loads(line) for line in (report / "targets.jsonl").read_text().splitlines()],
                    [{"package": package, "test": name} for name, (package, _) in targets.items()],
                )
                summary = (report / "summary.md").read_text()
                self.assertIn("Bolero results for 2 targets", summary)
                self.assertIn("| 362 | 0 | 0.000 | — | 360 | 180.00 | 2.0 | 0 | 1 | 1 |", summary)
                self.assertIn("Warning: `tests::long` ran at 2.0 new inputs/s", summary)
                if scenario == "passed":
                    self.assertIn("2 passed, 0 failed", summary)
                    self.assertEqual(summary.count("| `"), 2)
                if scenario == "failed":
                    self.assertIn("1 passed, 1 failed", summary)
                    self.assertIn("| `short` | exit 1 |", summary)
                    self.assertEqual((report / "short/failures/crash").read_bytes(), b"failure")
                if scenario == "incomplete":
                    self.assertIn("short: 'generated'", summary)

    def test_empty_corpus_requires_final_statistics(self):
        startup = b"INFO: A corpus is not provided\n#2 INITED\n#122 DONE\n"
        for stats, expected in [
            (b"", "missing engine statistics"),
            (b"stat::number_of_executed_units: 122\n", "passed"),
        ]:
            progress = weekly.Progress()
            timer = Mock()
            with patch.object(weekly.time, "monotonic", side_effect=[20, 140]):
                progress.capture(io.BytesIO(startup + stats), io.BytesIO(), timer)
            timer.start.assert_called_once_with()
            self.assertEqual(progress.replayed, 0)
            self.assertEqual(progress.result(120, 0), expected)

    def test_snapshot_keeps_all_bounded_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            snapshot = Path(tmp) / "snapshot"
            corpus.mkdir()
            for i in range(392):
                (corpus / str(i)).write_bytes(str(i).encode())
            (corpus / "limit").write_bytes(b"x" * 4096)
            (corpus / "oversize").write_bytes(b"y" * 4097)
            self.assertEqual(weekly.snapshot(corpus, snapshot), (394, 393))
            self.assertFalse((snapshot / "oversize").exists())
            for path in corpus.iterdir():
                if path.name != "oversize":
                    self.assertEqual((snapshot / path.name).read_bytes(), path.read_bytes())

    def test_seed_committed_corpus_copies_bounded_regressions(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            committed = repo / "src/chunks/__fuzz__/chunks__properties__sample/corpus"
            committed.mkdir(parents=True)
            (committed / "reg1").write_bytes(b"abc")
            (committed / "dup_content").write_bytes(b"keep")
            (committed / "oversize").write_bytes(b"x" * (weekly.MAX_BYTES + 1))
            corpus = Path(tmp) / "corpus"
            corpus.mkdir()
            (corpus / "existing").write_bytes(b"keep")
            seeded = weekly.seed_committed_corpus("chunks__properties__sample", corpus, repo_root=repo)
            self.assertEqual(seeded, 1)
            self.assertEqual((corpus / "reg1").read_bytes(), b"abc")
            self.assertFalse((corpus / "dup_content").exists())
            self.assertFalse((corpus / "oversize").exists())
            self.assertEqual((corpus / "existing").read_bytes(), b"keep")

    def test_minimize_corpus_uses_merge_and_falls_back_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "corpus"
            failures = root / "failures"
            corpus.mkdir()
            failures.mkdir()
            (corpus / "a").write_bytes(b"1")
            (corpus / "b").write_bytes(b"2")

            def merge_ok(command, log):
                self.assertIn("--engine-args=-merge=1", command)
                dest = command[command.index("--corpus-dir") + 1]
                (dest / "a").write_bytes(b"1")
                return "passed"

            with patch.object(weekly, "run", merge_ok):
                tmp_ok = root / "t1"
                tmp_ok.mkdir()
                out = weekly.minimize_corpus(
                    "actual-trash", "sample", corpus, failures, root / "m1.log", tmp_ok
                )
                self.assertEqual([p.name for p in out.iterdir()], ["a"])

            with patch.object(weekly, "run", return_value="exit 1"):
                tmp_fail = root / "t2"
                tmp_fail.mkdir()
                out = weekly.minimize_corpus(
                    "actual-trash", "sample", corpus, failures, root / "m2.log", tmp_fail
                )
                self.assertEqual(out, corpus)

    def test_failed_run_saves_only_passing_targets(self):
        targets = {name: ("actual-trash", 2) for name in ("crash", "slow", "tests::ok")}

        def run(command, log, progress=None, timer=None):
            if "--engine-args=-merge=1" in command:
                dest = command[command.index("--corpus-dir") + 1]
                src = Path(
                    next(a for a in command if str(a).startswith("--engine-args=") and "corpus" in str(a))
                    .removeprefix("--engine-args=")
                )
                for p in src.iterdir():
                    (dest / p.name).write_bytes(p.read_bytes())
                return "passed"
            corpus = command[command.index("--corpus-dir") + 1]
            (corpus / "new").write_bytes(b"new input")
            if command[-1] == "crash":
                (log.parent / "failures" / "reproducer").write_bytes(b"failure")
                return "exit 1"
            progress.replayed = 1
            progress.generation_seconds = 2
            progress.generated = 1 if command[-1] == "slow" else 30
            progress.runs = 2 + progress.generated
            return "passed"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("crash", "slow", "tests__ok"):
                corpus = root / "corpus" / name
                corpus.mkdir(parents=True)
                (corpus / "seed").write_bytes(b"seed")
            with (
                patch("sys.argv", ["weekly-bolero.py", tmp]),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(weekly, "matrix", return_value=targets),
                patch.object(weekly, "run", run),
            ):
                self.assertEqual(weekly.main(), 1)
            snapshot = root / "snapshot"
            self.assertEqual(list(snapshot.iterdir()), [snapshot / "tests__ok"])
            self.assertEqual((snapshot / "tests__ok/seed").read_bytes(), b"seed")
            self.assertEqual((snapshot / "tests__ok/new").read_bytes(), b"new input")
            report = root / "report"
            self.assertEqual((report / "crash/failures/reproducer").read_bytes(), b"failure")
            summary = (report / "summary.md").read_text()
            self.assertIn("| `slow` | insufficient generation |", summary)
            self.assertEqual(summary.count("| 1 | 2 | 0 |\n"), 2)
            self.assertIn("1 passed, 2 failed or skipped.", summary)
            self.assertNotIn("Warning:", summary)

    def test_generation_excludes_replay_and_startup(self):
        for seconds, new, expected in [
            (60, 120, "passed"),
            (59, 10000, "insufficient generation"),
            (61, 119, "insufficient generation"),
            (120, 1, "insufficient generation"),
        ]:
            with self.subTest(seconds=seconds, new=new):
                progress = weekly.Progress()
                timer = Mock()

                def stream():
                    yield b"INFO: seed corpus: files: 392\n"
                    timer.start.assert_not_called()
                    yield b"#393\tINITED cov: 100\n"
                    timer.start.assert_called_once_with()
                    yield f"#{393 + new}\tDONE cov: 200\n".encode()
                    yield f"stat::number_of_executed_units: {393 + new}\n".encode()

                with patch.object(weekly.time, "monotonic", side_effect=[10, 30, 30 + seconds]):
                    progress.capture(stream(), io.BytesIO(), timer)
                self.assertEqual(progress.replayed, 392)
                self.assertEqual(progress.replay_seconds, 20)
                self.assertEqual(progress.generated, new)
                self.assertEqual(progress.generation_seconds, seconds)
                self.assertEqual(progress.result(120, 392), expected)
                self.assertEqual(progress.result(120, 393), "incomplete corpus replay")

    def test_stop_file_and_timer_cleanup(self):
        def run(command, log, progress=None, timer=None):
            nonlocal stop_file
            if "--engine-args=-merge=1" in command:
                return "passed"
            prefix = "--engine-args=-stop_file="
            flag = next(arg for arg in command if str(arg).startswith(prefix))
            stop_file = Path(flag.removeprefix(prefix))
            self.assertFalse(stop_file.exists())
            if crash:
                timer.start()
                return "exit 1"
            timer.interval = 0
            data = (b"INFO: seed corpus: files: 1\n#2 INITED\n#230 DONE\n"
                    b"stat::number_of_executed_units: 230\n")
            with patch.object(weekly.time, "monotonic", side_effect=[0, 107, 287]):
                progress.capture(io.BytesIO(data), io.BytesIO(), timer)
            timer.join()
            self.assertEqual(stop_file.read_bytes(), b"1")
            self.assertEqual(progress.replay_seconds, 107)
            self.assertEqual(progress.generation_seconds, 180)
            return "passed"

        stop_file = None
        for crash in (False, True):
            with (
                self.subTest(crash=crash),
                tempfile.TemporaryDirectory() as tmp,
                patch("sys.argv", ["weekly-bolero.py", tmp]),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(weekly, "matrix", return_value={"sample": ("actual-trash", 180)}),
                patch.object(weekly, "run", side_effect=run) as runner,
            ):
                corpus = Path(tmp) / "corpus/sample"
                corpus.mkdir(parents=True)
                (corpus / "seed").write_bytes(b"seed")
                self.assertEqual(weekly.main(), int(crash))
                self.assertFalse(runner.call_args.kwargs["timer"].is_alive())
                self.assertFalse(stop_file.exists())


if __name__ == "__main__":
    unittest.main()
