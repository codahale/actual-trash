import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

weekly = importlib.import_module("weekly-fuzz")


class WeeklyFuzz(unittest.TestCase):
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
        target = {"target": "sample", "seconds": 120}
        for entries in (
            [], [target, target], [dict(target, target="bad/name")],
            [dict(target, seconds=0)], [dict(target, seconds=True)],
            [dict(target, max_len=0)], [dict(target, max_len=True)],
            [dict(target, min_rate=-1)], [dict(target, min_rate=True)],
            [dict(target, min_rate="fast")],
        ):
            with self.subTest(entries=entries), self.assertRaises(SystemExit):
                weekly.targets_by_name(entries)
        self.assertEqual(
            weekly.targets_by_name([
                target,
                {"target": "wide", "seconds": 60, "max_len": 65536, "min_rate": 2},
                {"target": "quiet", "seconds": 60, "min_rate": 0},
            ]),
            {
                "sample": weekly.TargetConfig(120, 4096, 10.0),
                "wide": weekly.TargetConfig(60, 65536, 2.0),
                "quiet": weekly.TargetConfig(60, 4096, 0.0),
            },
        )

    def test_low_throughput_warning_respects_per_target_min_rate(self):
        result = {"target": "slow_ok", "status": "passed", "generated": 480, "generation_seconds": 100.0}
        self.assertEqual(
            weekly.low_throughput_warning(result),
            "`slow_ok` ran at 4.8 new inputs/s (< 10/s)",
        )
        self.assertIsNone(weekly.low_throughput_warning(result, 2.0))
        self.assertIsNone(weekly.low_throughput_warning(result, 0.0))
        self.assertEqual(
            weekly.low_throughput_warning(result, 5.0),
            "`slow_ok` ran at 4.8 new inputs/s (< 5/s)",
        )

    def test_discovery_requires_exact_names(self):
        targets = {
            "first": weekly.TargetConfig(120, 4096),
            "second": weekly.TargetConfig(60, 65536),
        }

        def run(command, log, stdout):
            self.assertEqual(command, ["cargo", "+nightly", "fuzz", "list"])
            for name in entries:
                print(name, file=stdout)
            return "passed"

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(weekly, "run", run),
            patch("sys.stdout", new_callable=io.StringIO),
        ):
            entries = ["second", "first"]
            weekly.check_discovery(Path(tmp), targets)
            for entries, message in [
                ([], "Not discovered.*first"),
                (["first"], "Not discovered.*second"),
                (["first", "second", "extra"], "Missing from matrix.*extra"),
                (["first", "second", "second"], "Duplicate discovered target"),
            ]:
                with self.subTest(entries=entries), self.assertRaisesRegex(SystemExit, message):
                    weekly.check_discovery(Path(tmp), targets)

    def test_matrix_merges_only_complete_passing_targets(self):
        targets = {
            "long_target": weekly.TargetConfig(180, 4096),
            "short": weekly.TargetConfig(60, 65536, 2.0),
        }

        def run(command, log, progress=None, timer=None):
            name = command[command.index("run") + 1]
            config = targets[name]
            seconds, max_len = config.seconds, config.max_len
            if "-merge=1" in command:
                self.assertIn(f"-max_len={max_len}", command)
                return "passed"
            self.assertIn(f"-max_len={max_len}", command)
            self.assertIn("-reload=0", command)
            self.assertIn("-timeout=10", command)
            self.assertEqual(timer.interval, seconds)
            log.write_text(name)
            if scenario == "failed" and name == "short":
                (log.parent / "failures" / "crash").write_bytes(b"failure")
                return "exit 1"
            corpus = Path(command[command.index("run") + 2])
            (corpus / "input").write_text(name)
            progress.runs = 2 + seconds * 2
            progress.generated = seconds * 2
            progress.generation_seconds = seconds
            return "passed"

        def invoke(directory, *args):
            with patch("sys.argv", ["weekly-fuzz.py", str(directory), *args]):
                return weekly.main()

        for scenario in ("passed", "failed", "missing", "truncated", "mismatched", "incomplete"):
            with (
                self.subTest(scenario=scenario),
                tempfile.TemporaryDirectory() as tmp,
                patch.object(weekly, "run", run),
                patch("sys.stdout", new_callable=io.StringIO),
            ):
                root = Path(tmp)
                first = root / "targets/fuzz-target-long_target"
                second = root / "targets/fuzz-target-short"
                code = invoke(first, "--target", "long_target", "--seconds", "180")
                self.assertEqual(code, 0)
                metrics = json.loads((first / "report/result.json").read_text())
                self.assertEqual(metrics["status"], "passed")
                self.assertEqual(metrics["generated"], 360)
                self.assertEqual(metrics["generation_seconds"], 180)
                self.assertNotIn("row", metrics)
                self.assertFalse((first / "report/summary.md").exists())
                self.assertFalse((first / "report/targets.jsonl").exists())
                if scenario != "missing":
                    code = invoke(second, "--target", "short", "--seconds", "60", "--max-len", "65536")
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
                self.assertEqual((snapshot / "long_target/input").read_text(), "long_target")
                self.assertEqual((snapshot / "short").exists(), scenario == "passed")
                report = root / "report"
                self.assertEqual((report / "long_target/run.log").read_text(), "long_target")
                self.assertEqual(
                    [json.loads(line) for line in (report / "targets.jsonl").read_text().splitlines()],
                    [{"target": name} for name in targets],
                )
                summary = (report / "summary.md").read_text()
                self.assertIn("Fuzz results for 2 targets", summary)
                self.assertIn(
                    "| 362 | 0 | 0.000 | — | 360 | 180.00 | 2.0 | — | — | — | 0 | 1 | 1 |",
                    summary,
                )
                self.assertIn("Warning: `long_target` ran at 2.0 new inputs/s", summary)
                self.assertNotIn("Warning: `short`", summary)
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
            committed = repo / "fuzz/corpus/sample"
            committed.mkdir(parents=True)
            (committed / "reg1").write_bytes(b"abc")
            (committed / "dup_content").write_bytes(b"keep")
            (committed / "oversize").write_bytes(b"x" * (weekly.MAX_BYTES + 1))
            corpus = Path(tmp) / "corpus"
            corpus.mkdir()
            (corpus / "existing").write_bytes(b"keep")
            seeded = weekly.seed_committed_corpus("sample", corpus, repo_root=repo)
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
                self.assertIn("-merge=1", command)
                dest = Path(command[command.index("run") + 2])
                (dest / "a").write_bytes(b"1")
                return "passed"

            with patch.object(weekly, "run", merge_ok):
                tmp_ok = root / "t1"
                tmp_ok.mkdir()
                out = weekly.minimize_corpus("sample", corpus, failures, root / "m1.log", tmp_ok)
                self.assertEqual([p.name for p in out.iterdir()], ["a"])

            with patch.object(weekly, "run", return_value="exit 1"):
                tmp_fail = root / "t2"
                tmp_fail.mkdir()
                out = weekly.minimize_corpus("sample", corpus, failures, root / "m2.log", tmp_fail)
                self.assertEqual(out, corpus)

    def test_failed_run_saves_only_passing_targets(self):
        targets = {name: weekly.TargetConfig(2, 4096) for name in ("crash", "slow", "ok_target")}

        def run(command, log, progress=None, timer=None):
            name = command[command.index("run") + 1]
            if "-merge=1" in command:
                dest = Path(command[command.index("run") + 2])
                src = Path(command[command.index("run") + 3])
                for p in src.iterdir():
                    (dest / p.name).write_bytes(p.read_bytes())
                return "passed"
            corpus = Path(command[command.index("run") + 2])
            (corpus / "new").write_bytes(b"new input")
            if name == "crash":
                (log.parent / "failures" / "reproducer").write_bytes(b"failure")
                return "exit 1"
            progress.replayed = 1
            progress.generation_seconds = 2
            progress.generated = 1 if name == "slow" else 30
            progress.runs = 2 + progress.generated
            return "passed"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("crash", "slow", "ok_target"):
                corpus = root / "corpus" / name
                corpus.mkdir(parents=True)
                (corpus / "seed").write_bytes(b"seed")
            with (
                patch("sys.argv", ["weekly-fuzz.py", tmp]),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(weekly, "matrix", return_value=targets),
                patch.object(weekly, "run", run),
            ):
                self.assertEqual(weekly.main(), 1)
            snapshot = root / "snapshot"
            self.assertEqual(list(snapshot.iterdir()), [snapshot / "ok_target"])
            self.assertEqual((snapshot / "ok_target/seed").read_bytes(), b"seed")
            self.assertEqual((snapshot / "ok_target/new").read_bytes(), b"new input")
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
                    yield b"#393\tINITED cov: 100 ft: 250 corp: 10/1Kb\n"
                    timer.start.assert_called_once_with()
                    yield f"#{393 + new}\tDONE cov: 200 ft: 512 corp: 14/2Kb\n".encode()
                    yield f"stat::number_of_executed_units: {393 + new}\n".encode()
                    yield b"stat::peak_rss_mb: 148\n"

                with patch.object(weekly.time, "monotonic", side_effect=[10, 30, 30 + seconds]):
                    progress.capture(stream(), io.BytesIO(), timer)
                self.assertEqual(progress.replayed, 392)
                self.assertEqual(progress.replay_seconds, 20)
                self.assertEqual(progress.generated, new)
                self.assertEqual(progress.generation_seconds, seconds)
                self.assertEqual(progress.initial_cov, 100)
                self.assertEqual(progress.final_cov, 200)
                self.assertEqual(progress.initial_ft, 250)
                self.assertEqual(progress.final_ft, 512)
                self.assertEqual(progress.peak_rss_mb, 148)
                self.assertEqual(progress.result(120, 392), expected)
                self.assertEqual(progress.result(120, 393), "incomplete corpus replay")

    def test_stop_file_and_timer_cleanup(self):
        def run(command, log, progress=None, timer=None):
            nonlocal stop_file
            if "-merge=1" in command:
                return "passed"
            prefix = "-stop_file="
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
                patch("sys.argv", ["weekly-fuzz.py", tmp]),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(weekly, "matrix", return_value={"sample": weekly.TargetConfig(180, 4096)}),
                patch.object(weekly, "run", side_effect=run) as runner,
            ):
                corpus = Path(tmp) / "corpus/sample"
                corpus.mkdir(parents=True)
                (corpus / "seed").write_bytes(b"seed")
                self.assertEqual(weekly.main(), int(crash))
                self.assertFalse(runner.call_args.kwargs["timer"].is_alive())
                self.assertFalse(stop_file.exists())

    def test_target_dict_passed_only_when_committed(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            dicts = repo / "fuzz/dicts"
            dicts.mkdir(parents=True)
            dict_path = dicts / "with_dict.dict"
            dict_path.write_text('"tag0"="\\x00"\n')
            self.assertEqual(weekly.target_dict("with_dict", repo_root=repo), dict_path)
            self.assertIsNone(weekly.target_dict("no_dict", repo_root=repo))

            seen = []

            def run(command, log, progress=None, timer=None):
                seen.append(command)
                if "-merge=1" in command:
                    return "passed"
                progress.runs = 20
                progress.generated = 19
                progress.generation_seconds = 2
                progress.initial_cov = 40
                progress.final_cov = 75
                progress.initial_ft = 80
                progress.final_ft = 130
                progress.peak_rss_mb = 96
                return "passed"

            orig_target_dict = weekly.target_dict
            run_dir = Path(tmp) / "run"
            with (
                patch("sys.argv", ["weekly-fuzz.py", str(run_dir)]),
                patch("sys.stdout", new_callable=io.StringIO),
                patch.object(
                    weekly,
                    "matrix",
                    return_value={
                        "with_dict": weekly.TargetConfig(2, 4096),
                        "no_dict": weekly.TargetConfig(2, 4096),
                    },
                ),
                patch.object(
                    weekly,
                    "target_dict",
                    side_effect=lambda name: orig_target_dict(name, repo_root=repo),
                ),
                patch.object(weekly, "run", side_effect=run),
            ):
                self.assertEqual(weekly.main(), 0)
            self.assertIn(f"-dict={dict_path}", seen[0])
            self.assertFalse(any(arg.startswith("-dict=") for arg in seen[1]))
            summary = (run_dir / "report/summary.md").read_text()
            self.assertIn("| 40->75 | 80->130 | 96 |", summary)

    def test_fuzz_manifest_pins_same_verified_garbage_rev(self):
        import re

        pattern = re.compile(r'verified-garbage\s*=\s*\{[^}]*rev\s*=\s*"([0-9a-f]+)"')
        root = weekly.REPO_ROOT
        workspace_rev = pattern.search((root / "Cargo.toml").read_text())
        fuzz_rev = pattern.search((root / "fuzz/Cargo.toml").read_text())
        self.assertIsNotNone(workspace_rev)
        self.assertIsNotNone(fuzz_rev)
        self.assertEqual(workspace_rev[1], fuzz_rev[1])

    def test_fuzz_bins_and_dicts_match_weekly_matrix(self):
        import re

        root = weekly.REPO_ROOT
        bins = set(
            re.findall(
                r'\[\[bin\]\]\s+name\s*=\s*"([^"]+)"',
                (root / "fuzz/Cargo.toml").read_text(),
            )
        )
        matrix_targets = set(
            re.findall(
                r'target:\s*"([^"]+)"',
                (root / ".github/workflows/weekly-fuzz.yml").read_text(),
            )
        )
        self.assertEqual(bins, matrix_targets)
        dicts_dir = root / "fuzz/dicts"
        if dicts_dir.is_dir():
            for path in dicts_dir.iterdir():
                if path.is_file() and path.suffix == ".dict":
                    self.assertIn(path.stem, bins)
        corpus_dir = root / "fuzz/corpus"
        if corpus_dir.is_dir():
            for path in corpus_dir.iterdir():
                if path.is_dir():
                    self.assertIn(path.name, bins)


if __name__ == "__main__":
    unittest.main()
