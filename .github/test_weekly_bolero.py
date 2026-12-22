import importlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

weekly = importlib.import_module("weekly-bolero")


class WeeklyBolero(unittest.TestCase):
    def test_partition_balances_budgets_independently_of_discovery_order(self):
        budgets = [60] * 6 + [120] * 11 + [180] * 6
        targets = {str(i): ("actual-trash", budget) for i, budget in enumerate(budgets)}
        shards = weekly.partition(targets, 12)
        self.assertEqual(shards, weekly.partition(dict(reversed(targets.items())), 12))
        self.assertCountEqual([name for shard in shards for name in shard], targets.keys())
        loads = [sum(budget for _, budget in shard.values()) for shard in shards]
        self.assertEqual(sorted(loads), [180] * 2 + [240] * 10)

    def test_matrix_merges_only_complete_passing_targets(self):
        def run(command, log, deadline, stdout=None, progress=None):
            if stdout:
                for name in ["short", "tests::long", "medium"]:
                    print(json.dumps({"package": "actual-trash", "test": name}), file=stdout)
                return "passed"
            name = command[-1]
            log.write_text(name)
            if scenario == "failed" and name == "short":
                (log.parent / "failures" / "crash").write_bytes(b"failure")
                return "exit 1"
            corpus = command[command.index("--corpus-dir") + 1]
            (corpus / "input").write_text(name)
            progress.runs = 202
            progress.generated = 200
            progress.generation_seconds = 180
            return "passed"

        def invoke(directory, *args):
            with patch("sys.argv", ["weekly-bolero.py", str(directory), *args]):
                return weekly.main()

        for scenario in ("passed", "failed", "missing", "truncated", "inconsistent", "duplicate"):
            with (
                self.subTest(scenario=scenario),
                tempfile.TemporaryDirectory() as tmp,
                patch.object(weekly, "__file__", str(Path(tmp) / "weekly-bolero.py")),
                patch.object(weekly, "run", run),
                patch("sys.stdout", new_callable=io.StringIO),
            ):
                root = Path(tmp)
                (root / "bolero-targets.txt").write_text("tests::long 180\nmedium\nshort 60\n")
                first = root / "shards/bolero-shard-1"
                second = root / "shards/bolero-shard-2"
                self.assertEqual(invoke(first, "--shard", "1", "2"), 0)
                if scenario != "missing":
                    self.assertEqual(invoke(second, "--shard", "2", "2"), int(scenario == "failed"))
                if scenario == "truncated":
                    (second / "snapshot/short/input").unlink()
                if scenario == "duplicate":
                    (second / "report/tests__long").mkdir()
                if scenario == "inconsistent":
                    with (second / "report/targets.jsonl").open("a") as output:
                        print(json.dumps({"package": "actual-trash", "test": "extra"}), file=output)

                self.assertEqual(invoke(root, "--merge", "2"), int(scenario != "passed"))
                snapshot = root / "snapshot"
                self.assertEqual((snapshot / "tests__long/input").read_text(), "tests::long")
                self.assertEqual((snapshot / "short").exists(), scenario in ("passed", "duplicate"))
                report = root / "report"
                self.assertEqual((report / "tests__long/run.log").read_text(), "tests::long")
                summary = (report / "summary.md").read_text()
                self.assertIn("Bolero results for 3 targets", summary)
                if scenario == "passed":
                    self.assertIn("3 passed, 0 failed", summary)
                    self.assertEqual(summary.count("| `"), 3)
                if scenario == "duplicate":
                    self.assertIn("unassigned targets", summary)
                if scenario == "failed":
                    self.assertIn("2 passed, 1 failed", summary)
                    self.assertEqual((snapshot / "medium/input").read_text(), "medium")
                    self.assertEqual((report / "short/failures/crash").read_bytes(), b"failure")

    def test_empty_corpus_requires_final_statistics(self):
        startup = b"INFO: A corpus is not provided\n#2 INITED\n#122 DONE\n"
        for stats, expected in [
            (b"", "missing engine statistics"),
            (b"stat::number_of_executed_units: 122\n", "passed"),
        ]:
            progress = weekly.Progress()
            with patch.object(weekly.time, "monotonic", side_effect=[20, 140]):
                progress.capture(io.BytesIO(startup + stats), io.BytesIO())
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

    def test_failed_run_saves_only_passing_targets(self):
        targets = {name: ("actual-trash", 2) for name in ("crash", "slow", "tests::ok")}

        def run(command, log, deadline, progress):
            corpus = command[command.index("--corpus-dir") + 1]
            (corpus / "new").write_bytes(b"new input")
            if command[-1] == "crash":
                (log.parent / "failures" / "reproducer").write_bytes(b"failure")
                return "exit 1"
            progress.replayed = 1
            progress.generation_seconds = 2
            progress.generated = 1 if command[-1] == "slow" else 10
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
                patch.object(weekly, "discover", return_value=targets),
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

    def test_generation_excludes_replay_and_startup(self):
        for seconds, new, expected in [
            (60, 120, "passed"),
            (59, 10000, "insufficient generation"),
            (61, 119, "insufficient generation"),
            (120, 1, "insufficient generation"),
        ]:
            with self.subTest(seconds=seconds, new=new):
                data = (
                    "INFO: seed corpus: files: 392\n"
                    "#393\tINITED cov: 100\n"
                    f"#{393 + new}\tDONE cov: 200\n"
                    f"stat::number_of_executed_units: {393 + new}\n"
                ).encode()
                progress = weekly.Progress()
                with patch.object(weekly.time, "monotonic", side_effect=[10, 30, 30 + seconds]):
                    progress.capture(io.BytesIO(data), io.BytesIO())
                self.assertEqual(progress.replayed, 392)
                self.assertEqual(progress.replay_seconds, 20)
                self.assertEqual(progress.generated, new)
                self.assertEqual(progress.generation_seconds, seconds)
                self.assertEqual(progress.result(120, 392), expected)
                self.assertEqual(progress.result(120, 393), "incomplete corpus replay")


if __name__ == "__main__":
    unittest.main()
