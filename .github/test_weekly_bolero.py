import importlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

weekly = importlib.import_module("weekly-bolero")


class WeeklyBolero(unittest.TestCase):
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
