"""Source-only controls for the real-engine matrix (never fake engine success)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.run_engine_matrix import run_matrix, _save_json_atomic, SCENARIOS


class EngineMatrixTests(unittest.TestCase):
    def test_scenario_matrix_has_nine_unique_scenarios(self):
        names = [entry["id"] for entry in SCENARIOS]
        self.assertEqual(len(names), 9)
        self.assertEqual(len(set(names)), len(names))

    def test_missing_engine_refuses_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40):
                with self.assertRaisesRegex(RuntimeError, "engine is missing"):
                    run_matrix(Path(temporary) / "missing", Path("missing.json"),
                               Path(temporary) / "matrix", ["direct-hosts"], 5, False, 10)

    def test_atomic_index_creates_parseable_file(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "suite-index.json"
            _save_json_atomic(path, {"status": "FAIL", "verified": 0})
            self.assertEqual(json.loads(path.read_text())["verified"], 0)
            self.assertFalse(path.with_suffix(".tmp").exists())


if __name__ == "__main__":
    unittest.main()
