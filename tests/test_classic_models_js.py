"""Exercise classic model catalogue request contracts."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
class ClassicModelsTests(unittest.TestCase):
    def test_search_filters_and_pagination(self):
        result = subprocess.run(
            ["node", str(ROOT / "tests/classic_models_test.mjs")], cwd=ROOT,
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("PASS "), 1)


if __name__ == "__main__":
    unittest.main()
