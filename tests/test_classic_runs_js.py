"""Exercise classic-editor run lifecycle race contracts without a browser."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
class ClassicRunsTests(unittest.TestCase):
    def test_snapshot_double_submit_and_stale_poll_guards(self):
        result = subprocess.run(
            ["node", str(ROOT / "tests/classic_runs_test.mjs")], cwd=ROOT,
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("PASS "), 2)


if __name__ == "__main__":
    unittest.main()
