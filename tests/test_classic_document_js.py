"""Exercise pure classic-editor document projections without a browser DOM."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
class ClassicDocumentTests(unittest.TestCase):
    def test_v1_v2_projection_and_interface_reconciliation(self):
        result = subprocess.run(
            ["node", str(ROOT / "tests/classic_document_test.mjs")], cwd=ROOT,
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("PASS "), 5)


if __name__ == "__main__":
    unittest.main()
