"""Exercise the shared browser API transport with injected HTTP responses."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
class ApiClientTests(unittest.TestCase):
    def test_api_client_headers_errors_abort_and_path_contracts(self):
        result = subprocess.run(
            ["node", str(ROOT / "tests/api_client_test.mjs")], cwd=ROOT,
            capture_output=True, text=True, timeout=15, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count("PASS "), 6)


if __name__ == "__main__":
    unittest.main()
