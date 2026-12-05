"""Process-group memory metrics have no influence on evidence status."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest

from sim.engine_memory import MemorySeries, sample_process_group


class MemoryDiagnosticsTests(unittest.TestCase):
    def test_self_owned_process_group_has_bounded_numeric_diagnostics(self):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(2)"],
                                   start_new_session=True)
        try:
            snap = sample_process_group(process.pid)
            self.assertGreaterEqual(snap["liveGroupProcesses"], 1)
            self.assertGreater(snap["largestProcessVirtualBytes"], 0)
            self.assertGreaterEqual(snap["largestProcessResidentBytes"], 0)
            self.assertIn("hostCommitLimitBytes", snap)
            series = MemorySeries()
            series.observe(process.pid)
            report = series.report()
            self.assertEqual(report["samples"], 1)
            self.assertIn("largestProcessVirtualBytes", report["maximumObserved"])
            self.assertNotIn("SCENARIO_VERIFIED", str(report))
        finally:
            process.kill()
            process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
