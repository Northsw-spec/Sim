"""Process-group memory metrics have no influence on evidence status."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_cgroup_v2_metrics_are_bounded_and_do_not_infer_engine_oom(self):
        from sim.engine_memory import _cgroup_memory
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "memory.max").write_text("max\\n", encoding="ascii")
            (root / "memory.current").write_text("2048\\n", encoding="ascii")
            (root / "memory.peak").write_text("4096\\n", encoding="ascii")
            (root / "memory.events").write_text(
                "low 1\\nhigh 8\\nmax 9\\noom 3\\noom_kill 2\\n",
                encoding="ascii")
            stats = _cgroup_memory(root)
            self.assertIsNone(stats["memory.max"])
            self.assertEqual(stats["memory.current"], 2048)
            self.assertEqual(stats["memory.peak"], 4096)
            self.assertEqual(stats["memory.events.oom_kill"], 2)
            (root / "memory.events").write_text("oom not-an-integer\\n", encoding="ascii")
            self.assertIsNone(_cgroup_memory(root)["memory.events.oom"])
            (root / "memory.peak").unlink()
            self.assertIsNone(_cgroup_memory(root)["memory.peak"])

    def test_sampling_reports_peak_and_counter_changes_without_status_claims(self):
        snapshots = [
            {"groupResidentBytes": 900, "cgroup": {
                "memory.current": 2000, "memory.peak": 5000,
                "memory.events.oom": 4, "memory.events.oom_kill": 1}},
            {"groupResidentBytes": 200, "cgroup": {
                "memory.current": 2400, "memory.peak": 5500,
                "memory.events.oom": 5, "memory.events.oom_kill": 1}},
        ]
        with mock.patch("sim.engine_memory.sample_process_group", side_effect=snapshots):
            series = MemorySeries()
            series.observe(123)
            series.observe(123)
        report = series.report()
        self.assertEqual(report["samples"], 2)
        self.assertEqual(report["maximumObserved"]["groupResidentBytes"], 900)
        self.assertEqual(report["cgroupMemoryMaximumObserved"]["memory.peak"], 5500)
        self.assertEqual(report["cgroupEventCounterDelta"]["memory.events.oom"], 1)
        self.assertEqual(report["cgroupEventCounterDelta"]["memory.events.oom_kill"], 0)
        self.assertNotIn("SCENARIO_VERIFIED", str(report))
        self.assertIn("unrelated processes", report["limitations"])


if __name__ == "__main__":
    unittest.main()
