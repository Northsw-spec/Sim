"""Real Linux process-group regression tests (no mocked os.killpg)."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sim.processes import terminate_process_group
from tools.run_scenario import _write_process_group_or_reap


class ProcessGroupTests(unittest.TestCase):
    def test_failed_native_pid_publication_reaps_spawned_group(self):
        process = mock.Mock(pid=7654321)
        with (
            mock.patch("tools.run_scenario._save_process_group",
                       side_effect=OSError("injected full disk")) as writer,
            mock.patch("tools.run_scenario._stop_process_group") as terminator,
        ):
            with self.assertRaisesRegex(OSError, "injected full disk"):
                _write_process_group_or_reap(
                    process, Path("/tmp/sim-injected-group-id")
                )
        writer.assert_called_once_with(
            Path("/tmp/sim-injected-group-id"), process.pid
        )
        terminator.assert_called_once_with(process)

    def test_successful_native_pid_publication_does_not_stop_engine(self):
        process = mock.Mock(pid=7654322)
        with (
            mock.patch("tools.run_scenario._save_process_group") as writer,
            mock.patch("tools.run_scenario._stop_process_group") as terminator,
        ):
            _write_process_group_or_reap(
                process, Path("/tmp/sim-pid-publication-ok")
            )
        writer.assert_called_once_with(
            Path("/tmp/sim-pid-publication-ok"), process.pid
        )
        terminator.assert_not_called()

    def test_leader_exits_but_ignoring_child_is_still_terminated(self):
        if not Path("/proc").is_dir():
            self.skipTest("Linux procfs is required")
        with tempfile.TemporaryDirectory() as root:
            pid_file = Path(root) / "child.pid"
            parent = (
                "import subprocess,sys,pathlib,time; "
                "p=subprocess.Popen([sys.executable,'-c',"
                "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)']); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); "
                "time.sleep(60)"
            )
            process = subprocess.Popen([sys.executable, "-c", parent], start_new_session=True)
            child_pid = None
            try:
                deadline = time.monotonic() + 4
                while not pid_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(pid_file.exists(), "leader failed to start child")
                child_pid = int(pid_file.read_text(encoding="ascii"))
                # Ensure child has installed its SIGTERM handler before racing shutdown.
                time.sleep(0.15)
                terminate_process_group(process, grace=0.15)
                self.assertIsNotNone(process.poll())
                deadline = time.monotonic() + 2
                state = "live"
                while time.monotonic() < deadline:
                    try:
                        stat_text = (Path("/proc") / str(child_pid) / "stat").read_text(encoding="ascii")
                        state = stat_text[stat_text.rfind(")") + 1:].split()[0]
                    except (FileNotFoundError, ProcessLookupError):
                        # /proc can raise ESRCH if the child disappears
                        # between stat open and read after group termination.
                        state = "gone"
                    if state in {"Z", "X", "x", "gone"}:
                        break
                    time.sleep(0.02)
                self.assertIn(state, {"Z", "X", "x", "gone"}, "orphan child survived process-group shutdown")
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
