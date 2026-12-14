"""Real Linux process-group regression tests (no mocked os.killpg)."""
from __future__ import annotations

import os
import json
import shlex
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from sim.processes import locked_opp_env_launch, terminate_process_group
from tools.run_scenario import _write_process_group_or_reap


class ProcessGroupTests(unittest.TestCase):
    def test_resource_limited_exec_is_safe_for_concurrent_threaded_launches(self):
        root = Path(__file__).resolve().parents[1]
        child_code = (
            "import json,os,resource; "
            "print(json.dumps({'pid':os.getpid(),'pgid':os.getpgrp(),"
            "'cpu':resource.getrlimit(resource.RLIMIT_CPU),"
            "'fsize':resource.getrlimit(resource.RLIMIT_FSIZE),"
            "'as':resource.getrlimit(resource.RLIMIT_AS)}))"
        )

        def launch(_index: int) -> dict:
            process = subprocess.Popen(
                [sys.executable, "-m", "sim.processes", "--profile", "engine",
                 "--timeout", "20", "--", sys.executable, "-c", child_code],
                cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, start_new_session=True,
            )
            stdout, stderr = process.communicate(timeout=10)
            if process.returncode != 0:
                raise AssertionError(stderr)
            return json.loads(stdout)

        with ThreadPoolExecutor(max_workers=8) as pool:
            observations = list(pool.map(launch, range(8)))
        for observed in observations:
            self.assertEqual(observed["pid"], observed["pgid"])
            self.assertEqual(observed["cpu"], [25, 26])
            self.assertEqual(observed["fsize"], [256 * 1024 * 1024] * 2)
            self.assertEqual(observed["as"], [4 * 1024 * 1024 * 1024] * 2)

    def test_opp_env_lock_ends_at_native_command_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary)
            entered, proceed = engine / "entered", engine / "proceed"
            started, finish = engine / "started", engine / "finish"
            activate = engine / "activate.sh"
            activate.write_text(
                f"touch {shlex.quote(str(entered))}\n"
                f"while [ ! -e {shlex.quote(str(proceed))} ]; do sleep 0.02; done\n",
                encoding="utf-8",
            )
            wrapper = engine / "opp-env-wrapper.sh"
            wrapper.write_text('exec bash "$@"\n', encoding="utf-8")
            native = (
                f"touch {shlex.quote(str(started))}; "
                f"while [ ! -e {shlex.quote(str(finish))} ]; do sleep 0.02; done"
            )
            launch = locked_opp_env_launch(activate, ["bash", str(wrapper)], native)

            def wait_for(marker):
                deadline = time.monotonic() + 5
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(marker.exists(), marker)

            process = subprocess.Popen(["bash", "-lc", launch], start_new_session=True)
            try:
                wait_for(entered)
                probe = ["flock", "-nx", str(activate), "true"]
                self.assertNotEqual(subprocess.run(probe, timeout=5).returncode, 0)
                proceed.touch()
                wait_for(started)
                self.assertIsNone(process.poll())
                self.assertEqual(subprocess.run(probe, timeout=5).returncode, 0)
                finish.touch()
                self.assertEqual(process.wait(timeout=5), 0)
            finally:
                if process.poll() is None:
                    terminate_process_group(process, grace=0.1)

    def test_product_launchers_do_not_use_post_fork_python_hooks(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ("sim/app.py", "tools/run_scenario.py"):
            source = (root / relative).read_text(encoding="utf-8")
            self.assertNotIn("preexec_fn", source, relative)

    def test_exec_launcher_keeps_group_cancellation_for_grandchildren(self):
        if not Path("/proc").is_dir():
            self.skipTest("Linux procfs is required")
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temporary:
            pid_file = Path(temporary) / "child.pid"
            child_code = (
                "import pathlib,signal,subprocess,sys,time; "
                "p=subprocess.Popen([sys.executable,'-c',"
                "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)']); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid)); time.sleep(60)"
            )
            process = subprocess.Popen(
                [sys.executable, "-m", "sim.processes", "--profile", "preparation",
                 "--", sys.executable, "-c", child_code],
                cwd=root, start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 4
                while not pid_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(pid_file.exists(), "exec launcher failed to start grandchild")
                child_pid = int(pid_file.read_text(encoding="ascii"))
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
                        state = "gone"
                    if state in {"Z", "X", "x", "gone"}:
                        break
                    time.sleep(0.02)
                self.assertIn(state, {"Z", "X", "x", "gone"})
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)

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
