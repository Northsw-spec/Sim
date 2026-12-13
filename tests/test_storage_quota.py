"""Run and native-engine quota scanner contract regression tests."""
from __future__ import annotations

import inspect
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim.app import AppState
from sim.storage_quota import regular_tree_bytes
from tools import run_scenario


class StorageQuotaTests(unittest.TestCase):
    def test_exact_boundary_and_nested_regular_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "run"
            (root / "results").mkdir(parents=True)
            (root / "a.bin").write_bytes(b"a" * 7)
            (root / "results" / "b.bin").write_bytes(b"b" * 13)
            self.assertEqual(regular_tree_bytes(root), 20)
            self.assertEqual(regular_tree_bytes(root, limit=20), 20)
            self.assertGreater(regular_tree_bytes(root, limit=19), 19)
            self.assertEqual(regular_tree_bytes(root, limit=30), 20)
            self.assertEqual(regular_tree_bytes(Path(temporary) / "missing"), 0)

    def test_file_and_directory_symlinks_never_contribute_external_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "run"
            run.mkdir()
            external = root / "outside"
            external.mkdir()
            (run / "real.bin").write_bytes(b"abcd")
            (external / "large.bin").write_bytes(b"x" * 10000)
            (run / "alias.bin").symlink_to(external / "large.bin")
            (run / "linked-dir").symlink_to(external, target_is_directory=True)
            self.assertEqual(regular_tree_bytes(run), 4)
            self.assertEqual(regular_tree_bytes(run, limit=4), 4)
            alias = root / "run-alias"
            alias.symlink_to(run, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlink"):
                regular_tree_bytes(alias, limit=5)

    def test_early_exit_skips_remaining_tree_after_limit_is_exceeded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            big = root / "big.bin"
            big.write_bytes(b"q" * 101)
            fd = os.open(root, os.O_RDONLY)
            try:
                def fake_walk(*_args, **_kwargs):
                    yield str(root), [], ["big.bin"], fd
                    raise AssertionError("scanner continued after quota exceeded")
                with mock.patch("sim.storage_quota.os.fwalk", side_effect=fake_walk):
                    self.assertEqual(regular_tree_bytes(root, limit=100), 101)
            finally:
                os.close(fd)

    def test_native_quota_rejects_fast_exit_output_after_last_poll(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary) / "native"
            (run / "results").mkdir(parents=True)
            data = run / "results" / "output.vec"
            # Simulate the child completing between polling intervals:
            # the last live scan is below the limit, the exit snapshot is
            # oversized, and no fabricated native run is involved.
            with mock.patch.object(run_scenario, "MAX_ENGINE_FILE_BYTES", 20):
                data.write_bytes(b"a" * 19)
                self.assertFalse(run_scenario.engine_run_exceeds_storage_limit(run))
                data.write_bytes(b"a" * 20)
                self.assertFalse(run_scenario.engine_run_exceeds_storage_limit(run))
                data.write_bytes(b"a" * 21)
                self.assertTrue(run_scenario.engine_run_exceeds_storage_limit(run))
                data.write_bytes(b"a" * 16)
                self.assertFalse(run_scenario.engine_run_exceeds_storage_limit(run))
                (run / "run.log").write_bytes(b"b" * 5)
                self.assertTrue(run_scenario.engine_run_exceeds_storage_limit(run))

    def test_native_runner_checks_quota_after_process_exit_before_status(self):
        # Assert the real runner invokes the same tested guard on both sides
        # of its process wait, including after writing its final log.
        implementation = inspect.getsource(run_scenario.main)
        final_log = implementation.index('log_path.write_text(log_text')
        last_guard = implementation.rindex('if engine_run_exceeds_storage_limit(run_root):')
        status_decision = implementation.index('elif resource_limited:')
        self.assertIn('if engine_run_exceeds_storage_limit(run_root):',
                      implementation[:final_log])
        self.assertLess(final_log, last_guard)
        self.assertLess(last_guard, status_decision)
        self.assertIn('resource_limited = True', implementation[last_guard:status_decision])

    def test_service_aggregate_quota_preserves_exact_values_under_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            state = AppState(home / "engine", home / "data", "secret", "csrf")
            first = state.runs_root / ("a" * 32)
            second = state.runs_root / ("b" * 32)
            first.mkdir()
            second.mkdir()
            (first / "x").write_bytes(b"x" * 3)
            (second / "y").write_bytes(b"y" * 5)
            (state.extensions_root / "z").write_bytes(b"z" * 7)
            state.MAX_TOTAL_RUN_BYTES = 15
            self.assertEqual(state._total_run_storage_bytes(), 15)
            state.MAX_TOTAL_RUN_BYTES = 14
            self.assertGreater(state._total_run_storage_bytes(), 14)
            self.assertEqual(state._run_storage_bytes(first, limit=3), 3)


class StorageQuotaRaceTests(unittest.TestCase):
    def test_subtree_rename_restarts_the_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original = root / "live"
            original.mkdir()
            (original / "journal").write_bytes(b"native")
            walk = os.fwalk
            moved = False

            def concurrent_walk(*args, **kwargs):
                nonlocal moved
                if not moved:
                    moved = True
                    original.rename(root / "lost-live")
                    kwargs["onerror"](FileNotFoundError("live"))
                yield from walk(*args, **kwargs)

            with mock.patch.object(os, "fwalk", concurrent_walk):
                self.assertEqual(regular_tree_bytes(root, limit=1), 6)

    def test_persistent_walk_failure_is_not_ignored(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(os, "fwalk", side_effect=FileNotFoundError) as walk:
                with self.assertRaises(FileNotFoundError):
                    regular_tree_bytes(Path(temporary))
                self.assertEqual(walk.call_count, 2)


if __name__ == "__main__":
    unittest.main()
