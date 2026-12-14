"""Run lifecycle and evidence-storage architecture regression tests.

Product AppState composes separate lifecycle, filesystem evidence and project
services without changing the existing local API or native runner.
"""
from __future__ import annotations

import io
import os
import subprocess
import sys
import json
import tarfile
import tempfile
import threading
import unittest
from unittest import mock
from pathlib import Path

from sim.app import AppState
from sim.run_evidence_store import RunEvidenceStoreMixin
from sim.run_lifecycle import RunLifecycleMixin, now_utc, PROCESS_RUN_ROOT_ENV
from sim.run_observations import RunObservationsMixin


class RunServiceBoundariesTests(unittest.TestCase):
    def test_explicit_run_service_methods_are_inherited_not_copied(self):
        for name in (
            "_persist_run", "_update_run", "_recover_runs", "_owned_sim_process_group",
            "_terminate_recorded_engine_group", "_run_storage_bytes", "_total_run_storage_bytes", "_active_run_count",
            "_run_operation",
            "_terminate_group_id", "_terminate_process_group", "shutdown",
            "get_run", "cancel_run",
        ):
            with self.subTest(method=name):
                self.assertNotIn(name, AppState.__dict__)
                self.assertTrue(callable(getattr(RunLifecycleMixin, name)))
        for name in ("list_runs", "delete_completed_run", "archive_run_evidence"):
            with self.subTest(method=name):
                self.assertNotIn(name, AppState.__dict__)
                self.assertTrue(callable(getattr(RunEvidenceStoreMixin, name)))
        for name in (
            "_verified_manifest_snapshot", "observed_run_cable_hops",
            "_observed_isolated_icmp_probe", "observed_icmp_replies",
            "observed_arp_counters", "observed_ethernet_pcap",
            "observed_run_timeline",
        ):
            with self.subTest(method=name):
                self.assertNotIn(name, AppState.__dict__)
                self.assertTrue(callable(getattr(RunObservationsMixin, name)))

    def test_service_modules_cannot_import_http_transport_or_engine_protocol(self):
        for module in ("run_lifecycle", "run_evidence_store", "run_observations"):
            text = (Path(__file__).resolve().parents[1] / "sim" / (module + ".py")
                    ).read_text(encoding="utf-8")
            self.assertNotIn("from .app import", text)
            self.assertNotIn("BaseHTTPRequestHandler", text)
            self.assertNotIn("from .inet_", text)
            # Observations recompile the immutable document to verify that
            # archived capture points still match exact source declarations.
            # This does not execute the native engine or create new evidence.
            if module != "run_observations":
                self.assertNotIn("compile_document(", text)

    def test_history_projects_fields_while_run_records_are_locked(self):
        store = RunEvidenceStoreMixin()
        store.lock = threading.Lock()
        store.MAX_TOTAL_RUNS = 2

        class GuardedRun(dict):
            def __contains__(self, key):
                if not store.lock.locked():
                    raise AssertionError("history read an unlocked mutable run record")
                return super().__contains__(key)

        store.runs = {"run": GuardedRun(id="run", status="RUNNING", process=object())}
        self.assertEqual(store.list_runs(), [{"id": "run", "status": "RUNNING"}])

    def test_archive_rejects_replaced_file_even_when_its_size_matches(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary) / "data"
            state = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            run_id = "a" * 32
            root = data / "runs" / run_id
            root.mkdir()
            evidence = root / "proof"
            evidence.write_bytes(b"old")
            replacement = root / "replacement"
            replacement.write_bytes(b"new")
            state.runs[run_id] = {"status": "CANCELLED"}
            open_file = os.open

            def replace_before_open(path, flags, *args, **kwargs):
                if path == evidence.name and kwargs.get("dir_fd") is not None:
                    replacement.replace(evidence)
                return open_file(path, flags, *args, **kwargs)

            with mock.patch("sim.run_evidence_store.os.open", side_effect=replace_before_open):
                with self.assertRaisesRegex(RuntimeError, "evidence changed"):
                    state.archive_run_evidence(run_id)

    def test_archive_rejects_directory_walk_that_skips_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary) / "data"
            state = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            run_id = "a" * 32
            root = data / "runs" / run_id
            (root / "results").mkdir(parents=True)
            state.runs[run_id] = {"status": "CANCELLED"}

            def incomplete_walk(path, *, dir_fd, **kwargs):
                yield path, ["results"], [], dir_fd

            with mock.patch("sim.run_evidence_store.os.fwalk", side_effect=incomplete_walk):
                with self.assertRaisesRegex(RuntimeError, "directory disappeared"):
                    state.archive_run_evidence(run_id)

    def test_terminal_journal_survives_restart_and_archives_original_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary) / "data"
            state = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            run_id = "a" * 32
            root = data / "runs" / run_id
            root.mkdir()
            (root / "native-evidence.bin").write_bytes(b"native-bytes-not-simulated")
            record = {
                "id": run_id, "status": "CANCELLED", "scenarioId": None,
                "runDirectory": str(root), "createdAt": now_utc(),
                "process": None, "processKind": "runner",
                "processGroupId": 12345,
            }
            state.runs[run_id] = record
            state._persist_run(record)
            state = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            self.assertEqual(state.get_run(run_id)["status"], "CANCELLED")
            self.assertNotIn("processGroupId", state.get_run(run_id))
            self.assertNotIn("processKind", state.get_run(run_id))
            self.assertEqual(len(state.list_runs()), 1)
            with state.archive_run_evidence(run_id) as archive:
                with tarfile.open(fileobj=archive, mode="r:gz") as reader:
                    names = reader.getnames()
                    expected = f"sim-evidence/{run_id}/native-evidence.bin"
                    self.assertIn(expected, names)
                    self.assertEqual(reader.extractfile(expected).read(),
                                     b"native-bytes-not-simulated")
            self.assertEqual(state.delete_completed_run(run_id),
                             {"id": run_id, "deleted": True})
            self.assertFalse(root.exists())
            self.assertEqual(state.list_runs(), [])

    def test_corrupt_journals_remain_visible_unverified_and_deletable(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary) / "data"
            first = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            cases = {
                "1" * 32: "{not json",
                "2" * 32: '{"id":"spoof","status":"ENGINE_TESTED"}',
                "3" * 32: '{"id":"duplicate","status":"ENGINE_TESTED","status":"CANCELLED"}',
                "4" * 32: "x" * (first.MAX_RUN_METADATA_BYTES + 1),
                "5" * 32: "null",
                "6" * 32: '{"id":"invalid","status":"UNREGISTERED_SUCCESS"}',
            }
            for run_id, raw in cases.items():
                root = first.runs_root / run_id
                root.mkdir()
                (root / "raw-native-evidence.bin").write_bytes(b"retain original bytes")
                (root / "run.json").write_text(raw, encoding="utf-8")
            external = Path(temporary) / "outside-journal.json"
            external.write_text('{"status":"ENGINE_TESTED"}', encoding="utf-8")
            linked_id = "7" * 32
            linked = first.runs_root / linked_id
            linked.mkdir()
            (linked / "run.json").symlink_to(external)

            recovered = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            self.assertEqual(len(recovered.list_runs()), len(cases) + 1)
            for run_id in (*cases.keys(), linked_id):
                with self.subTest(run_id=run_id):
                    run = recovered.get_run(run_id)
                    self.assertEqual(run["status"], "INTERRUPTED")
                    self.assertIn("run journal", run["error"])
                    persisted = json.loads(
                        (recovered.runs_root / run_id / "run.json").read_text(
                            encoding="utf-8"
                        )
                    )
                    self.assertEqual(persisted["status"], "INTERRUPTED")
                    self.assertNotIn("manifestPath", persisted)
                    self.assertNotIn("sourceBinding", persisted)

            self.assertEqual(external.read_text(encoding="utf-8"),
                             '{"status":"ENGINE_TESTED"}')
            recovered.MAX_TOTAL_RUNS = len(cases) + 1
            with self.assertRaisesRegex(RuntimeError, "run count capacity"):
                recovered.start_run({"scenarioId": "direct-hosts"})
            with recovered.archive_run_evidence("1" * 32) as stream:
                with tarfile.open(fileobj=stream, mode="r:gz") as archive:
                    self.assertEqual(
                        archive.extractfile(
                            f"sim-evidence/{'1' * 32}/raw-native-evidence.bin"
                        ).read(), b"retain original bytes"
                    )
            self.assertTrue(recovered.delete_completed_run("1" * 32)["deleted"])
            self.assertEqual(len(recovered.list_runs()), len(cases))

    def test_recovery_never_reaps_stale_group_from_terminal_or_corrupt_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            data = Path(temporary) / "data"
            first = AppState(Path(temporary) / "engine", data, "secret", "csrf")
            terminal_id, corrupt_id, active_id = ("a" * 32, "b" * 32, "c" * 32)
            for run_id, status, pgid in (
                (terminal_id, "ENGINE_TESTED", 62001),
                (corrupt_id, "BROKEN", 62002),
                (active_id, "RUNNING", 62003),
            ):
                root = first.runs_root / run_id
                root.mkdir()
                (root / "engine-process-group").write_text(str(pgid), encoding="ascii")
                if status == "BROKEN":
                    (root / "run.json").write_text("{invalid", encoding="utf-8")
                else:
                    first._persist_run({
                        "id": run_id, "runDirectory": str(root),
                        "status": status, "createdAt": now_utc(),
                    })
            with (
                mock.patch.object(AppState, "_owned_sim_process_group",
                                  return_value=True) as ownership,
                mock.patch.object(AppState, "_terminate_group_id") as terminate,
            ):
                recovered = AppState(Path(temporary) / "engine", data,
                                     "secret", "csrf")
            ownership.assert_called_once_with(62003, run_root=first.runs_root / active_id)
            terminate.assert_called_once_with(62003, grace=1.0)
            self.assertEqual(recovered.get_run(terminal_id)["status"],
                             "ENGINE_TESTED")
            self.assertEqual(recovered.get_run(corrupt_id)["status"],
                             "INTERRUPTED")
            self.assertEqual(recovered.get_run(active_id)["status"],
                             "INTERRUPTED")

    def test_recorded_engine_group_requires_bounded_file_and_positive_ownership(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine",
                             Path(temporary) / "data", "secret", "csrf")
            run_root = state.runs_root / ("e" * 32)
            run_root.mkdir()
            hint = run_root / "engine-process-group"
            hint.write_text("62003", encoding="ascii")
            with (
                mock.patch.object(state, "_owned_sim_process_group",
                                  return_value=False) as owner,
                mock.patch.object(state, "_terminate_group_id") as stop,
            ):
                self.assertFalse(state._terminate_recorded_engine_group(
                    run_root, grace=0.5))
                owner.assert_called_once_with(62003, run_root=run_root)
                stop.assert_not_called()
            with (
                mock.patch.object(state, "_owned_sim_process_group",
                                  return_value=True) as owner,
                mock.patch.object(state, "_terminate_group_id") as stop,
            ):
                self.assertTrue(state._terminate_recorded_engine_group(
                    run_root, grace=0.5))
                stop.assert_called_once_with(62003, grace=0.5)
                owner.assert_called_once_with(62003, run_root=run_root)
                for invalid in ("0", "garbage", "7" * 80):
                    hint.write_text(invalid, encoding="ascii")
                    self.assertFalse(state._terminate_recorded_engine_group(
                        run_root, grace=0.5))
                hint.unlink()
                outside = Path(temporary) / "untrusted-pgid"
                outside.write_text("62003", encoding="ascii")
                hint.symlink_to(outside)
                self.assertFalse(state._terminate_recorded_engine_group(
                    run_root, grace=0.5))
                stop.assert_called_once()
                self.assertEqual(owner.call_count, 1)

    def test_native_process_ownership_needs_exact_run_not_just_sim_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine",
                             Path(temporary) / "data", "secret", "csrf")
            run_a = state.runs_root / ("a" * 32)
            run_b = state.runs_root / ("b" * 32)
            run_a.mkdir()
            run_b.mkdir()
            # This controlled process has the expected command marker, but
            # can belong to only one run. It is not a native engine proof.
            command = [sys.executable, "-c", "import time; time.sleep(20)",
                       "run_scenario.py"]
            process = subprocess.Popen(
                command, start_new_session=True,
                env={**os.environ, PROCESS_RUN_ROOT_ENV: str(run_a)},
            )
            try:
                self.assertTrue(state._owned_sim_process_group(
                    process.pid, run_root=run_a))
                self.assertFalse(state._owned_sim_process_group(
                    process.pid, run_root=run_b))
            finally:
                state._terminate_process_group(process, grace=0.1)

    def test_per_run_reentrant_locks_are_released_after_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine",
                             Path(temporary) / "data", "secret", "csrf")
            with self.assertRaisesRegex(ValueError, "failure"):
                with state._run_operation("a" * 32):
                    with state._run_operation("a" * 32):
                        self.assertEqual(len(state._run_operation_locks), 1)
                        raise ValueError("failure")
            self.assertEqual(state._run_operation_locks, {})

    def test_observations_reject_unverified_and_invalid_run_ids(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine",
                             Path(temporary) / "data", "secret", "csrf")
            run_id = "b" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "ENGINE_ERROR",
                "runDirectory": str(folder),
            }
            for name in (
                "observed_run_cable_hops", "observed_icmp_replies",
                "observed_arp_counters", "observed_ethernet_pcap",
                "observed_run_timeline",
            ):
                with self.subTest(name=name):
                    method = getattr(state, name)
                    with self.assertRaises(KeyError):
                        method("../invalid")
                    with self.assertRaises(RuntimeError):
                        method(run_id)
            self.assertEqual(state._run_operation_locks, {})


if __name__ == "__main__":
    unittest.main()
