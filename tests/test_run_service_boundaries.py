"""Run lifecycle and evidence-storage architecture regression tests.

Product AppState composes separate lifecycle, filesystem evidence and project
services without changing the existing local API or native runner.
"""
from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from sim.app import AppState
from sim.run_evidence_store import RunEvidenceStoreMixin
from sim.run_lifecycle import RunLifecycleMixin, now_utc
from sim.run_observations import RunObservationsMixin


class RunServiceBoundariesTests(unittest.TestCase):
    def test_explicit_run_service_methods_are_inherited_not_copied(self):
        for name in (
            "_persist_run", "_update_run", "_recover_runs", "_owned_sim_process_group",
            "_run_storage_bytes", "_total_run_storage_bytes", "_active_run_count",
            "_run_operation", "_set_preparation_process_resources",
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
