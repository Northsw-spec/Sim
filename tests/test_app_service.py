Warning: truncated output (original token count: 19206)
Total output lines: 1427

from __future__ import annotations

import base64
import hashlib
import http.client
import io
import json
import multiprocessing
import os
import subprocess
import sys
import stat
import tarfile
import threading
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sim.app import AppState, SimHTTPServer, apply_import
from sim.projects import MAX_PROJECT_BYTES
from sim.runner_protocol import MAX_CONTROL_BYTES


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities" / "inet-4.7.0.json").read_text(encoding="utf-8"))


def _save_same_revision(data_root: str, project: dict, barrier, results) -> None:
    import sim.app as app_module

    original_replace = app_module.os.replace

    def synchronized_replace(*args, **kwargs):
        try:
            barrier.wait(timeout=2)
        except threading.BrokenBarrierError:
            pass
        return original_replace(*args, **kwargs)

    app_module.os.replace = synchronized_replace
    state = AppState(Path("/workspace/Sim-engine"), Path(data_root), "test-key", "test-csrf")
    try:
        state.save_project(project)
        results.put("saved")
    except RuntimeError:
        results.put("conflict")


class AppServiceTests(unittest.TestCase):
    @staticmethod
    def project_fixture_v3():
        """Durable product regression tests must never persist legacy v1/v2."""
        from tools.typed_v3_fault_fixture import direct_link_document
        return direct_link_document(broken=False)

    def test_direct_custom_run_boundary_refuses_v1_v2_before_compilation_or_storage(self):
        old_inputs = ({"schemaVersion": 1}, {"schemaVersion": 2},
                      {"schemaVersion": True})
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(
                Path("/workspace/Sim-engine"), Path(temporary) / "data",
                "test-key", "test-csrf",
            )
            with mock.patch(
                "sim.engine_run_api.compile_document",
                side_effect=AssertionError("legacy custom source reached compiler"),
            ):
                for document in old_inputs:
                    with self.subTest(schema=document.get("schemaVersion")):
                        with self.assertRaisesRegex(
                            ValueError, "Only NetworkDocument v3",
                        ):
                            state.start_run({"document": document})
            self.assertEqual(state.runs, {})
            self.assertEqual(list(state.runs_root.iterdir()), [])

    def test_engine_info_checks_all_pinned_runtime_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            engine_root = root / "engine"
            data_root = root / "data"
            files = {
                "library": engine_root / "inet-4.7.0/src/libINET.so",
                "opp_run": engine_root / "omnetpp-6.4.0/bin/opp_run",
                "opp_env": engine_root / "opp-env-venv/bin/opp_env",
                "activate": engine_root / "activate.sh",
            }
            for path in files.values():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode("utf-8"))
            files["opp_run"].chmod(0o700)
            state = AppState(engine_root, data_root, "test-key", "test-csrf")
            state.inventory["inet"]["sharedLibrary"]["path"] = "src/libINET.so"
            state.inventory["inet"]["sharedLibrary"]["sha256"] = hashlib.sha256(files["library"].read_bytes()).hexdigest()
            state.inventory["engineArtifacts"] = {
                "inetLibrarySha256": state.inventory["inet"]["sharedLibrary"]["sha256"],
                "oppRunPath": "omnetpp-6.4.0/bin/opp_run",
                "oppRunSha256": hashlib.sha256(files["opp_run"].read_bytes()).hexdigest(),
                "oppEnvPath": "opp-env-venv/bin/opp_env",
                "oppEnvSha256": hashlib.sha256(files["opp_env"].read_bytes()).hexdigest(),
                "activateScriptSha256": hashlib.sha256(files["activate"].read_bytes()).hexdigest(),
            }
            self.assertTrue(state.engine_info()["engineArtifactsMatchInventory"])
            files["opp_env"].write_bytes(b"changed launcher")
            self.assertFalse(state.engine_info()["engineArtifactsMatchInventory"])

    def test_layout_only_save_keeps_network_revision_and_rejects_stale_writes(self):
        from tools.legacy_ui_100_fixture import hundred_host_document
        document=hundred_host_document()
        with tempfile.TemporaryDirectory() as temporary:
            state=AppState(Path("/workspace/Sim-engine"), Path(temporary)/"data",
                           "test-key", "test-csrf")
            first=state.save_project({"name":"Presentation only", "document":document,
                                      "viewLayout":{"positions":{},"zoom":1}})
            change={"projectId":first["id"],"baseDocumentRevision":first["revision"],
                    "baseLayoutRevision":0,
                    "viewLayout":{"positions":{"host-000":{"x":100,"y":200}},
                                  "zoom":1,"layoutRevision":0}}
            from sim.compiler import compile_document
            before=compile_document(first["document"],state.inventory)
            second=state.save_project_layout(change)
            after=compile_document(second["document"],state.inventory)
            self.assertEqual(hashlib.sha256(before.ned_source.encode()).digest(),
                             hashlib.sha256(after.ned_source.encode()).digest())
            self.assertEqual(hashlib.sha256(before.ini_source.encode()).digest(),
                             hashlib.sha256(after.ini_source.encode()).digest())
            self.assertEqual(second["document"]["revision"],first["document"]["revision"])
            self.assertEqual(second["layoutRevision"],1)
            self.assertEqual(state.load_project(first["id"])["viewLayout"]["positions"]["host-000"],
                             {"x":100.0,"y":200.0})
            with self.assertRaisesRegex(RuntimeError,"layout changed on disk"):
                state.save_project_layout(change)
            with self.assertRaisesRegex(RuntimeError,"layout changed on disk"):
                state.save_project({"projectId":first["id"],"baseRevision":first["revision"],
                                    "baseLayoutRevision":0,"name":"Stale source edit",
                                    "document":document,"viewLayout":{}})
            fresh={**change,"baseLayoutRevision":1,
                   "viewLayout":{"positions":{"host-000":{"x":300,"y":400}},
                                 "zoom":1,"layoutRevision":1}}
            third=state.save_project_layout(fresh)
            self.assertEqual(third["document"]["revision"],first["document"]["revision"])
            self.assertEqual(third["layoutRevision"],2)



    def test_layout_only_noop_keeps_revision_timestamp_and_exact_project_bytes(self):
        # A redundant Save must not burn a layout generation or invalidate
        # another editor's still-current source/layout token.
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(
                Path("/workspace/Sim-engine"), Path(temporary) / "data",
                "test-key", "test-csrf")
            first = state.save_project({
                "name": "Idempotent layout", "document": document,
                "viewLayout": {"positions": {}, "zoom": 1},
            })
            path = state.projects_root / (first["id"] + ".json")

            def layout_save(base_revision: int, layout: dict) -> dict:
                return state.save_project_layout({
                    "projectId": first["id"],
                    "baseDocumentRevision": first["revision"],
                    "baseLayoutRevision": base_revision,
                    "viewLayout": layout,
                })

            # Revision-zero legacy project with default view: no mutation.
            initial_bytes = path.read_bytes()
            unchanged = layout_save(0, first["viewLayout"])
            self.assertEqual(unchanged["layoutRevision"], 0)
            self.assertEqual(unchanged["updatedAt"], first["updatedAt"])
            self.assertEqual(path.read_bytes(), initial_bytes)

            # A real geometry edit creates exactly one new generation.
            changed = layout_save(0, {
                "positions": {"host-a": {"x": 17, "y": 29}},
                "zoom": 1, "layoutRevision": 0,
            })
            self.assertEqual(changed["layoutRevision"], 1)
            changed_bytes = path.read_bytes()
            changed_at = changed["updatedAt"]
            self.assertNotEqual(changed_bytes, initial_bytes)

            # Repeated no-op at revision 1 is idempotent, regardless of
            # client-side int-to-float JSON coordinate representation.
            for attempt in range(2):
                with self.subTest(attempt=attempt):
                    duplicate = layout_save(1, {
                        "positions": {"host-a": {"x": 17.0, "y": 29.0}},
                        "zoom": 1.0, "layoutRevision": 1,
                    })
                    self.assertEqual(duplicate["layoutRevision"], 1)
                    self.assertEqual(duplicate["updatedAt"], changed_at)
                    self.assertEqual(path.read_bytes(), changed_bytes)

            # Idempotence is NEVER permission to bypass optimistic CAS.
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                layout_save(0, changed["viewLayout"])
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project_layout({
                    "projectId": first["id"],
                    "baseDocumentRevision": first["revision"],
                    "baseLayoutRevision": True,
                    "viewLayout": changed["viewLayout"],
                })
            self.assertEqual(path.read_bytes(), changed_bytes)

            # Another real edit advances the version and preserves source.
            advanced = layout_save(1, {
                "positions": {"host-a": {"x": 18, "y": 29}},
                "zoom": 1, "layoutRevision": 1,
            })
            self.assertEqual(advanced["layoutRevision"], 2)
            self.assertEqual(advanced["revision"], first["revision"])
            self.assertEqual(
                state.load_project(first["id"])["viewLayout"]["positions"]["host-a"],
                {"x": 18.0, "y": 29.0})

    def test_document_save_cannot_launder_stale_or_forged_layout_revision(self):
        # A concurrent layout-only save leaves the source revision unchanged.
        # Old document-save requests without a layout guard used to overwrite
        # the newly saved positions without any conflict.
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(
                Path("/workspace/Sim-engine"), Path(temporary) / "data",
                "test-key", "test-csrf")
            created = state.save_project({
                "name": "Guarded layout", "document": document,
                "viewLayout": {"positions": {}, "zoom": 1},
            })
            project_id = created["id"]
            self.assertEqual(created["viewLayout"].get("layoutRevision", 0), 0)

            # An initial layout with actual positions already represents
            # generation 1, not a phantom unsaved revision 0. This also
            # protects the 100-host ELK browser save/reload flow.
            initially_laid_out = state.save_project({
                "name": "Initially positioned", "document": document,
                "viewLayout": {"positions": {"host-a": {"x": 11, "y": 22}},
                               "zoom": 1, "layoutRevision": 999},
            })
            self.assertEqual(initially_laid_out["viewLayout"]["layoutRevision"], 1)
            self.assertEqual(
                state.load_project(initially_laid_out["id"])["viewLayout"]["layoutRevision"], 1)

            changed = state.save_project_layout({
                "projectId": project_id,
                "baseDocumentRevision": created["revision"],
                "baseLayoutRevision": 0,
                "viewLayout": {
                    "positions": {"host-a": {"x": 30, "y": 40}},
                    "zoom": 1, "layoutRevision": 0,
                },
            })
            self.assertEqual(changed["layoutRevision"], 1)
            stale = {
                "projectId": project_id, "baseRevision": created["revision"],
                "name": "Stale overwrite", "document": document,
                "viewLayout": created["viewLayout"],
            }
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project(stale)  # bypassed old optional guard
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project({**stale, "baseLayoutRevision": 0})
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project({
                    **stale, "baseLayoutRevision": True,
                    "viewLayout": changed["viewLayout"],
                })
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project({
                    **stale, "baseLayoutRevision": 1,
                    "viewLayout": created["viewLayout"],
                })
            self.assertEqual(
                state.load_project(project_id)["viewLayout"]["positions"]
                ["host-a"], {"x": 30.0, "y": 40.0})
            self.assertEqual(
                state.load_project(project_id)["document"]["revision"],
                created["revision"])

            # The current UI submits both guards. A source-only change
            # preserves the view revision; a simultaneous view update must
            # advance the view revision, even on a document save.
            preserved = state.save_project({
                **stale, "baseLayoutRevision": 1,
                "viewLayout": changed["viewLayout"],
                "name": "Safe unchanged layout",
            })
            self.assertEqual(preserved["revision"], 2)
            self.assertEqual(preserved["viewLayout"]["layoutRevision"], 1)
            newer_layout = json.loads(json.dumps(preserved["viewLayout"]))
            newer_layout["positions"]["host-a"] = {"x": 80, "y": 90}
            advanced = state.save_project({
                **stale, "baseRevision": preserved["revision"],
                "baseLayoutRevision": 1, "viewLayout": newer_layout,
                "name": "Safe changed layout",
            })
            self.assertEqual(advanced["revision"], 3)
            self.assertEqual(advanced["viewLayout"]["layoutRevision"], 2)
            self.assertEqual(
                state.load_project(project_id)["viewLayout"]["positions"]["host-a"],
                {"x": 80.0, "y": 90.0})

            # A caller cannot silently reset the server-owned version.
            forged = json.loads(json.dumps(advanced["viewLayout"]))
            forged["layoutRevision"] = 0
            with self.assertRaisesRegex(RuntimeError, "layout changed on disk"):
                state.save_project({
                    **stale, "baseRevision": advanced["revision"],
                    "baseLayoutRevision": 2, "viewLayout": forged,
                })


    def test_existing_project_cannot_replace_its_source_document_identity(self):
        # A document revision token guards against concurrent writes, but it
        # is NOT authority to replace another root NetworkDocument identity.
        # The old Save path could transparently swap document["id"] while
        # retaining the original storage projectId and valid baseRevision.
        document = self.project_fixture_v3()
        switched = json.loads(json.dumps(document))
        switched["id"] = "foreign-network-document"
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(
                Path("/workspace/Sim-engine"), Path(temporary) / "data",
                "test-key", "test-csrf")
            created = state.save_project({
                "name": "Original source", "document": document,
                "viewLayout": {"positions": {}, "zoom": 1},
            })
            path = state.projects_root / (created["id"] + ".json")
            original_bytes = path.read_bytes()
            with self.assertRaisesRegex(RuntimeError, "source identity changed"):
                state.save_project({
                    "projectId": created["id"],
                    "baseRevision": created["revision"],
                    "baseLayoutRevision": 0,
                    "name": "Illegitimately replaced source",
                    "document": switched,
                    "viewLayout": created["viewLayout"],
                })
            self.assertEqual(path.read_bytes(), original_bytes)
            self.assertEqual(
                state.load_project(created["id"])["document"]["id"],
                document["id"])

            # Explicit Save As is supported, retains the new source identity
            # and leaves the original bytes intact.
            saved_as = state.save_project({
                "name": "Imported as new source", "document": switched,
                "viewLayout": {"positions": {}, "zoom": 1},
            })
            self.assertNotEqual(saved_as["id"], created["id"])
            self.assertEqual(saved_as["document"]["id"], switched["id"])
            self.assertEqual(path.read_bytes(), original_bytes)

            # A normal revision of the original source is still accepted.
            amended = state.save_project({
                "projectId": created["id"],
                "baseRevision": created["revision"],
                "baseLayoutRevision": 0,
                "name": "Original source revision",
                "document": document,
                "viewLayout": created["viewLayout"],
            })
            self.assertEqual(amended["document"]["id"], document["id"])
            self.assertEqual(amended["revision"], created["revision"] + 1)

    def test_project_save_is_atomic_and_rejects_stale_revision(self):
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            first = state.save_project({"name": "Regression", "document": document, "viewLayout": {"positions": {}, "zoom": 1}})
            stale = {
                "projectId": first["id"],
                "baseRevision": 0,
                "name": "Regression stale write",
                "document": document,
                "viewLayout": {"positions": {}, "zoom": 1},
            }
            with self.assertRaisesRegex(RuntimeError, "changed on disk"):
                state.save_project(stale)
            # True == 1 in Python: a boolean must not act as the optimistic
            # document revision token for an existing revision-one project.
            with self.assertRaisesRegex(RuntimeError, "changed on disk"):
                state.save_project({
                    **stale, "baseRevision": True, "baseLayoutRevision": 0,
                })
            loaded = state.load_project(first["id"])
            self.assertEqual(loaded["document"]["revision"], 1)
            self.assertEqual(len([item for item in loaded["document"]["elements"]
                                  if item["kind"] == "network.device"]), 4)

    def test_project_save_size_boundary_matches_restart_load_contract(self):
        original_document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() …9206 tokens truncated…ey",
                            "X-Sim-CSRF": "test-csrf",
                            "Content-Type": "application/json",
                        },
                    )
                    response = connection.getresponse()
                    self.assertEqual(response.status, 503)
                    raw = response.read().decode("utf-8")
                    self.assertEqual(
                        json.loads(raw)["error"]["code"], "LOCAL_IO_ERROR"
                    )
                    self.assertNotIn("/secret/path", raw)
            finally:
                connection.close()
                server.shutdown()
                server.server_close()
                worker.join(timeout=3)
                self.assertFalse(worker.is_alive())

    def test_run_state_recovers_as_interrupted_after_service_restart(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            release = threading.Event()
            started = threading.Event()

            def paused_worker(run_id, request, run_root):
                started.set()
                release.wait(timeout=5)

            with mock.patch.object(state, "_run_worker", side_effect=paused_worker):
                try:
                    created = state.start_run({"scenarioId": "direct-hosts"})
                    self.assertTrue(started.wait(timeout=2))
                    recovered = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
                    self.assertEqual(recovered.get_run(created["id"])["status"], "INTERRUPTED")
                finally:
                    release.set()

    def test_run_recovery_handles_non_object_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            run_id = "c" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            (run_root / "run.json").write_text("null\n", encoding="utf-8")
            recovered = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            self.assertEqual(recovered.get_run(run_id)["status"], "INTERRUPTED")

    def test_shutdown_waits_for_a_worker_registered_during_start(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            starting = threading.Event()
            allow_start = threading.Event()
            shutdown_complete = threading.Event()
            errors = []
            original_start = threading.Thread.start

            def delayed_start(thread):
                if thread.name.startswith("sim-run-"):
                    starting.set()
                    if not allow_start.wait(timeout=5):
                        raise RuntimeError("test never released worker startup")
                return original_start(thread)

            def shut_down():
                try:
                    state.shutdown()
                except RuntimeError as error:
                    errors.append(error)
                finally:
                    shutdown_complete.set()

            with mock.patch.object(threading.Thread, "start", delayed_start):
                requester = threading.Thread(target=state.start_run,
                                             args=({"scenarioId": "direct-hosts"},))
                shutdown = threading.Thread(target=shut_down)
                requester.start()
                try:
                    self.assertTrue(starting.wait(timeout=2))
                    shutdown.start()
                    self.assertTrue(state._shutting_down.wait(timeout=2))
                    self.assertFalse(shutdown_complete.wait(timeout=0.1))
                finally:
                    allow_start.set()
                    requester.join(timeout=5)
                    if shutdown.ident is not None:
                        shutdown.join(timeout=5)
            self.assertTrue(shutdown_complete.is_set())
            self.assertEqual(errors, [])
            self.assertEqual(state.workers, {})
            self.assertIn(state.list_runs()[0]["status"], {"CANCELLED", "INTERRUPTED"})

    def test_start_run_returns_the_accepted_queued_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")

            finished = threading.Event()

            def finish_immediately(run_id, request, run_root):
                state._update_run(run_id, status="INTERRUPTED", finishedAt="test")
                finished.set()

            with mock.patch.object(state, "_run_worker", side_effect=finish_immediately):
                accepted = state.start_run({"scenarioId": "direct-hosts"})
                self.assertTrue(finished.wait(timeout=2))
            self.assertEqual(accepted["status"], "QUEUED")
            self.assertEqual(state.get_run(accepted["id"])["status"], "INTERRUPTED")

    def test_failed_initial_run_journal_does_not_leave_ghost_queue_or_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            with mock.patch.object(state, "_persist_run", side_effect=OSError("injected full disk")):
                with self.assertRaisesRegex(OSError, "injected full disk"):
                    state.start_run({"scenarioId": "direct-hosts"})
            self.assertEqual(state.runs, {})
            self.assertEqual(state.workers, {})
            self.assertEqual(list(state.runs_root.iterdir()), [])
            restarted = AppState(Path("/workspace/Sim-engine"), data_root,
                                 "test-key", "test-csrf")
            self.assertEqual(restarted.runs, {})

    def test_failed_worker_start_and_journal_do_not_strand_active_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            persist = state._persist_run

            def fail_terminal_write(record):
                if record["status"] == "ENGINE_ERROR":
                    raise OSError("injected full disk")
                return persist(record)

            with (mock.patch.object(state, "_persist_run", side_effect=fail_terminal_write),
                  mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("injected thread failure"))):
                with self.assertRaisesRegex(RuntimeError, "injected thread failure"):
                    state.start_run({"scenarioId": "direct-hosts"})
            self.assertEqual(state.workers, {})
            self.assertEqual(state._active_run_count(), 0)
            record = next(iter(state.runs.values()))
            self.assertEqual(record["status"], "ENGINE_ERROR")
            self.assertIn("injected full disk", record["error"])
            restarted = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            self.assertEqual(restarted.get_run(record["id"])["status"], "INTERRUPTED")

    def test_restart_reaps_persisted_engine_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            run_id = "d" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            fake_opp_run = Path(temporary) / "opp_run"
            fake_opp_run.write_text("#!/bin/bash\nsleep 30\n", encoding="utf-8")
            fake_opp_run.chmod(0o700)
            process = subprocess.Popen(
                [str(fake_opp_run)], start_new_session=True,
                env={**os.environ, "SIM_PROCESS_OWNER_RUN_ROOT": str(run_root)},
            )
            record = {"id": run_id, "status": "RUNNING", "runDirectory": str(run_root), "createdAt": "test", "updatedAt": "test", "processGroupId": process.pid}
            state.runs[run_id] = record
            state._persist_run(record)
            recovered = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            process.wait(timeout=3)
            self.assertEqual(recovered.get_run(run_id)["status"], "INTERRUPTED")

    def test_run_manager_rejects_work_past_active_capacity(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            release = threading.Event()
            with mock.patch.object(state, "_run_worker", side_effect=lambda *args: release.wait(timeout=5)):
                try:
                    started = [state.start_run({"scenarioId": "direct-hosts"}) for _ in range(2)]
                    with self.assertRaisesRegex(RuntimeError, "capacity"):
                        state.start_run({"scenarioId": "direct-hosts"})
                finally:
                    release.set()

    def test_run_storage_quota_rejects_over_boundary_and_accepts_exact_boundary(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            release = threading.Event()
            with mock.patch.object(state, "_run_worker", side_effect=lambda *args: release.wait(timeout=5)):
                with mock.patch.object(state, "_total_run_storage_bytes", return_value=state.MAX_TOTAL_RUN_BYTES - state.MAX_RUN_BYTES - state.MAX_RUN_METADATA_BYTES):
                    created = state.start_run({"scenarioId": "direct-hosts"})
                with mock.patch.object(state, "_total_run_storage_bytes", return_value=state.MAX_TOTAL_RUN_BYTES):
                    with self.assertRaisesRegex(RuntimeError, "storage capacity"):
                        state.start_run({"scenarioId": "direct-hosts"})
            release.set()

    def test_persisted_run_metadata_is_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            run_root = state.runs_root / ("a" * 32)
            run_root.mkdir()
            record = {"id": run_root.name, "status": "ENGINE_ERROR", "runDirectory": str(run_root), "error": "x" * (state.MAX_RUN_METADATA_BYTES + 1)}
            with self.assertRaisesRegex(RuntimeError, "metadata"):
                state._persist_run(record)
            self.assertFalse((run_root / "run.json").exists())

    def test_v3_scenario_repair_uses_modified_workspace_not_reference_fixture(self):
        document = json.loads((ROOT / "tests/fixtures/v3/scenarios/g3/vlan-two-switch-bad-tag.json").read_text(encoding="utf-8"))
        vlan_policy = next(fact for fact in document["facts"] if fact["id"] == "vlan-policy-host-b")
        vlan_policy["data"]["outboundMapper"]["eth0"]["-1"] = 42
        vlan_policy["data"]["outboundFilter"]["eth0"] = [42]
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            root = Path(temporary) / "inputs"
            root.mkdir()
            result, doc_path, expected_path = state._materialize_run_inputs(
                {"scenarioId": "vlan-two-switch-bad-tag", "document": document}, root
            )
            self.assertEqual(result["simulation"]["seed"], 12)
            self.assertEqual(json.loads(doc_path.read_text()), document)
            self.assertEqual(
                json.loads(expected_path.read_text())["assertions"],
                json.loads((ROOT / "tests/fixtures/g3/vlan-two-switch.expected.json").read_text())["assertions"],
            )
            self.assertNotEqual(
                json.loads(expected_path.read_text())["assertions"],
                json.loads((ROOT / "tests/fixtures/g3/vlan-two-switch-bad-tag.expected.json").read_text())["assertions"],
            )

    def test_reference_scenario_still_uses_original_fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            root = Path(temporary) / "inputs"
            root.mkdir()
            result, _doc, expected = state._materialize_run_inputs({"scenarioId": "direct-hosts"}, root)
            self.assertEqual(result["id"], "g2-direct-hosts")
            self.assertTrue(json.loads(expected.read_text())["assertions"])

    def test_repair_request_and_reference_mode_are_distinct(self):
        document = json.loads((ROOT / "tests/fixtures/v3/scenarios/g3/ospfv2-area-mismatch.json").read_text(encoding="utf-8"))
        document["facts"] = [fact for fact in document["facts"] if fact["id"] != "ospf-area-1"]
        next(fact for fact in document["facts"] if fact["id"] == "ospf-router-b")["data"]["areaId"] = "0.0.0.0"
        next(fact for fact in document["facts"] if fact["id"] == "ospf-router-b")["kindVersion"] = 1
        next(fact for fact in document["facts"] if fact["id"] == "ospf-router-b-eth0")["data"]["areaId"] = "0.0.0.0"
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            release = threading.Event()
            with mock.patch.object(state, "_run_worker", side_effect=lambda *args: release.wait(timeout=5)):
                try:
                    repair = state.start_run({"scenarioId": "ospfv2-area-mismatch", "document": document})
                    reference = state.start_run({"scenarioId": "ospfv2-area-mismatch"})
                    self.assertEqual(repair["evaluationMode"], "REPAIR")
                    self.assertEqual(reference["evaluationMode"], "REFERENCE")
                finally:
                    release.set()

    def test_all_eleven_v3_repair_cases_pass_app_preflight(self):
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        repairable = [item for item in catalogue if item.get("repairPolicy")]
        self.assertEqual(len(repairable), 11)
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/missing-engine"), Path(temporary) / "data",
                             "test-key", "test-csrf")
            accepted = []
            def finish_without_native_run(run_id, _request, _run_root, **_kwargs):
                state.runs[run_id]["status"] = "ENGINE_ERROR"
                state._persist_run(state.runs[run_id])

            with mock.patch.object(state, "_run_worker",
                                   side_effect=finish_without_native_run):
                for scenario in repairable:
                    candidate = json.loads((ROOT / scenario["repairDocument"]).read_text(encoding="utf-8"))
                    run = state.start_run({"scenarioId": scenario["id"], "document": candidate})
                    self.assertEqual(run["evaluationMode"], "REPAIR", scenario["id"])
                    accepted.append(run["id"])
                    state.workers[run["id"]].join(timeout=3)
            for worker in state.workers.values():
                worker.join(timeout=3)
            self.assertEqual(len(set(accepted)), 11)
            self.assertTrue(set(accepted).issubset(state.runs))

    def test_client_cannot_replace_trusted_catalogue_assertions(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            with self.assertRaisesRegex(ValueError, "catalogue rubrics"):
                state.start_run({"scenarioId": "direct-hosts", "expectations": {"schemaVersion": 1, "assertions": []}})

    def test_explicit_run_evidence_deletion_restores_capacity(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            state.MAX_TOTAL_RUNS = 1
            run_id = "a" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            evidence = folder / "engine-evidence"
            evidence.mkdir()
            (evidence / "manifest.json").write_text('{"status":"ENGINE_TESTED"}')
            record = {"id": run_id, "status": "ENGINE_ERROR", "runDirectory": str(folder),
                      "createdAt": "2026-12-05T00:00:00+00:00"}
            state.runs[run_id] = record
            state._persist_run(record)
            self.assertEqual(len(state.list_runs()), 1)
            with self.assertRaisesRegex(RuntimeError, "run count capacity"):
                state.start_run({"scenarioId": "direct-hosts"})
            result = state.delete_completed_run(run_id)
            self.assertTrue(result["deleted"])
            self.assertFalse(folder.exists())
            self.assertEqual(state.list_runs(), [])
            release = threading.Event()
            with mock.patch.object(state, "_run_worker", side_effect=lambda *args: release.wait(timeout=2)):
                try:
                    started = state.start_run({"scenarioId": "direct-hosts"})
                    self.assertEqual(started["status"], "QUEUED")
                finally:
                    release.set()

    def test_run_evidence_deletion_rejects_active_or_finishing_runs(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            run_id = "b" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            record = {"id": run_id, "status": "RUNNING", "runDirectory": str(folder)}
            state.runs[run_id] = record
            with self.assertRaisesRegex(RuntimeError, "active or finalizing"):
                state.delete_completed_run(run_id)
            state.runs[run_id]["status"] = "ENGINE_ERROR"
            state.workers[run_id] = threading.current_thread()
            with self.assertRaisesRegex(RuntimeError, "active or finalizing"):
                state.delete_completed_run(run_id)
            self.assertTrue(folder.exists())

    def test_run_evidence_delete_does_not_follow_symlink_to_external_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = AppState(Path("/workspace/Sim-engine"), root / "data", "test-key", "test-csrf")
            target = root / "outside-important.json"
            target.write_text("PRESERVE", encoding="utf-8")
            run_id = "c" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            (folder / "external").symlink_to(target)
            state.runs[run_id] = {"id": run_id, "status": "ENGINE_ERROR", "runDirectory": str(folder)}
            self.assertTrue(state.delete_completed_run(run_id)["deleted"])
            self.assertEqual(target.read_text(encoding="utf-8"), "PRESERVE")
            self.assertFalse(folder.exists())
            symlink_id = "d" * 32
            (state.runs_root / symlink_id).symlink_to(root)
            state.runs[symlink_id] = {"id": symlink_id, "status": "ENGINE_ERROR"}
            with self.assertRaisesRegex(RuntimeError, "trusted directory"):
                state.delete_completed_run(symlink_id)
            self.assertTrue(target.exists())


if __name__ == "__main__":
    unittest.main()
