from __future__ import annotations

import base64
import hashlib
import json
import multiprocessing
import os
import subprocess
import sys
import threading
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from sim.app import AppState, SimHTTPServer, apply_import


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

    def test_project_save_is_atomic_and_rejects_stale_revision(self):
        document = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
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
            loaded = state.load_project(first["id"])
            self.assertEqual(loaded["document"]["revision"], 1)
            self.assertEqual(len(loaded["document"]["modules"]), 3)

    def test_concurrent_process_saves_with_same_revision_have_one_winner(self):
        document = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        context = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            first = state.save_project({"name": "Concurrent", "document": document, "viewLayout": {"positions": {}, "zoom": 1}})
            barrier = context.Barrier(2)
            results = context.Queue()
            payload = {"projectId": first["id"], "baseRevision": 1, "document": document, "viewLayout": {"positions": {}, "zoom": 1}}
            processes = [context.Process(target=_save_same_revision, args=(str(data_root), {**payload, "name": f"writer-{i}"}, barrier, results)) for i in range(2)]
            for process in processes:
                process.start()
            for process in processes:
                process.join(10)
            self.assertTrue(all(process.exitcode == 0 for process in processes))
            outcomes = sorted(results.get(timeout=1) for _ in processes)
            self.assertEqual(outcomes, ["conflict", "saved"])
            loaded = state.load_project(first["id"])
            self.assertEqual(loaded["document"]["revision"], 2)

    def test_project_save_rejects_symlinked_project_file(self):
        document = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            project = state.save_project({"name": "Safe", "document": document, "viewLayout": {"positions": {}, "zoom": 1}})
            target = Path(temporary) / "outside.json"
            target.write_text("outside data\n", encoding="utf-8")
            project_path = state.projects_root / f"{project['id']}.json"
            project_path.unlink()
            project_path.symlink_to(target)
            with self.assertRaises((OSError, KeyError)):
                state.save_project({"projectId": project["id"], "baseRevision": 1, "name": "Overwrite", "document": document, "viewLayout": {"positions": {}, "zoom": 1}})
            self.assertEqual(target.read_text(encoding="utf-8"), "outside data\n")

    def test_cancel_during_preparing_terminates_the_process_group(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            run_id = "f" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            process = subprocess.Popen(["bash", "-lc", "sleep 30"], start_new_session=True)
            state.runs[run_id] = {"id": run_id, "status": "PREPARING", "runDirectory": str(run_root), "process": process}
            try:
                state.cancel_run(run_id)
                process.wait(timeout=3)
                live_members = []
                for entry in Path("/proc").iterdir():
                    if not entry.name.isdigit():
                        continue
                    try:
                        fields = (entry / "stat").read_text(encoding="ascii")
                        state_fields = fields[fields.rfind(")") + 1:].split()
                        if int(state_fields[2]) == process.pid and state_fields[0] != "Z":
                            live_members.append(entry.name)
                    except (OSError, ValueError, IndexError):
                        continue
                self.assertEqual(live_members, [])
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, 9)
                    process.wait(timeout=2)

    def test_timeout_terminates_active_process_group(self):
        process = subprocess.Popen(["sleep", "30"], start_new_session=True)
        AppState._terminate_process_group(process, grace=0.1)
        process.wait(timeout=2)
        self.assertIsNotNone(process.returncode)

    def test_preparation_child_inherits_resource_limits_before_exec(self):
        code = "import json,resource; print(json.dumps({name: resource.getrlimit(getattr(resource, name)) for name in ('RLIMIT_CPU','RLIMIT_AS','RLIMIT_FSIZE')}))"
        output = subprocess.check_output(
            [sys.executable, "-c", code],
            text=True,
            preexec_fn=AppState._set_preparation_process_resources,
        )
        limits = json.loads(output)
        self.assertEqual(limits["RLIMIT_CPU"], [185, 186])
        self.assertEqual(limits["RLIMIT_AS"], [4 * 1024**3, 4 * 1024**3])
        self.assertEqual(limits["RLIMIT_FSIZE"], [256 * 1024**2, 256 * 1024**2])

    def test_process_group_kill_escalates_when_children_ignore_term(self):
        with tempfile.TemporaryDirectory() as temporary:
            child_pid_file = Path(temporary) / "child.pid"
            code = (
                "import pathlib,signal,subprocess,sys,time; "
                "child=subprocess.Popen([sys.executable,'-c',"
                "'import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)']); "
                f"pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid)); "
                "signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)"
            )
            process = subprocess.Popen([sys.executable, "-c", code], start_new_session=True)
            try:
                deadline = time.monotonic() + 2
                while not child_pid_file.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(child_pid_file.exists())
                child_pid = int(child_pid_file.read_text(encoding="ascii"))
                AppState._terminate_process_group(process, grace=0.1)
                self.assertIsNotNone(process.poll())
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline:
                    try:
                        child_stat = (Path("/proc") / str(child_pid) / "stat").read_text(encoding="ascii")
                        child_state = child_stat[child_stat.rfind(")") + 1:].split()[0]
                        if child_state == "Z":
                            break
                    except FileNotFoundError:
                        break
                    time.sleep(0.02)
                self.assertIn(child_state if "child_state" in locals() else "gone", {"Z", "gone"})
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, 9)
                    process.wait(timeout=2)

    def test_http_server_close_terminates_active_process_groups(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            run_id = "e" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            process = subprocess.Popen(["sleep", "30"], start_new_session=True)
            state.runs[run_id] = {"id": run_id, "status": "RUNNING", "runDirectory": str(run_root), "process": process, "processKind": "runner", "processGroupId": process.pid}
            server = SimHTTPServer(("127.0.0.1", 0), state)
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            try:
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=3)
                process.wait(timeout=3)
                self.assertEqual(state.get_run(run_id)["status"], "INTERRUPTED")
                self.assertFalse(server_thread.is_alive())
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, 9)
                    process.wait(timeout=2)
                if server_thread.is_alive():
                    server.shutdown()
                    server.server_close()
                    server_thread.join(timeout=2)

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

    def test_start_run_returns_the_accepted_queued_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")

            def finish_immediately(run_id, request, run_root):
                state._update_run(run_id, status="INTERRUPTED", finishedAt="test")

            with mock.patch.object(state, "_run_worker", side_effect=finish_immediately):
                accepted = state.start_run({"scenarioId": "direct-hosts"})
            self.assertEqual(accepted["status"], "QUEUED")
            self.assertEqual(state.get_run(accepted["id"])["status"], "INTERRUPTED")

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
            process = subprocess.Popen([str(fake_opp_run)], start_new_session=True)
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

    def test_import_apply_preserves_sources_and_does_not_mutate_input(self):
        source = b"id,nedType,nedName,gateSizes,parameters\nnode-01,inet.node.inet.StandardHost,Host01,\"{\"\"ethg\"\": 1}\",{}\n"
        document = {"schemaVersion": 1, "id": "empty", "revision": 0, "simTimeLimit": "2s", "seed": 1, "modules": [], "links": [], "settings": []}
        result = apply_import({
            "document": document,
            "files": [{"fileName": "Devices.csv", "contentBase64": base64.b64encode(source).decode("ascii")}],
            "mappings": [{"fileName": "Devices.csv", "tableIndex": 0, "target": "devices", "columns": {"id": 0, "nedType": 1, "nedName": 2, "gateSizes": 3, "parameters": 4}}],
        }, INVENTORY)
        self.assertEqual(len(document["modules"]), 0)
        self.assertEqual(result["document"]["modules"][0]["id"], "node-01")
        receipt = result["receipt"]["objects"][0]
        self.assertEqual(receipt["sourceCells"]["id"], "Devices.csv:R2C1")
        self.assertEqual(len(result["document"]["provenance"]["imports"]), 1)

    def test_scenario_repair_uses_modified_workspace_not_reference_fixture(self):
        document = json.loads((ROOT / "tests/fixtures/g3/vlan-two-switch-bad-tag.json").read_text(encoding="utf-8"))
        document["seed"] = 123456
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            root = Path(temporary) / "inputs"
            root.mkdir()
            result, doc_path, expected_path = state._materialize_run_inputs(
                {"scenarioId": "vlan-two-switch-bad-tag", "document": document}, root
            )
            self.assertEqual(result["seed"], 123456)
            self.assertEqual(json.loads(doc_path.read_text())["seed"], 123456)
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

    def test_duplicate_import_names_are_rejected_without_overwriting_sources(self):
        source = b"id,nedType\nhost-a,inet.node.inet.StandardHost\n"
        uploaded = {"fileName": "Devices.csv", "contentBase64": base64.b64encode(source).decode("ascii")}
        doc = {"schemaVersion": 1, "id": "empty", "revision": 0, "simTimeLimit": "2s", "seed": 1, "modules": [], "links": [], "settings": []}
        with self.assertRaisesRegex(ValueError, "DUPLICATE_FILENAME"):
            apply_import({
                "document": doc, "files": [uploaded, uploaded],
                "mappings": [{"fileName": "Devices.csv", "tableIndex": 0, "target": "devices",
                              "columns": {"id": 0, "nedType": 1}}],
            }, INVENTORY)

    def test_repair_request_and_reference_mode_are_distinct(self):
        document = json.loads((ROOT / "tests/fixtures/g3/ospfv2-area-mismatch.json").read_text(encoding="utf-8"))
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
