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
from sim.engine_artifacts import PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION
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
        with tempfile.TemporaryDirectory() as temporary:
            data_root = Path(temporary) / "data"
            state = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            first = state.save_project({"name": "Durable", "document": original_document, "viewLayout": {"positions": {}, "zoom": 1}})
            path = state.projects_root / f"{first['id']}.json"
            timestamp = "2026-12-05T00:00:00+00:00"

            def payload_for_size(target_size, next_revision):
                document = json.loads(json.dumps(original_document))
                document["revision"] = next_revision
                document["provenance"] = {"bulk": ""}
                record = {
                    "schemaVersion": 1,
                    "id": first["id"],
                    "name": "Boundary",
                    "document": document,
                    "viewLayout": {"positions": {}, "zoom": 1.0},
                    "updatedAt": timestamp,
                }
                empty_size = len((json.dumps(record, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8"))
                document["provenance"]["bulk"] = "x" * (target_size - empty_size)
                actual_size = len((json.dumps(record, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8"))
                self.assertEqual(actual_size, target_size)
                return {"projectId": first["id"], "baseRevision": next_revision - 1, "name": "Boundary", "document": document, "viewLayout": {"positions": {}, "zoom": 1}}

            with mock.patch("sim.projects.now_utc", return_value=timestamp):
                below = state.save_project(payload_for_size(MAX_PROJECT_BYTES - 1, 2))
                self.assertEqual(path.stat().st_size, MAX_PROJECT_BYTES - 1)
                exact = state.save_project(payload_for_size(MAX_PROJECT_BYTES, 3))
                self.assertEqual(path.stat().st_size, MAX_PROJECT_BYTES)
                original_bytes = path.read_bytes()
                with self.assertRaisesRegex(ValueError, "serialized project exceeds the 4 MiB persistence limit"):
                    state.save_project(payload_for_size(MAX_PROJECT_BYTES + 1, 4))

            self.assertEqual(path.read_bytes(), original_bytes)
            restarted = AppState(Path("/workspace/Sim-engine"), data_root, "test-key", "test-csrf")
            loaded = restarted.load_project(first["id"])
            self.assertEqual(loaded["document"]["revision"], exact["revision"])
            self.assertEqual(exact["revision"], below["revision"] + 1)

    def test_concurrent_process_saves_with_same_revision_have_one_winner(self):
        document = self.project_fixture_v3()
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
        document = self.project_fixture_v3()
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

    def test_project_save_rolls_back_if_directory_commit_fsync_fails(self):
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            project = state.save_project({"name": "Stable", "document": document, "viewLayout": {}})
            path = state.projects_root / f"{project['id']}.json"
            original_bytes = path.read_bytes()
            real_fsync, real_replace = os.fsync, os.replace
            published = False
            fsync_failed = False

            def track_replace(source, destination, *args, **kwargs):
                nonlocal published
                result = real_replace(source, destination, *args, **kwargs)
                if source.endswith(".tmp") and destination == f"{project['id']}.json":
                    published = True
                return result

            def fail_after_replace(descriptor):
                nonlocal fsync_failed
                if published and not fsync_failed and stat.S_ISDIR(os.fstat(descriptor).st_mode):
                    fsync_failed = True
                    raise OSError("injected directory fsync failure")
                return real_fsync(descriptor)

            with mock.patch("sim.projects.os.fsync", side_effect=fail_after_replace), \
                    mock.patch("sim.projects.os.replace", side_effect=track_replace):
                with self.assertRaisesRegex(OSError, "injected directory fsync failure"):
                    state.save_project({
                        "projectId": project["id"],
                        "baseRevision": project["revision"],
                        "name": "Must roll back",
                        "document": document,
                        "viewLayout": {},
                    })

            self.assertEqual(path.read_bytes(), original_bytes)
            self.assertEqual(state.load_project(project["id"])["name"], "Stable")

    def test_project_save_rolls_back_if_published_file_fails_load_validation(self):
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            project = state.save_project({"name": "Stable", "document": document, "viewLayout": {}})
            path = state.projects_root / f"{project['id']}.json"
            original_bytes = path.read_bytes()

            with mock.patch.object(state, "_read_project_at", side_effect=ValueError("injected Load rejection")):
                with self.assertRaisesRegex(ValueError, "injected Load rejection"):
                    state.save_project({
                        "projectId": project["id"],
                        "baseRevision": project["revision"],
                        "name": "Must roll back",
                        "document": document,
                        "viewLayout": {},
                    })

            self.assertEqual(path.read_bytes(), original_bytes)
            self.assertEqual(state.load_project(project["id"])["name"], "Stable")

    def test_project_listing_skips_corrupt_records_and_symlinks(self):
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            valid = state.save_project({"name": "Keep", "document": document, "viewLayout": {}})
            bad_rows = {
                "1" * 32: "null\n",
                "2" * 32: "[]\n",
                "3" * 32: "{broken\n",
                "4" * 32: json.dumps({"schemaVersion": 99, "id": "4" * 32}),
                "7" * 32: json.dumps({"schemaVersion": 1, "id": "7" * 32, "name": "Bad", "document": []}),
            }
            valid_record = json.loads((state.projects_root / f"{valid['id']}.json").read_text(encoding="utf-8"))
            bad_boolean_version = {**valid_record, "schemaVersion": True, "id": "8" * 32}
            missing_required_field = {**valid_record, "id": "9" * 32}
            missing_required_field.pop("updatedAt")
            bad_rows["8" * 32] = json.dumps(bad_boolean_version)
            bad_rows["9" * 32] = json.dumps(missing_required_field)
            for project_id, body in bad_rows.items():
                (state.projects_root / f"{project_id}.json").write_text(body, encoding="utf-8")
            (state.projects_root / f"{'6' * 32}.json").write_bytes(b" " * (MAX_PROJECT_BYTES + 1))
            outside = Path(temporary) / "outside.json"
            outside.write_text((state.projects_root / f"{valid['id']}.json").read_text(encoding="utf-8"), encoding="utf-8")
            (state.projects_root / f"{'5' * 32}.json").symlink_to(outside)

            restarted = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            listed = restarted.list_projects()
            self.assertEqual([item["id"] for item in listed], [valid["id"]])
            self.assertEqual(restarted.load_project(valid["id"])["name"], "Keep")

    def test_project_save_rejects_bad_reference_before_replacing_existing_project(self):
        document = self.project_fixture_v3()
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            project = state.save_project({"name": "Valid", "document": document, "viewLayout": {}})
            path = state.projects_root / f"{project['id']}.json"
            original_bytes = path.read_bytes()
            invalid = json.loads(json.dumps(document))
            invalid["relations"][0]["targetId"] = "missing-device"

            with self.assertRaisesRegex(ValueError, "MISSING_REFERENCE"):
                state.save_project({
                    "projectId": project["id"],
                    "baseRevision": project["revision"],
                    "name": "Invalid reference",
                    "document": invalid,
                    "viewLayout": {},
                })

            self.assertEqual(path.read_bytes(), original_bytes)
            self.assertEqual(state.load_project(project["id"])["name"], "Valid")

    def test_evidence_export_does_not_hold_global_run_lock_during_compression(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path("/workspace/Sim-engine"), Path(temporary) / "data", "test-key", "test-csrf")
            run_id = "9" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            (run_root / "raw.txt").write_text("immutable raw evidence", encoding="utf-8")
            state.runs[run_id] = {"id": run_id, "status": "ENGINE_ERROR", "runDirectory": str(run_root), "createdAt": "test"}
            state._persist_run(state.runs[run_id])
            entered = threading.Event()
            release = threading.Event()
            listed = threading.Event()
            export_results = []
            real_open = tarfile.open

            def slow_archive_open(*args, **kwargs):
                entered.set()
                release.wait(timeout=3)
                return real_open(*args, **kwargs)

            def export():
                with state.archive_run_evidence(run_id) as archive:
                    export_results.append(archive.read())

            def list_status():
                state.list_runs()
                listed.set()

            deleted = threading.Event()
            cancelled = threading.Event()

            def delete_run():
                state.delete_completed_run(run_id)
                deleted.set()

            def cancel_run():
                state.cancel_run(run_id)
                cancelled.set()

            with mock.patch("sim.run_evidence_store.tarfile.open", side_effect=slow_archive_open):
                exporter = threading.Thread(target=export)
                exporter.start()
                self.assertTrue(entered.wait(timeout=2))
                poller = threading.Thread(target=list_status)
                deleter = threading.Thread(target=delete_run)
                canceller = threading.Thread(target=cancel_run)
                poller.start()
                deleter.start()
                canceller.start()
                try:
                    self.assertTrue(listed.wait(timeout=0.25), "export compression blocked unrelated run polling")
                    self.assertTrue(cancelled.wait(timeout=0.25), "export compression blocked run cancellation/status access")
                    self.assertFalse(deleted.wait(timeout=0.05), "deletion raced the in-progress evidence snapshot")
                finally:
                    release.set()
                    exporter.join(timeout=3)
                    poller.join(timeout=3)
                    deleter.join(timeout=3)
                    canceller.join(timeout=3)
                self.assertFalse(exporter.is_alive())
                self.assertFalse(poller.is_alive())
                self.assertFalse(deleter.is_alive())
                self.assertFalse(canceller.is_alive())
                self.assertTrue(export_results)
                self.assertTrue(deleted.is_set())
                self.assertFalse(run_root.exists())
                with tarfile.open(fileobj=io.BytesIO(export_results[0]), mode="r:gz") as archive:
                    self.assertEqual(archive.extractfile(f"sim-evidence/{run_id}/raw.txt").read(), b"immutable raw evidence")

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
            [sys.executable, "-m", "sim.processes", "--profile", "preparation",
             "--", sys.executable, "-c", code],
            cwd=ROOT,
            text=True,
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
                child_state = "live"
                while time.monotonic() < deadline:
                    try:
                        child_stat = (Path("/proc") / str(child_pid) / "stat").read_text(encoding="ascii")
                        child_state = child_stat[child_stat.rfind(")") + 1:].split()[0]
                        if child_state in {"Z", "X", "x"}:
                            break
                    except (FileNotFoundError, ProcessLookupError):
                        # A successfully killed child can be reaped between
                        # opening and reading /proc/<pid>/stat (ESRCH).
                        child_state = "gone"
                        break
                    time.sleep(0.02)
                self.assertIn(child_state, {"Z", "X", "x", "gone"})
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

    def test_runner_preserves_first_stop_reason(self):
        for cause, status, message in (
            ("storage", "RESOURCE_LIMIT", "storage quota exceeded"),
            ("stdout", "RESOURCE_LIMIT", "runner output limit exceeded"),
            ("deadline", "TIMEOUT", "run exceeded its total time limit"),
            ("user", "CANCELLED", None),
            ("fast_user", "CANCELLED", None),
            ("fast_deadline", "TIMEOUT", "run exceeded its total time limit"),
        ):
            with self.subTest(cause=cause), tempfile.TemporaryDirectory() as temporary:
                state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                                 "test-key", "test-csrf")
                run_id = "9" * 32
                root = state.runs_root / run_id
                root.mkdir()
                state.runs[run_id] = {"id": run_id, "status": "QUEUED",
                                      "runDirectory": str(root), "createdAt": "test"}
                runner = mock.Mock(pid=800001, returncode=1)
                runner.poll.side_effect = ([1] * 5 if cause.startswith("fast_") else [None, None, 1, 1, 1])
                runner.wait.return_value = 1

                def launch(*args, stdout, **kwargs):
                    if cause == "stdout":
                        stdout.write(b"!" * (MAX_CONTROL_BYTES + 1))
                        stdout.flush()
                    if cause in {"user", "fast_user"}:
                        (root / "cancel.request").touch()
                    return runner

                with (
                    mock.patch("sim.engine_run_worker.compile_document"),
                    mock.patch.object(state, "_extension_manifest_for", return_value=None),
                    mock.patch("sim.engine_run_worker.subprocess.Popen", side_effect=launch),
                    mock.patch.object(state, "_run_storage_bytes",
                                      return_value=state.MAX_RUN_BYTES + (cause == "storage")),
                    mock.patch("sim.engine_run_worker.time.sleep"),
                    mock.patch("sim.engine_run_worker.time.monotonic",
                               side_effect=[0, 211, 211, 211, 211, 211]),
                    mock.patch("sim.engine_run_worker.read_runner_control_file") as control_reader,
                ):
                    state._run_worker(run_id, {"scenarioId": "direct-hosts"}, root)
                    control_reader.assert_not_called()
                result = state.get_run(run_id)
                self.assertEqual(result["status"], status)
                self.assertEqual(result["error"], message)
                self.assertEqual(result["exitCode"], 1)

    def test_fast_exiting_runner_cannot_bypass_control_output_limit(self):
        """A child can finish before the supervisor polls even once."""
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "9" * 32
            run_root = state.runs_root / run_id
            run_root.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "QUEUED",
                "runDirectory": str(run_root), "createdAt": "test",
            }
            state._persist_run(state.runs[run_id])

            fake_process = mock.Mock(pid=800001, returncode=0)
            fake_process.poll.return_value = 0
            fake_process.wait.return_value = 0

            def write_and_exit(*args, stdout, **kwargs):
                stdout.write(b"!" * (MAX_CONTROL_BYTES + 1))
                stdout.flush()
                return fake_process

            with (
                mock.patch("sim.engine_run_worker.compile_document"),
                mock.patch.object(state, "_extension_manifest_for", return_value=None),
                mock.patch("sim.engine_run_worker.subprocess.Popen", side_effect=write_and_exit),
                mock.patch("sim.engine_run_worker.read_runner_control_file") as control_reader,
            ):
                state._run_worker(run_id, {"scenarioId": "direct-hosts"}, run_root)
                control_reader.assert_not_called()
            result = state.get_run(run_id)
            self.assertEqual(result["status"], "RESOURCE_LIMIT")
            self.assertIn("runner output limit exceeded", result["error"])
            self.assertEqual(result["exitCode"], 0)

    def test_dns_document_dispatches_one_native_build_and_respects_cancellation(self):
        from tools.typed_v3_dns_fixture import dns_document

        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "8" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {"id": run_id, "status": "PREPARING",
                                  "runDirectory": str(folder), "createdAt": "test"}
            cancel = folder / "cancel.request"
            manifest = state.extensions_root / "build" / "extensions.json"

            def build(command, *, stdout, **kwargs):
                self.assertEqual(command[command.index("--extension") + 1], "SimDns")
                manifest.parent.mkdir(parents=True)
                manifest.write_text("{}")
                stdout.write(json.dumps({"manifest": str(manifest)}).encode())
                stdout.flush()
                return mock.Mock(pid=800002, returncode=0, **{"poll.return_value": 0})

            with (
                mock.patch("sim.engine_run_setup.subprocess.Popen", side_effect=build) as launch,
                mock.patch.object(
                    state, "_find_cached_extension",
                    side_effect=[None, None, manifest, manifest],
                ),
            ):
                for positive in (True, False):
                    self.assertEqual(state._extension_manifest_for(
                        dns_document(positive=positive), run_id, cancel), manifest)
                cancel.touch()
                with self.assertRaises(InterruptedError):
                    state._extension_manifest_for(dns_document(), run_id, cancel)
                launch.assert_called_once()

    def test_existing_product_extension_is_reused_after_service_restart(self):
        """A matching extension cache survives AppState reconstruction."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            engine_root = root / "engine"
            engine_library = engine_root / "inet-4.7.0/src/libINET.so"
            engine_library.parent.mkdir(parents=True)
            engine_library.write_bytes(b"pinned test INET library")
            engine_sha = hashlib.sha256(engine_library.read_bytes()).hexdigest()
            engine_files = {
                "opp_run": engine_root / "omnetpp-6.4.0/bin/opp_run",
                "opp_env": engine_root / "opp-env-venv/bin/opp_env",
                "activate": engine_root / "activate.sh",
            }
            for path in engine_files.values():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode("utf-8"))
            engine_files["opp_run"].chmod(0o700)

            data_root = root / "data"
            first = AppState(engine_root, data_root, "test-key", "test-csrf")
            first.inventory["inet"]["sharedLibrary"]["sha256"] = engine_sha
            first.inventory["engineArtifacts"] = {
                "omnetppVersion": "6.4.0", "omnetppBuild": "pinned-test-build",
                "inetLibrarySha256": engine_sha,
                "oppRunPath": "omnetpp-6.4.0/bin/opp_run",
                "oppRunSha256": hashlib.sha256(engine_files["opp_run"].read_bytes()).hexdigest(),
                "oppEnvPath": "opp-env-venv/bin/opp_env",
                "oppEnvSha256": hashlib.sha256(engine_files["opp_env"].read_bytes()).hexdigest(),
                "activateScriptSha256": hashlib.sha256(engine_files["activate"].read_bytes()).hexdigest(),
            }
            cache_root = (first.extensions_root /
                          "product-extension-SimStpObserver-20261223T160000Z")
            ned_root = cache_root / "ned"
            library = cache_root / "build/libSimStpObserver.so"
            ned_file = ned_root / "sim/observers/StpResultRecorder.ned"
            ned_file.parent.mkdir(parents=True)
            library.parent.mkdir(parents=True)
            from sim.model_binding import PRODUCT_EXTENSION_SOURCES
            source_paths = [
                ROOT / "sim/observers/cpp" / f"{name}.cc"
                for name in PRODUCT_EXTENSION_SOURCES["SimStpObserver"]
            ]
            ned_source = ROOT / "sim/observers/StpResultRecorder.ned"
            graph_header = ROOT / "sim/observers/cpp/ForwardingGraph.h"
            ned_file.write_bytes(ned_source.read_bytes())
            library.write_bytes(b"matching test extension library")
            source_hashes = {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (*source_paths, ned_source, graph_header)
            }
            manifest = cache_root / "extensions.json"
            manifest.write_text(json.dumps({
                "schemaVersion": PRODUCT_EXTENSION_MANIFEST_SCHEMA_VERSION,
                "extensions": [{
                    "name": "SimStpObserver",
                    "nedTypes": ["sim.observers.StpResultRecorder"],
                    "nedRoot": str(ned_root),
                    "library": str(library),
                    "librarySha256": hashlib.sha256(library.read_bytes()).hexdigest(),
                    "sourceSha256": source_hashes,
                }],
                "engine": {
                    "omnetpp": "6.4.0", "omnetppBuild": "pinned-test-build",
                    "inet": "4.7.0",
                    "inetLibrarySha256": engine_sha,
                    "oppRunSha256": first.inventory["engineArtifacts"]["oppRunSha256"],
                    "oppEnvSha256": first.inventory["engineArtifacts"]["oppEnvSha256"],
                    "activateScriptSha256": first.inventory["engineArtifacts"]["activateScriptSha256"],
                },
            }), encoding="utf-8")

            restarted = AppState(engine_root, data_root, "test-key", "test-csrf")
            restarted.inventory["inet"]["sharedLibrary"]["sha256"] = engine_sha
            restarted.inventory["engineArtifacts"] = dict(first.inventory["engineArtifacts"])
            self.assertEqual(
                restarted._find_cached_extension("SimStpObserver"), manifest,
            )
            with mock.patch(
                "sim.engine_run_setup.subprocess.Popen",
                side_effect=AssertionError("matching extension must not be rebuilt"),
            ):
                self.assertEqual(
                    restarted._ensure_extension("SimStpObserver", "7" * 32,
                                                root / "cancel.request"),
                    manifest,
                )
            self.assertEqual(restarted.extensions["SimStpObserver"], manifest)

            data = json.loads(manifest.read_text(encoding="utf-8"))
            legacy = json.loads(json.dumps(data))
            legacy["schemaVersion"] = 1
            for key in (
                "omnetppBuild", "oppRunSha256", "oppEnvSha256",
                "activateScriptSha256",
            ):
                legacy["engine"].pop(key)
            manifest.write_text(json.dumps(legacy), encoding="utf-8")
            self.assertIsNone(restarted._find_cached_extension("SimStpObserver"))
            manifest.write_text(json.dumps(data), encoding="utf-8")
            data["extensions"][0]["sourceSha256"]["StpResultRecorder.cc"] = "0" * 64
            manifest.write_text(json.dumps(data), encoding="utf-8")
            self.assertIsNone(restarted._find_cached_extension("SimStpObserver"))
            data["extensions"][0]["sourceSha256"]["StpResultRecorder.cc"] = source_hashes[
                "StpResultRecorder.cc"
            ]
            manifest.write_text(json.dumps(data), encoding="utf-8")
            engine_files["opp_env"].write_bytes(b"changed opp-env build tool")
            self.assertIsNone(restarted._find_cached_extension("SimStpObserver"))
            run_root = restarted.runs_root / ("7" * 32)
            run_root.mkdir()
            restarted.runs[run_root.name] = {
                "id": run_root.name, "status": "PREPARING",
                "runDirectory": str(run_root), "createdAt": "test",
            }
            with mock.patch(
                "sim.engine_run_setup.subprocess.Popen",
                side_effect=AssertionError("stale in-memory extension must not be reused"),
            ) as launch:
                with self.assertRaisesRegex(AssertionError, "must not be reused"):
                    restarted._ensure_extension(
                        "SimStpObserver", "7" * 32, root / "cancel.request",
                    )
                launch.assert_called_once()
            engine_files["opp_env"].write_bytes(b"opp_env")
            self.assertEqual(
                restarted._find_cached_extension("SimStpObserver"), manifest,
            )
            engine_library.write_bytes(b"changed INET library")
            self.assertIsNone(restarted._find_cached_extension("SimStpObserver"))

    def test_fast_exit_extension_builder_rejects_malformed_and_oversized_stdout(self):
        """Builder output failures are execution faults, not invalid source."""
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "8" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "PREPARING",
                "runDirectory": str(folder), "createdAt": "test",
            }
            state._persist_run(state.runs[run_id])
            fake = mock.Mock(pid=800002, returncode=0)
            fake.poll.return_value = 0
            failures = (
                (bytes([255]), "valid manifest"),
                (b"x" * (MAX_CONTROL_BYTES + 1), "output exceeded its limit"),
            )
            for payload, message in failures:
                with self.subTest(message=message):
                    def exit_fast(*args, stdout, stderr, **kwargs):
                        stdout.write(payload)
                        stdout.flush()
                        return fake
                    with mock.patch("sim.engine_run_setup.subprocess.Popen", side_effect=exit_fast):
                        with self.assertRaisesRegex(RuntimeError, message):
                            state._ensure_extension(
                                "SimStpObserver", run_id, folder / "cancel.request"
                            )
                    self.assertIsNone(state.runs[run_id]["process"])
                    self.assertNotIn("SimStpObserver", state.extensions)

            with (
                mock.patch("sim.engine_run_setup.subprocess.Popen", return_value=fake),
                mock.patch.object(state, "_run_storage_bytes", side_effect=[1, state.MAX_RUN_BYTES]),
                self.assertRaisesRegex(RuntimeError, "storage quota exceeded"),
            ):
                state._ensure_extension("SimStpObserver", run_id, folder / "cancel.request")
            self.assertNotIn("SimStpObserver", state.extensions)

    def test_extension_builder_is_reaped_on_failed_initial_journal(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "7" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "PREPARING",
                "runDirectory": str(folder), "createdAt": "test",
            }
            fake = mock.Mock(pid=800003)
            fake.poll.return_value = None
            with (
                mock.patch("sim.engine_run_setup.subprocess.Popen", return_value=fake),
                mock.patch.object(state, "_persist_run",
                                  side_effect=OSError("injected full disk")),
                mock.patch.object(state, "_terminate_process_group") as terminate,
            ):
                with self.assertRaisesRegex(OSError, "injected full disk"):
                    state._ensure_extension(
                        "SimStpObserver", run_id, folder / "cancel.request"
                    )
            terminate.assert_called_once_with(fake, grace=1.0)
            self.assertIsNone(state.runs[run_id]["process"])
            self.assertIsNone(state.runs[run_id]["processKind"])
            self.assertFalse(state.extension_lock.locked())

    def test_engine_runner_is_reaped_and_io_failure_is_not_invalid_model(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "6" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "QUEUED",
                "runDirectory": str(folder), "createdAt": "test",
            }
            state._persist_run(state.runs[run_id])
            fake = mock.Mock(pid=800004)
            fake.poll.return_value = None
            real_update = state._update_run

            def storage_failure(identifier, **updates):
                if updates.get("status") == "RUNNING":
                    raise OSError("injected runner journal failure")
                return real_update(identifier, **updates)

            with (
                mock.patch("sim.engine_run_worker.compile_document"),
                mock.patch.object(state, "_extension_manifest_for", return_value=None),
                mock.patch("sim.engine_run_worker.subprocess.Popen", return_value=fake),
                mock.patch.object(state, "_update_run", side_effect=storage_failure),
                mock.patch.object(state, "_terminate_process_group") as terminate,
            ):
                state._run_worker(run_id, {"scenarioId": "direct-hosts"}, folder)
            terminate.assert_called_once_with(fake, grace=1.0)
            result = state.get_run(run_id)
            self.assertEqual(result["status"], "ENGINE_ERROR")
            self.assertIn("injected runner journal failure", result["error"])

    def test_runner_early_exit_invokes_owned_native_orphan_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            run_id = "5" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {
                "id": run_id, "status": "QUEUED",
                "runDirectory": str(folder), "createdAt": "test",
            }
            state._persist_run(state.runs[run_id])
            runner = mock.Mock(pid=800005, returncode=1)
            runner.poll.return_value = 1
            runner.wait.return_value = 1
            state.workers[run_id] = threading.current_thread()

            def check_finalizing(run_root, *, grace):
                self.assertEqual(state.get_run(run_id)["status"], "RUNNING")
                with self.assertRaisesRegex(RuntimeError, "finalizing"):
                    state.archive_run_evidence(run_id)

            with (
                mock.patch("sim.engine_run_worker.compile_document"),
                mock.patch.object(state, "_extension_manifest_for", return_value=None),
                mock.patch("sim.engine_run_worker.subprocess.Popen", return_value=runner),
                mock.patch.object(state, "_terminate_recorded_engine_group",
                                  side_effect=check_finalizing) as cleanup,
            ):
                state._run_worker(run_id, {"scenarioId": "direct-hosts"}, folder)
            cleanup.assert_called_once_with(folder, grace=1.0)
            self.assertEqual(state.get_run(run_id)["status"], "NOT_OBSERVABLE")
            with state.archive_run_evidence(run_id) as archive:
                self.assertTrue(archive.read(2))

    def test_terminal_journal_failure_releases_capacity_and_recovers_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            data = Path(temporary) / "data"
            state = AppState(engine, data, "test-key", "test-csrf")
            run_id = "4" * 32
            folder = state.runs_root / run_id
            folder.mkdir()
            state.runs[run_id] = {"id": run_id, "status": "QUEUED",
                                  "runDirectory": str(folder), "createdAt": "test"}
            state.workers[run_id] = threading.current_thread()
            persist = state._persist_run

            def write_journal(record):
                if record["status"] in state.TERMINAL_RUN_STATUSES:
                    raise OSError("injected final journal failure")
                persist(record)

            with (
                mock.patch.object(state, "_persist_run", side_effect=write_journal),
                mock.patch.object(state, "_materialize_run_inputs",
                                  side_effect=OSError("injected input write failure")),
            ):
                state._run_worker(run_id, {"scenarioId": "direct-hosts"}, folder)

            self.assertEqual(state.workers, {})
            self.assertEqual(state.get_run(run_id)["status"], "ENGINE_ERROR")
            self.assertIn("run journal could not be finalized", state.get_run(run_id)["error"])
            restarted = AppState(engine, data, "test-key", "test-csrf")
            self.assertEqual(restarted.get_run(run_id)["status"], "INTERRUPTED")

    def test_http_disk_failure_returns_explicit_503_not_broken_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = AppState(Path(temporary) / "engine", Path(temporary) / "data",
                             "test-key", "test-csrf")
            server = SimHTTPServer(("127.0.0.1", 0), state)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_port, timeout=3
            )
            try:
                origin = f"http://127.0.0.1:{server.server_port}"
                with mock.patch.object(
                    state, "start_run",
                    side_effect=OSError("injected full disk at /secret/path"),
                ):
                    from tools.typed_v3_fault_fixture import direct_link_document
                    request = json.dumps({"document": direct_link_document(broken=False)})
                    connection.request(
                        "POST", "/api/runs", body=request.encode("utf-8"),
                        headers={
                            "Host": f"127.0.0.1:{server.server_port}",
                            "Origin": origin,
                            "X-Sim-Access-Key": "test-key",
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

    def test_all_forty_eight_v3_repair_cases_pass_app_preflight(self):
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))["scenarios"]
        repairable = [item for item in catalogue if item.get("repairPolicy")]
        self.assertEqual(len(repairable), 48)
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
            self.assertEqual(len(set(accepted)), 48)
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
