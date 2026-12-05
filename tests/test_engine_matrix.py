"""Source-only controls for the real-engine matrix (never fake engine success)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.run_engine_matrix import run_matrix, _save_json_atomic, SCENARIOS
from sim.runner_protocol import make_runner_control


def runner_control(directory: str, *, status: str = "SCENARIO_VERIFIED", exit_code: int = 0, digest: str | None = None) -> str:
    return make_runner_control(directory, digest or "0" * 64, status, exit_code).decode("utf-8")


class EngineMatrixTests(unittest.TestCase):
    def test_scenario_matrix_contains_all_original_and_fail_closed_stp_cases(self):
        names = [entry["id"] for entry in SCENARIOS]
        self.assertEqual(len(names), 10)
        self.assertEqual(len(set(names)), len(names))
        self.assertTrue({"direct-hosts", "switched-hosts", "missing-route", "vlan-two-switch",
                         "vlan-two-switch-bad-tag", "ospfv2-path", "ospfv2-area-mismatch",
                         "rstp-ring", "rstp-disabled-loop-control", "rstp-mixed-interface"}.issubset(names))

    def test_missing_engine_refuses_verification(self):
        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40):
                with self.assertRaisesRegex(RuntimeError, "engine is missing"):
                    run_matrix(Path(temporary) / "missing", Path("missing.json"),
                               Path(temporary) / "matrix", ["direct-hosts"], 5, False, 10)

    def test_atomic_index_creates_parseable_file(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "suite-index.json"
            _save_json_atomic(path, {"status": "FAIL", "verified": 0})
            self.assertEqual(json.loads(path.read_text())["verified"], 0)
            self.assertFalse(path.with_suffix(".tmp").exists())

    def test_failed_runner_cannot_smuggle_verified_status_to_suite(self):
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only, not a simulator")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            run_name = "scenario-direct-hosts-20261205T120000Z"
            output = Path(temporary) / "out"

            def failed_runner(argv, **kwargs):
                (output / run_name).mkdir()
                return CompletedProcess(args=argv, returncode=1,
                                        stdout=runner_control(run_name, exit_code=1), stderr="runner terminated")

            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.subprocess.run", side_effect=failed_runner), \
                 mock.patch("tools.run_engine_matrix.verify_evidence") as verifier:
                result = run_matrix(engine, inventory, output,
                                    ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["verified"], 0)
            self.assertEqual(result["cases"][0]["status"], "RUNNER_FAILED")
            self.assertEqual(result["cases"][0]["runnerClaim"], "SCENARIO_VERIFIED")
            verifier.assert_not_called()

    def test_invalid_engine_result_commit_never_produces_suite_pass(self):
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            run_name = "scenario-direct-hosts-20261205T120000Z"
            stdout = runner_control(run_name)
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.subprocess.run",
                            return_value=CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")), \
                 mock.patch("tools.run_engine_matrix.verify_evidence",
                            return_value={"status": "SCENARIO_VERIFIED", "commitSha": "b" * 40}):
                result = run_matrix(engine, inventory, Path(temporary) / "out",
                                    ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["status"], "FAIL")
            self.assertFalse(result["cases"][0]["verified"])
            self.assertEqual(result["cases"][0]["status"], "NOT_OBSERVABLE")

    def test_elapsed_suite_budget_prevents_launching_new_cases(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            engine = Path(temporary) / "engine"
            library = engine / "inet-4.7.0/src/libINET.so"
            library.parent.mkdir(parents=True)
            library.write_bytes(b"fixture only")
            inventory = Path(temporary) / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.time.monotonic", side_effect=[0, 100]), \
                 mock.patch("tools.run_engine_matrix.subprocess.run") as runner:
                result = run_matrix(engine, inventory, Path(temporary) / "out",
                                    ["direct-hosts"], 5, False, 60)
            self.assertEqual(result["cases"][0]["status"], "TIME_BUDGET_EXCEEDED")
            runner.assert_not_called()

    def test_legacy_g2_entrypoint_delegates_to_independent_matrix(self):
        from tools.verify_g2_engine import main
        with mock.patch("tools.verify_g2_engine.matrix_main", return_value=1) as canonical:
            result = main(["--engine-root", "/tmp/does-not-need-to-exist-for-delegation"])
        self.assertEqual(result, 1)
        args = canonical.call_args.args[0]
        self.assertEqual(args[args.index("--cases") + 1:],
                         ["direct-hosts", "switched-hosts", "missing-route"])

    def test_matrix_requires_new_evidence_inside_requested_output_directory(self):
        import json
        from subprocess import CompletedProcess
        for location in ("old", "outside"):
            with self.subTest(location=location), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                engine = base / "engine"
                lib = engine / "inet-4.7.0/src/libINET.so"
                lib.parent.mkdir(parents=True)
                lib.write_bytes(b"fixture only")
                inventory = base / "inventory.json"
                inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
                output = base / "matrix"
                output.mkdir()
                if location == "old":
                    run_dir = output / "scenario-direct-hosts-20261205T000000Z"
                else:
                    run_dir = base / "scenario-direct-hosts-20261205T000000Z"
                run_dir.mkdir()
                result = CompletedProcess(args=[], returncode=0,
                                          stdout=runner_control(run_dir.name), stderr="")
                with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                     mock.patch("tools.run_engine_matrix.subprocess.run", return_value=result), \
                     mock.patch("tools.run_engine_matrix.verify_evidence") as verifier:
                    suite = run_matrix(engine, inventory, output, ["direct-hosts"], 5, False, 60)
                self.assertEqual(suite["status"], "FAIL")
                self.assertEqual(suite["cases"][0]["status"], "NOT_OBSERVABLE")
                self.assertIn("nonfresh or out-of-output", suite["cases"][0]["reason"])
                verifier.assert_not_called()

    def test_new_independently_replayed_evidence_is_the_only_mocked_pass_route(self):
        import json
        from subprocess import CompletedProcess
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            engine = base / "engine"
            lib = engine / "inet-4.7.0/src/libINET.so"
            lib.parent.mkdir(parents=True)
            lib.write_bytes(b"fixture only")
            inventory = base / "inventory.json"
            inventory.write_text(json.dumps({"inet": {"version": "4.7.0"}}))
            output = base / "matrix"
            commit = "a" * 40

            def fake_runner(argv, **kwargs):
                run_dir = output / "scenario-direct-hosts-20261205T010000Z"
                run_dir.mkdir()
                manifest = run_dir / "manifest.json"
                manifest.write_text(json.dumps({"status": "SCENARIO_VERIFIED"}), encoding="utf-8")
                import hashlib
                return CompletedProcess(argv, 0,
                    stdout=runner_control(run_dir.name, digest=hashlib.sha256(manifest.read_bytes()).hexdigest()), stderr="")

            with mock.patch("tools.run_engine_matrix._git_commit", return_value=commit), \
                 mock.patch("tools.run_engine_matrix.subprocess.run", side_effect=fake_runner), \
                 mock.patch("tools.run_engine_matrix.verify_evidence", return_value={
                     "status": "SCENARIO_VERIFIED", "commitSha": commit,
                     "rawFiles": 10, "assertions": 2, "seed": 1,
                 }) as verifier:
                suite = run_matrix(engine, inventory, output, ["direct-hosts"], 5, False, 60)
            self.assertEqual(suite["status"], "PASS")
            self.assertEqual(suite["verified"], 1)
            verifier.assert_called_once()
            # This is explicitly a mocked harness test, not a real engine result.

    def test_all_reference_documents_and_both_rubrics_compile_and_target_real_modules(self):
        # Source-only consistency gate. It cannot prove the engine actually runs
        # or that an asserted scalar will be emitted by OMNeT++/INET.
        import json
        from tools.run_engine_matrix import ROOT
        from sim.compiler import compile_document
        from sim.domain import validate_document
        from sim.assess import validate_expectations
        inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
        for case in SCENARIOS:
            with self.subTest(case=case["id"]):
                source = json.loads((ROOT / case["document"]).read_text(encoding="utf-8"))
                document = validate_document(source, inventory)
                compiled = compile_document(document, inventory)
                for requirement in ("expectations", "repairExpectations"):
                    target = json.loads((ROOT / case[requirement]).read_text(encoding="utf-8"))
                    validate_expectations(target)
                    missing = {item["moduleId"] for item in target["assertions"]} - set(compiled.module_names)
                    self.assertFalse(missing, f"{case['id']} {requirement}: missing modules {missing}")
                self.assertEqual(case["status"], "ENGINE_REVALIDATION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
