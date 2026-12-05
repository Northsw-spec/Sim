"""Source-only controls for the real-engine matrix (never fake engine success)."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools.run_engine_matrix import run_matrix, _save_json_atomic, SCENARIOS


class EngineMatrixTests(unittest.TestCase):
    def test_scenario_matrix_has_nine_unique_scenarios(self):
        names = [entry["id"] for entry in SCENARIOS]
        self.assertEqual(len(names), 9)
        self.assertEqual(len(set(names)), len(names))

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
            forged = CompletedProcess(args=[], returncode=1,
                                     stdout='{"status":"SCENARIO_VERIFIED"}', stderr="runner terminated")
            with mock.patch("tools.run_engine_matrix._git_commit", return_value="a" * 40), \
                 mock.patch("tools.run_engine_matrix.subprocess.run", return_value=forged), \
                 mock.patch("tools.run_engine_matrix.verify_evidence") as verifier:
                result = run_matrix(engine, inventory, Path(temporary) / "out",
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
            stdout = json.dumps({"runDirectory": str(Path(temporary) / "out" / "fake")})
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


if __name__ == "__main__":
    unittest.main()
