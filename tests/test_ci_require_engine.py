"""Static contract tests for the exact-HEAD mandatory CI guard."""
from __future__ import annotations

import importlib.util
import io
import json
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "tools/ci_require_engine.py"
spec = importlib.util.spec_from_file_location("ci_require_engine", SCRIPT)
guard = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(guard)


class MandatoryEngineGateTests(unittest.TestCase):
    def row(self, status, conclusion, *, sha="a"*40, event="pull_request", run_id=31):
        return {"head_sha": sha, "event": event, "id": run_id,
                "run_number": run_id, "status": status, "conclusion": conclusion}

    def test_exact_sha_success(self):
        actual = guard.classify([self.row("completed", "success")], "a"*40, "pull_request")
        self.assertEqual(actual[0], "PASS")

    def test_other_sha_and_event_cannot_satisfy_gate(self):
        runs = [self.row("completed", "success", sha="b"*40),
                self.row("completed", "success", event="workflow_dispatch")]
        self.assertEqual(guard.classify(runs, "a"*40, "pull_request")[0], "WAIT")

    def test_failure_cancelled_skipped_are_fail_closed(self):
        for conclusion in ("failure", "cancelled", "skipped", None):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(guard.classify(
                    [self.row("completed", conclusion)], "a"*40, "pull_request")[0], "FAIL")

    def test_running_and_missing_are_not_success(self):
        self.assertEqual(guard.classify([], "a"*40, "pull_request")[0], "WAIT")
        self.assertEqual(guard.classify(
            [self.row("in_progress", None)], "a"*40, "pull_request")[0], "WAIT")

    def test_newest_run_wins(self):
        runs = [self.row("completed", "success", run_id=30),
                self.row("completed", "failure", run_id=31)]
        self.assertEqual(guard.classify(runs, "a"*40, "pull_request")[0], "FAIL")
        runs.reverse()
        self.assertEqual(guard.classify(runs, "a"*40, "pull_request")[0], "FAIL")

    @staticmethod
    def successful_job(contract):
        return {
            "name": contract["job"], "status": "completed", "conclusion": "success",
            "run_attempt": 2,
            "steps": [
                {"name": name, "status": "completed", "conclusion": "success"}
                for name in contract["steps"]
            ],
        }

    def test_exact_job_and_required_steps_pass_for_both_workflows(self):
        for workflow, contract in guard.WORKFLOWS.items():
            with self.subTest(workflow=workflow):
                self.assertEqual(guard.classify_job(
                    [self.successful_job(contract)], contract["job"], contract["steps"], 2
                )[0], "PASS")

    def test_missing_skipped_failed_or_duplicate_product_job_never_passes(self):
        for contract in guard.WORKFLOWS.values():
            original = self.successful_job(contract)
            scenarios = (
                [],
                [dict(original, status="completed", conclusion="skipped")],
                [dict(original, status="completed", conclusion="failure")],
                [dict(original, status="in_progress", conclusion=None)],
                [original, original],
                [dict(original, name="renamed product job")],
                [dict(original, run_attempt=1)],
            )
            for jobs in scenarios:
                with self.subTest(job=contract["job"], jobs=jobs):
                    self.assertNotEqual(guard.classify_job(
                        jobs, contract["job"], contract["steps"], 2
                    )[0], "PASS")

    def test_critical_steps_missing_skipped_failed_or_duplicated_are_rejected(self):
        for contract in guard.WORKFLOWS.values():
            for required in contract["steps"]:
                for mutation in ("missing", "skipped", "failed", "duplicate"):
                    job = self.successful_job(contract)
                    step = next(s for s in job["steps"] if s["name"] == required)
                    if mutation == "missing":
                        job["steps"].remove(step)
                    elif mutation == "skipped":
                        step["conclusion"] = "skipped"
                    elif mutation == "failed":
                        step["conclusion"] = "failure"
                    else:
                        job["steps"].append(dict(step))
                    with self.subTest(workflow=contract["job"], step=required,
                                      mutation=mutation):
                        self.assertEqual(guard.classify_job(
                            [job], contract["job"], contract["steps"], 2
                        )[0], "FAIL")

    def test_jobs_response_must_be_complete_and_well_formed(self):
        def supplied(payload):
            return patch.object(guard.urllib.request, "urlopen",
                                return_value=io.BytesIO(json.dumps(payload).encode()))
        with supplied({"total_count": 1, "jobs": [{}]}):
            self.assertEqual(len(guard.fetch_jobs("Northsw-spec/Sim", 31, "token")), 1)
        for payload in (
            {"total_count": 2, "jobs": [{}]},
            {"total_count": 1, "jobs": []},
            {"jobs": [{}]},
            {"total_count": "1", "jobs": [{}]},
            {"total_count": 0, "jobs": "not a list"},
        ):
            with self.subTest(payload=payload), supplied(payload):
                with self.assertRaises(ValueError):
                    guard.fetch_jobs("Northsw-spec/Sim", 31, "token")

    def test_exact_head_workflow_pass_alone_cannot_bypass_job_gate(self):
        passed = [self.row("completed", "success")]
        with patch.object(guard, "fetch_runs", return_value=passed), patch.object(
            guard, "fetch_jobs", return_value=[]
        ):
            actual = guard.check_once("Northsw-spec/Sim", "a" * 40, "pull_request", "token")
        self.assertEqual(len(actual), 2)
        self.assertTrue(all(status == "FAIL" for status, _ in actual.values()))

    def test_job_contracts_match_actual_workflow_files(self):
        root = SCRIPT.parents[1]
        for workflow, contract in guard.WORKFLOWS.items():
            content = (root / ".github/workflows" / workflow).read_text(encoding="utf-8")
            self.assertIn("name: " + contract["job"], content)
            for step in contract["steps"]:
                with self.subTest(workflow=workflow, step=step):
                    self.assertIn("- name: " + step + "\\n", content)


if __name__ == "__main__":
    unittest.main()
