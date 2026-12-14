"""Static contract tests for the exact-HEAD mandatory CI guard."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
