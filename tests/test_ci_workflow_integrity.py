"""Keep CI source-code auditing and action provenance explicit."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
ACTION = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)", re.MULTILINE)
IMMUTABLE_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")


class WorkflowIntegrityTests(unittest.TestCase):
    def test_every_external_action_is_pinned_to_immutable_commit(self):
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            source = workflow.read_text(encoding="utf-8")
            uses = ACTION.findall(source)
            self.assertTrue(uses, workflow.name)
            for ref in uses:
                with self.subTest(workflow=workflow.name, action=ref):
                    self.assertRegex(ref, IMMUTABLE_ACTION)

    def test_syntax_gate_covers_all_first_party_javascript_files(self):
        source = (WORKFLOWS / "static-ci.yml").read_text(encoding="utf-8")
        self.assertIn("find webapp -type f -name '*.js'", source)
        self.assertIn("! -path 'webapp/legacy/vendor/*'", source)
        self.assertIn("xargs -0 -r -n 1 node --check", source)

    def test_evidence_artifacts_have_review_window(self):
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            source = workflow.read_text(encoding="utf-8")
            for days in re.findall(r"retention-days:\s*(\d+)", source):
                with self.subTest(workflow=workflow.name):
                    self.assertGreaterEqual(int(days), 30)


if __name__ == "__main__":
    unittest.main()
