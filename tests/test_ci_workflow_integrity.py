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
        self.assertNotIn("webapp/legacy/vendor", source)
        self.assertIn("xargs -0 -r -n 1 node --check", source)

    def test_linux_package_probes_canonical_v3_and_current_import_receipts(self):
        source = (WORKFLOWS / "build-linux-app.yml").read_text(encoding="utf-8")
        for port in (18765, 18766):
            self.assertIn(f"http://127.0.0.1:{port}/ -o", source)
            self.assertNotIn(f"http://127.0.0.1:{port}/v3", source)
        self.assertIn('id="topology"', source)
        self.assertIn("approved-yadilab-v3.html", source)
        self.assertNotIn("portless-reopened-project.json", source)
        self.assertIn('"tabular-import", "tabular-import-unreachable"', source)
        self.assertIn('receipt["reopenedDocument"]["schemaVersion"] == 3', source)
        self.assertIn('len(receipt["importReceipts"]) == 3', source)

    def test_linux_job_has_one_environment_mapping(self):
        source = (WORKFLOWS / "build-linux-app.yml").read_text(encoding="utf-8")
        job = source.split("  linux-archive:", 1)[1].split("\n  attest-release:", 1)[0]
        self.assertEqual(re.findall(r"^    env:", job, re.MULTILINE), ["    env:"])
        self.assertIn('      PYTHONDONTWRITEBYTECODE: "1"', job)
        self.assertIn("      VERIFIED_HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", job)

    def test_static_ci_runs_saved_project_autolayout_race_regression(self):
        source = (WORKFLOWS / "static-ci.yml").read_text(encoding="utf-8")
        self.assertIn("node tests/sim_projects_test.mjs", source)

    def test_extended_soak_disables_bytecode_for_verified_source_execution(self):
        source = (WORKFLOWS / "pinned-v3-engine.yml").read_text(encoding="utf-8")
        job = source.split("  extended-native-soak:", 1)[1]
        self.assertIn('      PYTHONDONTWRITEBYTECODE: "1"', job)
        self.assertIn("      EXPECTED_HEAD_SHA: ${{ github.sha }}", job)

    def test_evidence_artifacts_have_review_window(self):
        for workflow in sorted(WORKFLOWS.glob("*.yml")):
            source = workflow.read_text(encoding="utf-8")
            for days in re.findall(r"retention-days:\s*(\d+)", source):
                with self.subTest(workflow=workflow.name):
                    self.assertGreaterEqual(int(days), 30)


if __name__ == "__main__":
    unittest.main()
