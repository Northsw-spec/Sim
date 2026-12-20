"""Keep import receipt, profile and bundle workflows in their own UI module."""
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
LEGACY = ROOT / "webapp/legacy"


class ImportSourceEvidenceBoundaryTests(unittest.TestCase):
    def test_receipt_profile_and_bundle_workflows_have_one_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        evidence = (LEGACY / "sim-import-source-evidence.js").read_text(encoding="utf-8")

        self.assertIn(
            'import {attachImportSourceEvidence} from "./sim-import-source-evidence.js";',
            composition,
        )
        for marker in (
            'bind("external-profile-export"',
            'bind("external-bundle-export"',
            'async function verifyReattached',
            'function refreshHistory',
        ):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, composition)
                self.assertIn(marker, evidence)

        self.assertIn("return {inspect,refreshHistory:sourceEvidence.refreshHistory};", composition)
        self.assertNotIn('from "./sim-import.js"', evidence)

    def test_evidence_module_is_in_both_static_and_offline_asset_inventories(self):
        application = (ROOT / "sim/app.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-source-evidence.js"', application)
        self.assertIn('"webapp/legacy/sim-import-source-evidence.js"', manifest)

    def test_documentation_profile_decisions_have_a_separate_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        documentation = (LEGACY / "sim-import-documentation.js").read_text(encoding="utf-8")

        self.assertIn('from "./sim-import-documentation.js";', composition)
        for marker in (
            "export function documentationProfileCandidates",
            "export function documentationProfile",
            "export function renderDocumentationDecisions",
            "export function documentationDecisionSummary",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, documentation)
                self.assertNotIn(marker.replace("export ", ""), composition)

        application = (ROOT / "sim/app.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-documentation.js"', application)
        self.assertIn('"webapp/legacy/sim-import-documentation.js"', manifest)


if __name__ == "__main__":
    unittest.main()
