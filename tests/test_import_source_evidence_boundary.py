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
        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-source-evidence.js"', application)
        self.assertIn('"webapp/legacy/sim-import-source-evidence.js"', manifest)

    def test_documentation_profile_decisions_have_a_separate_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        documentation = (LEGACY / "sim-import-documentation.js").read_text(encoding="utf-8")

        guided = (LEGACY / "sim-import-guided-documentation.js").read_text(encoding="utf-8")
        self.assertIn('from "./sim-import-guided-documentation.js";', composition)
        self.assertIn('from "./sim-import-documentation.js";', guided)
        for marker in (
            "export function documentationProfileCandidates",
            "export function documentationProfile",
            "export function renderDocumentationDecisions",
            "export function documentationDecisionSummary",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, documentation)
                self.assertNotIn(marker.replace("export ", ""), composition)

        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-documentation.js"', application)
        self.assertIn('"webapp/legacy/sim-import-documentation.js"', manifest)

    def test_table_coverage_and_row_decisions_have_a_separate_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        coverage = (LEGACY / "sim-import-coverage.js").read_text(encoding="utf-8")

        self.assertIn('import {attachImportCoverage} from "./sim-import-coverage.js";', composition)
        for marker in (
            "const coverageKey=",
            "function mappedCoverage()",
            "function coverageIssues()",
            "const coveragePanel=document.createElement(\"section\")",
            "const resetMapping=()=>{",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, coverage)
                self.assertNotIn(marker, composition)

        self.assertIn("return {coverageReady,renderCoverageDecisions,renderRowEditor,resetMapping};", coverage)
        self.assertIn("importCoverage?.renderCoverageDecisions();", composition)
        self.assertIn("importCoverage?.renderRowEditor();", composition)
        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-coverage.js"', application)
        self.assertIn('"webapp/legacy/sim-import-coverage.js"', manifest)


    def test_source_inspection_preview_flow_has_one_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        inspection = (LEGACY / "sim-import-inspection.js").read_text(encoding="utf-8")

        self.assertIn(
            'import {createImportInspector} from "./sim-import-inspection.js";',
            composition,
        )
        self.assertIn("const inspect=importInspector.inspect;", composition)
        for marker in (
            "function inspectCards(parent,reports){",
            "async function inspect(files,previewOnly=false){",
            'const response=await api("/api/import/inspect",{files:uploads});',
            'build.id="preview-documentation-build"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, inspection)
                self.assertNotIn(marker, composition)

        self.assertNotIn("sourceEvidence.", inspection)
        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-inspection.js"', application)
        self.assertIn('"webapp/legacy/sim-import-inspection.js"', manifest)



    def test_guided_documentation_import_has_one_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        guided = (LEGACY / "sim-import-guided-documentation.js").read_text(encoding="utf-8")

        self.assertIn(
            'import {createGuidedDocumentationImport} from "./sim-import-guided-documentation.js";',
            composition,
        )
        self.assertIn("guidedImport.dialogClosed();", composition)
        self.assertIn("resetGuidedImport:guidedImport.reset", composition)
        for marker in (
            'bind("external-documentation-build"',
            'bind("external-documentation-approve"',
            "documentationDecisionSummary(candidate.receipt)",
            "function dialogClosed()",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, guided)
                self.assertNotIn(marker, composition)

        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-guided-documentation.js"', application)
        self.assertIn('"webapp/legacy/sim-import-guided-documentation.js"', manifest)

    def test_mapping_editor_schema_and_binding_have_one_module_owner(self):
        composition = (LEGACY / "sim-import.js").read_text(encoding="utf-8")
        mapping = (LEGACY / "sim-import-mapping.js").read_text(encoding="utf-8")

        self.assertIn(
            'from "./sim-import-mapping.js";',
            composition,
        )
        for marker in (
            "export const SOURCE_REQUIRED",
            "export const SOURCE_OPTIONAL",
            "export function mappedSources",
            "export function createMappingView",
            "export function mappingFor",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, mapping)

        for marker in (
            "const SOURCE_REQUIRED =",
            "const SOURCE_OPTIONAL =",
            "function mappedSources(",
            "function createView(",
            "function mappingFor(",
        ):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, composition)

        self.assertIn("createView:createMappingView", composition)
        self.assertNotIn('from "./sim-import.js"', mapping)

        application = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        manifest = (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
        self.assertIn('"sim-import-mapping.js"', application)
        self.assertIn('"webapp/legacy/sim-import-mapping.js"', manifest)


if __name__ == "__main__":
    unittest.main()
