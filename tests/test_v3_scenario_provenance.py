"""Provenance regression: migrated v3 engine probes are not catalogue repairs."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from sim.scenario_provenance import EVIDENCE_SOURCE_FILES, bind_scenario_sources
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_stp_fixture import typed_stp_document
from tools.typed_v3_vlan_fixture import typed_vlan_document

ROOT = Path(__file__).resolve().parents[1]
TESTS = (
    (typed_ospf_document, "ospfv2-path", "typed-v3-ospfv2-path"),
    (typed_stp_document, "rstp-ring", "typed-v3-rstp-ring"),
    (typed_vlan_document, "vlan-two-switch", "typed-v3-vlan-two-switch"),
)


class V3ScenarioProvenanceTests(unittest.TestCase):
    def test_v3_probes_are_independent_of_legacy_repair_rubric(self):
        for factory, name, expected_id in TESTS:
            with self.subTest(case=name):
                doc = factory()
                self.assertEqual(doc["id"], expected_id)
                legacy = json.loads((ROOT / "tests/fixtures/g3" / (name + ".json")).read_text())
                self.assertNotEqual(doc["id"], legacy["id"])
                doc_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
                expected_bytes = (ROOT / "tests/fixtures/g3" / (name + ".expected.json")).read_bytes()
                self.assertIsNone(bind_scenario_sources(
                    doc["id"], hashlib.sha256(doc_bytes).hexdigest(),
                    hashlib.sha256(expected_bytes).hexdigest(), root=ROOT))

    def test_typed_compiler_and_fact_catalogue_are_hashed_for_engine_replay(self):
        required = (
            "capabilities/fact-model-v3.json", "sim/semantic_v3.py", "sim/engine_ir.py",
            "sim/inet_icmp_traffic_binding.py", "sim/inet_ospfv2_binding.py",
            "sim/inet_stp_binding.py", "sim/inet_vlan_binding.py",
            "sim/runtime_interactions.py",
        )
        self.assertEqual(len(EVIDENCE_SOURCE_FILES), len(set(EVIDENCE_SOURCE_FILES)))
        self.assertTrue(all((ROOT / item).is_file() for item in EVIDENCE_SOURCE_FILES))
        for filename in required:
            self.assertIn(filename, EVIDENCE_SOURCE_FILES)
        offline = json.loads((ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8"))
        self.assertIn("sim/runtime_interactions.py", offline["files"])
        self.assertEqual(offline["files"].count("sim/runtime_interactions.py"), 1)


if __name__ == "__main__":
    unittest.main()
