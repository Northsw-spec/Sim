"""One source-of-truth registry for supported and explicitly blocked typed facts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.binding_registry import BINDINGS, FACT_KINDS, describe_binding_contracts
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.semantic import migrate_v1_to_v2

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class BindingRegistryTests(unittest.TestCase):
    def test_declared_binding_facts_are_owned_once_and_all_others_fail_closed(self):
        facts = [fact for item in BINDINGS for fact in item.facts]
        self.assertEqual(len(facts), len(set(facts)))
        self.assertEqual(set(facts), {"ipv4Addresses", "staticRoutes"})
        self.assertGreater(len(FACT_KINDS) - len(facts), 0)

    def test_capability_descriptions_are_source_only_not_engine_claims(self):
        entry = describe_binding_contracts()[0]
        self.assertEqual(entry["sourceStatus"], "BINDING_IMPLEMENTED")
        self.assertEqual(entry["engineStatus"], "ENGINE_REVALIDATION_REQUIRED")
        self.assertEqual(entry["facts"], ["ipv4Addresses", "staticRoutes"])

    def test_unbound_typed_protocol_has_named_error_not_silent_downgrade(self):
        legacy = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        typed = migrate_v1_to_v2(legacy, INV)
        typed["vlans"].append({"id": "test", "vlanId": 10, "memberships": []})
        with self.assertRaisesRegex(DocumentError, "no versioned INET adapter.*vlans"):
            compile_document(typed, INV)


if __name__ == "__main__":
    unittest.main()
