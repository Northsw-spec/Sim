"""One v3 source-of-truth registry for supported versioned fact kinds."""
from __future__ import annotations

import copy
import hashlib
import json
import unittest
from pathlib import Path

from sim.binding_registry import GRAPH_BINDINGS, describe_graph_capabilities
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.semantic_v3 import load_current_fact_catalogue

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
DIRECT_V3 = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(encoding="utf-8"))
PROOF_CONTRACT = json.loads(
    (ROOT / "capabilities/engine-proof-coverage-v1.json").read_text(encoding="utf-8")
)
SOURCE_MANIFEST = json.loads(
    (ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8")
)


class BindingRegistryTests(unittest.TestCase):
    def test_registered_v3_fact_kinds_have_one_adapter_owner(self):
        kinds = [kind for binding in GRAPH_BINDINGS for kind in binding.kinds]
        self.assertEqual(len(kinds), len(set(kinds)))
        described = describe_graph_capabilities()
        self.assertEqual(described, sorted(described, key=lambda contract: contract["id"]))
        self.assertEqual({kind for contract in described for kind in contract["factKinds"]},
                         set(kinds))
        self.assertTrue(all(
            contract["status"] == "REGISTERED_SOURCE_ADAPTER_NATIVE_PROOF_REQUIRED"
            for contract in described
        ))

    def test_registered_facts_and_engine_modules_are_catalogued_and_packaged(self):
        registered_kinds = {kind for binding in GRAPH_BINDINGS for kind in binding.kinds}
        fact_schemas = set(load_current_fact_catalogue())
        self.assertEqual(registered_kinds - fact_schemas, set(),
                         "every executable binding needs a declarative fact schema")
        self.assertEqual(registered_kinds,
                         set(PROOF_CONTRACT["requiredBoundFactKinds"]),
                         "every executable binding needs a release-blocking native proof")

        products = {item["type"]: item for item in INV["productModules"]}
        packaged_sources = set(SOURCE_MANIFEST["files"])
        registered_products = {
            product_type
            for binding in GRAPH_BINDINGS
            for product_type in binding.product_types
        }
        self.assertTrue(registered_products <= set(products),
                        "every adapter-owned Sim module needs an inventory entry")
        for product_type in sorted(registered_products):
            product = products[product_type]
            self.assertEqual(product["status"], "BINDING_IMPLEMENTED", product_type)
            for path_key, hash_key in (
                ("nedSource", "nedSourceSha256"),
                ("cppSource", "cppSourceSha256"),
            ):
                relative = product[path_key]
                with self.subTest(product=product_type, source=relative):
                    self.assertIn(relative, packaged_sources,
                                  "engine module source must ship in offline releases")
                    source_path = ROOT / relative
                    self.assertTrue(source_path.is_file(), relative)
                    self.assertEqual(
                        hashlib.sha256(source_path.read_bytes()).hexdigest(),
                        product[hash_key],
                        "engine inventory must pin the exact Sim module source",
                    )

    def test_unbound_typed_protocol_is_retained_but_cannot_be_executed(self):
        document = copy.deepcopy(DIRECT_V3)
        document["facts"].append({
            "id": "unbound-fact", "kind": "network.test.unbound", "kindVersion": 1,
            "ownerId": "host-a", "data": {"enabled": True}, "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(document, INV)


if __name__ == "__main__":
    unittest.main()
