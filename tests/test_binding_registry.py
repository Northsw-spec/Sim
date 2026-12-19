"""One v3 source-of-truth registry for supported versioned fact kinds."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.binding_registry import GRAPH_BINDINGS, describe_graph_capabilities
from sim.compiler import compile_document
from sim.domain import DocumentError

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
DIRECT_V3 = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(encoding="utf-8"))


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
