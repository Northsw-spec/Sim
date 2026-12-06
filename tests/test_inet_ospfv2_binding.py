"""Declarative OSPFv2 graph facts must be compiled without guessed protocol state."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class OspfSourceBindingTests(unittest.TestCase):
    def test_explicit_ospf_xml_and_source_compilation(self):
        doc=typed_ospf_document()
        validated=validate_document(doc,INV)
        generated=compile_document(validated,INV)
        self.assertIn("OSPFASConfig",generated.ini_source)
        self.assertIn("BroadcastInterface",generated.ini_source)
        self.assertIn("PointToPointInterface",generated.ini_source)
        self.assertIn("192.168.60.0",generated.ini_source)
        self.assertIn("RFC1583Compatible",generated.ini_source)

    def test_no_legacy_physical_projection(self):
        doc=typed_ospf_document()
        with patch("sim.semantic_v3._legacy_topology",
                   side_effect=AssertionError("legacy projection used")):
            compile_document(doc,INV)

    def test_missing_area_rejected_fail_closed(self):
        doc=typed_ospf_document()
        doc["facts"]=[f for f in doc["facts"] if f["kind"]!="network.routing.ospfv2.area"]
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_conflicting_raw_xml_rejected(self):
        doc=typed_ospf_document()
        doc["inetOverrides"]["settings"].append({
            "scope":"pattern","pattern":"**","path":"ospf.ospfConfig",
            "value":{"type":"xml","value":"<OSPFASConfig/>"},
        })
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_unmapped_port_cannot_run(self):
        doc=typed_ospf_document()
        doc["facts"]=[f for f in doc["facts"] if f["id"]!="ospf-router-b-eth1"]
        with self.assertRaisesRegex(DocumentError,"NOT_SEMANTICALLY_BOUND"):
            compile_document(doc,INV)

    def test_malformed_interface_cost_cannot_run(self):
        doc=typed_ospf_document()
        fact=next(f for f in doc["facts"] if f["kind"]=="network.routing.ospfv2.interface")
        fact["data"]["cost"]=0
        with self.assertRaisesRegex(DocumentError,"INVALID_FACT_VALUE"):
            validate_document(doc,INV)

    def test_multi_area_router_v2_compiles_explicit_abr_and_detects_area_mismatch(self):
        doc = typed_ospf_area_mismatch_document()
        validated = validate_document(doc, INV)
        generated = compile_document(validated, INV)
        self.assertIn("0.0.0.1", generated.ini_source)
        self.assertIn("0.0.0.0", generated.ini_source)
        self.assertIn("192.168.60.0", generated.ini_source)

    def test_v1_single_area_ownership_remains_unchanged(self):
        doc = typed_ospf_area_mismatch_document()
        instance = next(f for f in doc["facts"] if f["id"] == "ospf-router-b")
        instance["kindVersion"] = 1
        instance["data"]["areaId"] = "0.0.0.0"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_multi_area_without_declared_area_is_refused(self):
        doc = typed_ospf_area_mismatch_document()
        doc["facts"] = [f for f in doc["facts"] if f["id"] != "ospf-area-1"]
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_multi_area_requires_backbone_without_virtual_link(self):
        doc = typed_ospf_area_mismatch_document()
        doc["facts"].append({
            "id": "ospf-area-2", "kind": "network.routing.ospfv2.area", "kindVersion": 1,
            "data": {"areaId": "0.0.0.2", "ranges": ["192.168.2.0/24"]},
            "references": [],
        })
        next(f for f in doc["facts"] if f["id"] == "ospf-router-b-eth1")["data"]["areaId"] = "0.0.0.2"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)


if __name__=="__main__":
    unittest.main()
