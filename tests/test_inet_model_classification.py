"""Pinned native AST classification and opt-in v3 model contract gate."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_model_classification import (
    CONTRACT_ID, classify_index, load_classification,
    validate_general_model_bindings,
)
from tools.typed_v3_directed_fixture import directed_packet_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def opted_document() -> dict:
    document = directed_packet_document()
    for item in document["elements"]:
        if item["kind"] == "network.module":
            item["properties"]["binding"]["modelContract"] = CONTRACT_ID
    return document


class InetModelClassificationTests(unittest.TestCase):
    def test_all_pinned_declarations_classified_without_execution_claims(self):
        result = load_classification()
        rows = result["models"]
        self.assertEqual(len(rows), len(INVENTORY["declarations"]))
        self.assertEqual({row["type"] for row in rows},
                         {row["type"] for row in INVENTORY["declarations"]})
        self.assertTrue(all(row["discoveryStatus"] == "DISCOVERED"
                            and row["sourceStatus"] in {"DISCOVERED", "STRUCTURALLY_CLASSIFIED"}
                            and row["engineStatus"] == "NOT_TESTED"
                            and row["behaviorStatus"] == "NOT_VERIFIED"
                            for row in rows))
        self.assertTrue(all(row["blockers"] for row in rows
                            if row["status"] == "BLOCKED"))
        by_type = {row["type"]: row for row in rows}
        source = by_type["inet.queueing.source.ActivePacketSource"]
        self.assertEqual(source["requiredParameters"],
                         ["packetLength", "productionInterval"])
        self.assertEqual(source["effective"]["parameters"]["packetLength"]["unit"], "b")
        self.assertEqual(source["effective"]["gates"]["out"]["direction"], "output")
        interface = by_type["inet.queueing.contract.IActivePacketSource"]
        self.assertTrue(interface["abstract"])
        self.assertIn("ABSTRACT_INTERFACE",
                      {item["code"] for item in interface["blockers"]})

    def test_unresolved_inheritance_has_specific_blocker(self):
        source = next(row for row in load_classification()["models"]
                      if row["type"] == "inet.queueing.source.ActivePacketSource")
        row = {"type": source["type"], "kind": source["kind"],
               "source": source["source"], "sourceSha256": source["sourceSha256"],
               "inventoryMatched": True, "extends": ["MissingBase"],
               "implements": [], "imports": [], "parameters": [], "gates": [],
               "submodules": [], "connections": None}
        index = {"inetVersion": "4.7.0", "declarations": [row],
                 "inventoryMismatches": [], "inventoryOnlyDeclarations": []}
        inventory = {"inet": {"version": "4.7.0"}, "declarations": [row]}
        result = classify_index(index, inventory)["models"][0]
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["blockers"], [
            {"code": "UNRESOLVED_BASE_TYPE", "reference": "MissingBase"},
        ])
        altered = copy.deepcopy(inventory)
        altered["declarations"][0]["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unmatched AST source"):
            classify_index(index, altered)
        no_base = copy.deepcopy(index)
        no_base["declarations"][0]["extends"] = []
        no_base["declarations"][0]["gates"] = [{
            "name": "unreviewed", "direction": "output", "isVector": False,
            "sizeExpression": None,
        }]
        gated = classify_index(no_base, inventory)["models"][0]
        self.assertIn("UNBOUND_GATE_CONTRACT",
                      {item["code"] for item in gated["blockers"]})

    def test_opt_in_v3_compilation_reuses_existing_engine_ir_and_renderers(self):
        source = directed_packet_document()
        general = opted_document()
        previous = compile_document(source, INVENTORY)
        model = compile_document(general, INVENTORY)
        self.assertEqual((model.network_type, model.ned_source, model.ini_source),
                         (previous.network_type, previous.ned_source, previous.ini_source))

    def test_source_completeness_does_not_inherit_product_gate_blockers(self):
        base = {"type": "inet.test.Base", "kind": "simple", "source": "src/test.ned",
                "sourceSha256": "a" * 64, "inventoryMatched": True,
                "extends": [], "implements": [], "imports": [], "parameters": [],
                "gates": [{"name": "unreviewed", "direction": "output",
                           "isVector": False, "sizeExpression": None}],
                "submodules": [], "connections": None}
        child = {**base, "type": "inet.test.Child", "extends": ["Base"],
                 "gates": []}
        inventory = {"inet": {"version": "4.7.0"},
                     "declarations": [base, child]}
        for order in ([base, child], [child, base]):
            index = {"inetVersion": "4.7.0", "declarations": order,
                     "inventoryMismatches": [], "inventoryOnlyDeclarations": []}
            rows = {item["type"]: item for item in classify_index(index, inventory)["models"]}
            self.assertTrue(rows["inet.test.Child"]["effective"]["complete"])
            self.assertEqual(rows["inet.test.Child"]["sourceStatus"],
                             "STRUCTURALLY_CLASSIFIED")
            self.assertIn("UNBOUND_GATE_CONTRACT",
                          {item["code"] for item in rows["inet.test.Child"]["blockers"]})

    def test_missing_and_wrong_typed_parameters_fail_before_render(self):
        for edit, code in (
            (lambda binding: binding["parameters"].pop("packetLength"),
             "MISSING_NED_PARAMETER"),
            (lambda binding: binding["parameters"].__setitem__("packetLength", True),
             "INVALID_NED_PARAMETER"),
            (lambda binding: binding["parameters"].__setitem__("unknownField", 1),
             "UNKNOWN_NED_PARAMETER"),
        ):
            with self.subTest(code=code):
                doc = opted_document()
                binding = doc["elements"][0]["properties"]["binding"]
                edit(binding)
                with self.assertRaisesRegex(DocumentError, code):
                    compile_document(doc, INVENTORY)

    def test_abstract_model_and_source_drift_are_rejected(self):
        doc = opted_document()
        doc["elements"][0]["properties"]["binding"]["nedType"] = (
            "inet.queueing.contract.IActivePacketSource")
        with self.assertRaisesRegex(DocumentError, "INVALID_MODULE_TYPE"):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        tampered = copy.deepcopy(INVENTORY)
        row = next(item for item in tampered["declarations"]
                   if item["type"] == "inet.queueing.source.ActivePacketSource")
        row["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(doc, tampered)

    def test_unknown_module_wrong_gate_and_reversed_connection_fail(self):
        doc = opted_document()
        doc["elements"][0]["properties"]["binding"]["nedType"] = (
            "inet.queueing.source.AbsentModel")
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_MODEL"):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        gate = next(item for item in doc["elements"] if item["id"] == "producer-out")
        gate["properties"]["binding"]["gate"] = "missingGate"
        with self.assertRaises(DocumentError):
            compile_document(doc, INVENTORY)
        doc = opted_document()
        doc["relations"][0]["sourceId"] = "consumer-in"
        doc["relations"][0]["targetId"] = "producer-out"
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_DIRECTION"):
            compile_document(doc, INVENTORY)

    def test_unowned_ini_override_cannot_bypass_model_contract(self):
        doc = opted_document()
        doc["inetOverrides"] = {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            {"scope": "module", "moduleId": "packet-producer",
             "path": "productionInterval", "value": {"type": "duration", "value": "1s"}},
        ]}
        with self.assertRaisesRegex(DocumentError, "UNOWNED_MODEL_OVERRIDE"):
            validate_general_model_bindings(doc, INVENTORY)


if __name__ == "__main__":
    unittest.main()
