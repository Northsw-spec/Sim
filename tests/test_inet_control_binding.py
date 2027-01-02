"""Short source-contract tests for isolated Ethernet control-plane profiles."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_control_binding import BINDING_ID, MODULE
from sim.binding_registry import GRAPH_BINDINGS
from sim.model_binding import executable_ned_types_for_document
from tools.typed_v3_control_fixture import control_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class ControlBindingTests(unittest.TestCase):
    def test_typed_profiles_compile_and_select_native_extension(self):
        for kind, protocol in (("network.discovery.lldp", 1),
                               ("network.aggregation.lacp", 2),
                               ("network.redundancy.vrrp", 3)):
            with self.subTest(kind=kind):
                document = control_document(kind)
                original = copy.deepcopy(document)
                result = compile_document(document, INVENTORY)
                self.assertEqual(document, original)
                self.assertIn(f".protocol = {protocol}", result.ini_source)
                self.assertIn(".systemId = 1", result.ini_source)
                self.assertIn("SimControlPort", result.ned_source)
                self.assertIn(MODULE, executable_ned_types_for_document(document))

    def test_invalid_profiles_are_rejected(self):
        mutations = (
            lambda d: d["facts"][1]["data"].update(portId=1),
            lambda d: d["facts"][0]["data"].update(systemId=True),
            lambda d: d["facts"][0]["data"].update(chassisId="å" * 128),
            lambda d: d["elements"][0]["properties"]["binding"].update(parameters={"protocol": 1}),
            lambda d: d["facts"].pop(),
            lambda d: d["relations"].clear(),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "node0", "path": "protocol", "value": 2}),
        )
        for mutate in mutations:
            document = control_document("network.discovery.lldp")
            mutate(document)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(document, INVENTORY)

    def test_vrrp_rejects_mismatched_virtual_address_and_missing_segment_link(self):
        for mutate in (lambda d: d["facts"][0]["data"].update(virtualAddress="192.0.2.254"),
                       lambda d: d["relations"].pop()):
            document = control_document("network.redundancy.vrrp")
            mutate(document)
            with self.assertRaises(DocumentError):
                compile_document(document, INVENTORY)

    def test_control_modules_cannot_run_without_facts_or_with_ambiguous_lldp_ids(self):
        document = control_document("network.discovery.lldp")
        document["facts"].clear()
        with self.assertRaises(DocumentError):
            compile_document(document, INVENTORY)
        document = control_document("network.discovery.lldp")
        document["facts"][1]["data"]["chassisId"] = "node0"
        with self.assertRaises(DocumentError):
            compile_document(document, INVENTORY)

    def test_native_proof_cases_compile(self):
        from tools.run_v3_control_integration import cases
        from sim.assess import validate_expectations

        for label, document, expectations in cases(True):
            with self.subTest(case=label):
                compile_document(document, INVENTORY)
                validate_expectations(expectations)

    def test_product_source_is_pinned_and_adapter_registered(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.product_types, {MODULE})
        product, = (p for p in INVENTORY["productModules"] if p["type"] == MODULE)
        for path, digest in (("cppSource", "cppSourceSha256"), ("nedSource", "nedSourceSha256")):
            self.assertEqual(hashlib.sha256((ROOT / product[path]).read_bytes()).hexdigest(),
                             product[digest])

    def test_product_gate_audit_checks_source_and_signature(self):
        from sim.ned_gate_contracts import PRODUCT_NED_GATE_CONTRACTS, NedGateShape
        from tools.audit_ned_gates import audit_product_direct_gate_contracts

        contract, = PRODUCT_NED_GATE_CONTRACTS
        result = audit_product_direct_gate_contracts(INVENTORY, ROOT)
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["verifiedProductDirectGates"]), 1)
        for invalid in (replace(contract, source_sha256="0" * 64),
                        replace(contract, direct_gates=(NedGateShape("ethg", "input"),))):
            with self.subTest(contract=invalid):
                result = audit_product_direct_gate_contracts(INVENTORY, ROOT, (invalid,))
                self.assertTrue(result["findings"])


if __name__ == "__main__":
    unittest.main()
