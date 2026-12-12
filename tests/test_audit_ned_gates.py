"""Adversarial direct NED gate declaration tests; not runtime wiring evidence."""
from __future__ import annotations

import copy
import unittest

from sim.ned_gate_contracts import NedGateContract, NedGateShape
from tools.audit_ned_gates import audit_direct_gate_contracts

SHA = "a" * 64
SOURCE = "DISCOVERED_AST_NOT_EXECUTABLE"
CONTRACTS = (
    NedGateContract(
        "example.EthernetSwitch", SHA, "module",
        (NedGateShape("ethg", "inout", True, "numEthInterfaces"),),
    ),
    NedGateContract(
        "example.Ping", SHA, "simple",
        (NedGateShape("socketIn", "input"), NedGateShape("socketOut", "output")),
    ),
)


def rows():
    return {
        "example.EthernetSwitch": {
            "type": "example.EthernetSwitch", "kind": "module",
            "sourceSha256": SHA, "status": SOURCE, "inventoryMatched": True,
            "gates": [{
                "name": "ethg", "direction": "inout", "isVector": True,
                "sizeExpression": "numEthInterfaces",
            }],
        },
        "example.Ping": {
            "type": "example.Ping", "kind": "simple",
            "sourceSha256": SHA, "status": SOURCE, "inventoryMatched": True,
            "gates": [
                {"name": "socketIn", "direction": "input",
                 "isVector": False, "sizeExpression": None},
                {"name": "socketOut", "direction": "output",
                 "isVector": False, "sizeExpression": None},
            ],
        },
    }


class NativeDirectGateContractTests(unittest.TestCase):
    def test_exact_pinned_scalar_and_sized_vector(self):
        report = audit_direct_gate_contracts(rows(), CONTRACTS)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["contractsChecked"], 2)
        self.assertEqual(len(report["verifiedDirectGateShapes"]), 2)
        eth = report["verifiedDirectGateShapes"][0]
        self.assertEqual(eth["directGates"][0]["sizeExpression"],
                         "numEthInterfaces")
        self.assertEqual(eth["status"], "SOURCE_REVIEWED_DIRECT_GATES_ONLY")

    def test_fail_closed_on_gate_direction_vector_and_size_drift(self):
        for field, altered in (
            ("direction", "input"),
            ("isVector", False),
            ("sizeExpression", None),
            ("sizeExpression", "anotherSize"),
            ("name", "ethernet"),
        ):
            with self.subTest(field=field, altered=altered):
                source = rows()
                source["example.EthernetSwitch"]["gates"][0][field] = altered
                report = audit_direct_gate_contracts(source, CONTRACTS)
                self.assertNotEqual(report["findings"], [])
                self.assertEqual(len(report["verifiedDirectGateShapes"]), 1)

    def test_scalar_gate_cannot_silently_become_vector(self):
        source = rows()
        gate = source["example.Ping"]["gates"][0]
        gate["isVector"] = True
        report = audit_direct_gate_contracts(source, CONTRACTS)
        self.assertEqual(len(report["verifiedDirectGateShapes"]), 1)
        self.assertIn("direction/vector/size", " ".join(report["findings"]))

    def test_direct_gate_completeness_rejects_missing_extra_and_duplicate(self):
        for change in (
            lambda gs: gs.pop(),
            lambda gs: gs.append({
                "name": "rogue", "direction": "input",
                "isVector": False, "sizeExpression": None,
            }),
            lambda gs: gs.append(copy.deepcopy(gs[0])),
        ):
            source = rows()
            change(source["example.Ping"]["gates"])
            self.assertTrue(audit_direct_gate_contracts(source, CONTRACTS)["findings"])

    def test_source_sha_inventory_status_and_kind_must_match(self):
        for field, altered in (
            ("sourceSha256", "b" * 64),
            ("inventoryMatched", False),
            ("status", "EXECUTABLE"),
            ("kind", "channel"),
        ):
            source = rows()
            source["example.EthernetSwitch"][field] = altered
            with self.subTest(field=field):
                self.assertIn("not source-bound",
                              " ".join(audit_direct_gate_contracts(
                                  source, CONTRACTS,
                              )["findings"]))

    def test_invalid_native_shape_rejected_instead_of_coercion(self):
        for field, altered in (
            ("direction", "invalid"),
            ("isVector", 1),
            ("sizeExpression", 123),
            ("name", None),
        ):
            source = rows()
            source["example.Ping"]["gates"][0][field] = altered
            with self.subTest(field=field):
                self.assertIn("invalid native",
                              " ".join(audit_direct_gate_contracts(
                                  source, CONTRACTS,
                              )["findings"]))
        source = rows()
        source["example.Ping"]["gates"] = "not-a-list"
        self.assertTrue(audit_direct_gate_contracts(source, CONTRACTS)["findings"])

    def test_duplicate_reviewed_gate_contracts_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate source-reviewed"):
            audit_direct_gate_contracts(rows(), CONTRACTS + CONTRACTS[:1])
        bad = NedGateContract(
            "example.Ping", SHA, "simple",
            (NedGateShape("socketIn", "input"),
             NedGateShape("socketIn", "output")),
        )
        with self.assertRaisesRegex(ValueError, "duplicate reviewed"):
            audit_direct_gate_contracts(rows(), (bad,))


if __name__ == "__main__":
    unittest.main()
