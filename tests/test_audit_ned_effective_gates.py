"""Adversarial full NED gate ancestry audit; source proof, never runtime."""
from __future__ import annotations

import copy
import unittest

from sim.ned_effective_gate_contracts import NedEffectiveGateContract
from sim.ned_gate_contracts import NedGateContract, NedGateShape
from tools.audit_ned_effective_gates import audit_effective_gate_contracts
from tools.audit_ned_gates import audit_direct_gate_contracts

SHA = "a" * 64
SOURCE = "DISCOVERED_AST_NOT_EXECUTABLE"
ROOT = "example.ModuleBase"
SWITCH = "example.LinkLayer"
OWNER = "example.Device"
ETHG = NedGateShape("ethg", "inout", True, "numEthInterfaces")

DIRECT = (
    NedGateContract(ROOT, SHA, "module", ()),
    NedGateContract(SWITCH, SHA, "module", (ETHG,)),
    NedGateContract(OWNER, SHA, "module", ()),
)
EFFECTIVE = (
    NedEffectiveGateContract(
        OWNER, (ROOT, SWITCH, OWNER), (ETHG,),
    ),
)


def rows():
    return {
        ROOT: {
            "type": ROOT, "kind": "module", "sourceSha256": SHA,
            "status": SOURCE, "inventoryMatched": True,
            "imports": [], "innerTypes": [], "extends": [], "gates": [],
        },
        SWITCH: {
            "type": SWITCH, "kind": "module", "sourceSha256": SHA,
            "status": SOURCE, "inventoryMatched": True,
            "imports": [], "innerTypes": [], "extends": ["ModuleBase"],
            "gates": [{
                "name": ETHG.name, "direction": ETHG.direction,
                "isVector": ETHG.is_vector,
                "sizeExpression": ETHG.size_expression,
            }],
        },
        OWNER: {
            "type": OWNER, "kind": "module", "sourceSha256": SHA,
            "status": SOURCE, "inventoryMatched": True,
            "imports": [], "innerTypes": [], "extends": ["LinkLayer"],
            "gates": [],
        },
    }


def audit(index=None, direct=DIRECT, effective=EFFECTIVE):
    index = index or rows()
    direct_result = audit_direct_gate_contracts(index, direct)
    return audit_effective_gate_contracts(
        index, direct_result["verifiedDirectGateShapes"], effective,
    )


class CompleteNedGateAncestryTests(unittest.TestCase):
    def test_inheritance_includes_only_source_bound_direct_gates(self):
        report = audit()
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["contractsChecked"], 1)
        self.assertEqual(len(report["verifiedInheritedGateShapes"]), 1)
        proof = report["verifiedInheritedGateShapes"][0]
        self.assertEqual(proof["status"], "SOURCE_REVIEWED_INHERITED_GATES_ONLY")
        self.assertEqual([x["nedType"] for x in proof["rootToOwner"]],
                         [ROOT, SWITCH, OWNER])
        self.assertEqual(proof["declaredGateShapes"], [{
            "name": "ethg", "direction": "inout", "isVector": True,
            "sizeExpression": "numEthInterfaces", "declaredBy": SWITCH,
        }])

    def test_unreviewed_intermediate_gate_source_cannot_be_skipped(self):
        for field, altered in (
            ("sourceSha256", "b" * 64),
            ("inventoryMatched", False),
            ("status", "EXECUTABLE"),
        ):
            index = rows()
            index[SWITCH][field] = altered
            with self.subTest(field=field):
                report = audit(index)
                self.assertEqual(report["verifiedInheritedGateShapes"], [])
                self.assertIn("missing hash-reviewed", " ".join(report["findings"]))
        # An unknown extra port invalidates the DIRECT contract and therefore
        # also invalidates the downstream effective gate claim.
        index = rows()
        index[SWITCH]["gates"].append({
            "name": "rogue", "direction": "input",
            "isVector": False, "sizeExpression": None,
        })
        self.assertTrue(audit(index)["findings"])

    def test_cannot_skip_missing_or_inserted_ancestor(self):
        index = rows()
        index[OWNER]["extends"] = ["ModuleBase"]
        self.assertIn("ancestor path differs", " ".join(audit(index)["findings"]))
        index = rows()
        index[SWITCH]["extends"] = []
        self.assertIn("missing or ambiguous parent", " ".join(audit(index)["findings"]))
        index = rows()
        index[ROOT]["extends"] = ["Alien"]
        self.assertIn("unreviewed ancestor", " ".join(audit(index)["findings"]))

    def test_redeclared_inherited_gate_needs_separate_override_proof(self):
        index = rows()
        index[OWNER]["gates"] = copy.deepcopy(index[SWITCH]["gates"])
        with_gate = (
            DIRECT[0], DIRECT[1],
            NedGateContract(OWNER, SHA, "module", (ETHG,)),
        )
        report = audit(index, direct=with_gate)
        self.assertIn("redeclared without", " ".join(report["findings"]))
        self.assertEqual(report["verifiedInheritedGateShapes"], [])

    def test_expected_declared_gate_vector_shape_cannot_be_approximated(self):
        for shape in (
            NedGateShape("ethg", "inout", True, None),
            NedGateShape("ethg", "inout", False),
            NedGateShape("ethg", "input", True, "numEthInterfaces"),
            NedGateShape("different", "inout", True, "numEthInterfaces"),
        ):
            with self.subTest(shape=shape):
                contract = NedEffectiveGateContract(
                    OWNER, (ROOT, SWITCH, OWNER), (shape,),
                )
                report = audit(effective=(contract,))
                self.assertIn("shape differs", " ".join(report["findings"]))

    def test_name_shadowing_of_parent_is_rejected(self):
        index = rows()
        index[OWNER]["innerTypes"] = [{
            "name": "LinkLayer", "status": SOURCE,
        }]
        report = audit(index)
        self.assertIn("inner NED type shadows", " ".join(report["findings"]))

    def test_bad_chain_or_duplicate_effective_claim_is_rejected(self):
        for chain in (
            (ROOT, SWITCH),
            (ROOT, SWITCH, OWNER, OWNER),
            (),
        ):
            with self.subTest(chain=chain):
                contract = NedEffectiveGateContract(OWNER, chain, (ETHG,))
                self.assertIn("invalid complete", " ".join(audit(
                    effective=(contract,),
                )["findings"]))
        with self.assertRaisesRegex(ValueError, "duplicate curated"):
            audit(effective=EFFECTIVE + EFFECTIVE)
        duplicate = NedEffectiveGateContract(
            OWNER, (ROOT, SWITCH, OWNER), (ETHG, ETHG),
        )
        with self.assertRaisesRegex(ValueError, "duplicate expected"):
            audit(effective=(duplicate,))

    def test_unreviewed_root_not_treated_as_complete_ancestry(self):
        index = rows()
        index.pop(ROOT)
        report = audit(index)
        self.assertEqual(report["verifiedInheritedGateShapes"], [])
        self.assertIn("missing hash-reviewed", " ".join(report["findings"]))

    def test_independent_gate_interface_not_added_to_extends_chain(self):
        index = rows()
        index[OWNER]["implements"] = ["IModule"]
        report = audit(index)
        self.assertEqual(report["findings"], [])
        self.assertEqual(len(report["verifiedInheritedGateShapes"]), 1)


if __name__ == "__main__":
    unittest.main()
