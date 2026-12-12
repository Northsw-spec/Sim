"""Adversarial NED vector-size SOURCE provenance, never runtime gate count."""
from __future__ import annotations

import copy
import unittest

from sim.ned_gate_contracts import NedGateContract, NedGateShape
from sim.ned_effective_gate_contracts import NedEffectiveGateContract
from sim.ned_gate_vector_size_contracts import NedGateVectorSizeSource
from tools.audit_ned_gates import audit_direct_gate_contracts
from tools.audit_ned_effective_gates import audit_effective_gate_contracts
from tools.audit_ned_gate_vector_sizes import audit_ned_gate_vector_size_sources

SHA = "a" * 64
SOURCE = "DISCOVERED_AST_NOT_EXECUTABLE"
ROOT = "example.ModuleBase"
LAYER = "example.LinkLayer"
OWNER = "example.Device"
GATE = NedGateShape("ethg", "inout", True, "numEthInterfaces")

DIRECT = (
    NedGateContract(ROOT, SHA, "module", ()),
    NedGateContract(LAYER, SHA, "module", (GATE,)),
    NedGateContract(OWNER, SHA, "module", ()),
    NedGateContract("example.Standalone", SHA, "module",
                    (NedGateShape("unsized", "inout", True),)),
)
EFFECTIVE = (
    NedEffectiveGateContract(OWNER, (ROOT, LAYER, OWNER), (GATE,)),
)
CLAIMS = (
    NedGateVectorSizeSource(
        OWNER, "ethg", "numEthInterfaces",
        ((LAYER, "0", True), (OWNER, "1", True)),
    ),
    NedGateVectorSizeSource("example.Standalone", "unsized", None),
)


def parameter(name: str, dtype: str | None, expression: str,
              default: bool = True) -> dict:
    return {
        "name": name, "type": dtype, "declaredValue": expression,
        "isPattern": False, "isDefault": default,
    }


def row(name: str, *, extends=(), params=(), gates=()) -> dict:
    return {
        "type": name, "kind": "module", "sourceSha256": SHA,
        "status": SOURCE, "inventoryMatched": True,
        "extends": list(extends), "imports": [], "innerTypes": [],
        "parameters": list(params), "gates": [
            {
                "name": g.name, "direction": g.direction,
                "isVector": g.is_vector, "sizeExpression": g.size_expression,
            } for g in gates
        ],
    }


def rows():
    return {
        ROOT: row(ROOT),
        LAYER: row(
            LAYER, extends=["ModuleBase"],
            params=[parameter("numEthInterfaces", "int", "0")],
            gates=[GATE],
        ),
        OWNER: row(
            OWNER, extends=["LinkLayer"],
            params=[parameter("numEthInterfaces", None, "1")],
        ),
        "example.Standalone": row(
            "example.Standalone", gates=[NedGateShape("unsized", "inout", True)],
        ),
    }


def audit(index=None, claims=CLAIMS):
    index = index if index is not None else rows()
    direct = audit_direct_gate_contracts(index, DIRECT)
    inherited = audit_effective_gate_contracts(
        index, direct["verifiedDirectGateShapes"], EFFECTIVE,
    )
    return audit_ned_gate_vector_size_sources(
        index, direct["verifiedDirectGateShapes"],
        inherited["verifiedInheritedGateShapes"], claims,
    )


class ReviewedNedVectorSourceTests(unittest.TestCase):
    def test_inherited_default_override_is_source_text_only(self):
        report = audit()
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["contractsChecked"], 2)
        sized = next(x for x in report["verifiedVectorSizeSourceExpressions"]
                     if x["gate"] == "ethg")
        self.assertEqual(sized["sourceSizeSymbol"], "numEthInterfaces")
        self.assertEqual(sized["latestSourceExpression"], {
            "sourceType": OWNER, "expressionText": "1", "isDefault": True,
        })
        self.assertEqual(
            [x["sourceType"] for x in sized["sourceExpressionHistory"]],
            [LAYER, OWNER],
        )
        self.assertIsNone(sized["evaluatedInstanceGateCount"])
        self.assertEqual(sized["status"],
                         "SOURCE_REVIEWED_NED_VECTOR_EXPRESSION_ONLY")

    def test_unsized_vector_is_not_scalar_or_instance_zero(self):
        report = audit()
        free = next(x for x in report["verifiedVectorSizeSourceExpressions"]
                    if x["gate"] == "unsized")
        self.assertEqual(free["sizeMode"], "UNSIZED_VECTOR_DECLARATION")
        self.assertIsNone(free["sourceSizeSymbol"])
        self.assertIsNone(free["latestSourceExpression"])
        self.assertIsNone(free["evaluatedInstanceGateCount"])

    def test_source_expression_changes_are_detected_without_evaluation(self):
        for changed in ("2", "1 + 1", "numOther"):
            index = rows()
            index[OWNER]["parameters"][0]["declaredValue"] = changed
            with self.subTest(expression=changed):
                report = audit(index)
                self.assertIn("defaults/overrides drifted",
                              " ".join(report["findings"]))
                self.assertEqual(len(report["verifiedVectorSizeSourceExpressions"]), 1)

    def test_requires_int_symbol_before_any_untyped_override(self):
        for mutation in (
            lambda r: r[LAYER]["parameters"][0].update(type="string"),
            lambda r: r[LAYER]["parameters"].clear(),
            lambda r: r[LAYER]["parameters"][0].update(type=None),
        ):
            index = rows()
            mutation(index)
            report = audit(index)
            self.assertTrue(report["findings"])
            self.assertEqual(len(report["verifiedVectorSizeSourceExpressions"]), 1)
        index = rows()
        index[LAYER]["parameters"].append(copy.deepcopy(index[LAYER]["parameters"][0]))
        self.assertIn("duplicate NED size symbol", " ".join(audit(index)["findings"]))

    def test_rejects_typed_redeclaration_of_inherited_size_symbol(self):
        index = rows()
        index[OWNER]["parameters"][0]["type"] = "int"
        report = audit(index)
        self.assertIn("unexpected second typed", " ".join(report["findings"]))

    def test_default_flag_change_is_source_drift(self):
        index = rows()
        index[OWNER]["parameters"][0]["isDefault"] = False
        report = audit(index)
        self.assertIn("defaults/overrides drifted", " ".join(report["findings"]))

    def test_wrong_gate_size_symbol_is_not_accepted(self):
        index = rows()
        index[LAYER]["gates"][0]["sizeExpression"] = "numElse"
        report = audit(index)
        self.assertIn("unreviewed direct-only NED gate ancestry",
                      " ".join(report["findings"]))
        # An injected contradictory contract cannot pass the unchanged proof.
        modified = NedGateVectorSizeSource(
            OWNER, "ethg", "different", CLAIMS[0].reviewed_source_expressions,
        )
        self.assertIn("not a reviewed symbol",
                      " ".join(audit(claims=(modified,))["findings"]))

    def test_an_unreviewed_ancestor_removes_all_inherited_size_proofs(self):
        index = rows()
        index[LAYER]["sourceSha256"] = "b" * 64
        report = audit(index)
        self.assertIn("unreviewed direct-only NED gate ancestry",
                      " ".join(report["findings"]))
        self.assertEqual(len(report["verifiedVectorSizeSourceExpressions"]), 1)

    def test_unsized_claim_cannot_claim_parametric_gate(self):
        claim = NedGateVectorSizeSource(OWNER, "ethg", None)
        report = audit(claims=(claim,))
        self.assertIn("unsized NED gate vector signature differs",
                      " ".join(report["findings"]))

    def test_duplicate_vector_contract_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate reviewed NED gate vector"):
            audit(claims=CLAIMS + CLAIMS[:1])

    def test_root_only_claims_require_real_root(self):
        index = rows()
        index["example.Standalone"]["extends"] = ["ModuleBase"]
        report = audit(index)
        self.assertIn("unreviewed direct-only", " ".join(report["findings"]))


if __name__ == "__main__":
    unittest.main()
