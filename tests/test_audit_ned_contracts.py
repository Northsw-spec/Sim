"""Adversarial NEDXML-to-curated-contract comparisons; never runtime proof."""
from __future__ import annotations

import copy
import unittest

from sim.ned_model_contracts import (
    NedInterfaceContract, NedSubmoduleSlot, NedTypeContract, NedVectorSlotContract,
)
from sim.ned_gate_contracts import NedGateContract, NedGateShape
from sim.ned_effective_gate_contracts import NedEffectiveGateContract
from sim.ned_gate_vector_size_contracts import NedGateVectorSizeSource
from tools.audit_ned_contracts import STATUS, audit_reviewed_contracts

SHA = "a" * 64
ALT = "b" * 64

MODELS = (
    NedTypeContract("example.Base", SHA, own_parameters={"n": "int"}),
    NedTypeContract(
        "example.App", SHA, parent="example.Base",
        implements=frozenset({"example.IApp"}),
        parametric_slots={"flow": NedSubmoduleSlot("example.IApp", "", "always")},
        static_submodules={"io": "example.Fixed"},
        complete_direct_submodules=True,
    ),
    NedTypeContract(
        "example.Fallback", SHA, implements=frozenset({"example.IApp"}),
        complete_parameter_inheritance=False,
    ),
)
INTERFACES = (
    NedInterfaceContract("example.IApp", SHA, "example.Fallback", SHA),
)
VECTORS = (
    NedVectorSlotContract(
        "example.Owner", SHA, "example.Base", SHA, "apps", "n",
        "example.IApp", SHA,
    ),
)


def row(name: str, kind: str, *, extends=(), implements=(), params=(),
        children=(), properties=(), imports=()) -> dict:
    return {
        "type": name, "kind": kind, "sourceSha256": SHA,
        "imports": list(imports), "innerTypes": [],
        "inventoryMatched": True, "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        "extends": list(extends), "implements": list(implements),
        "parameters": list(params), "submodules": list(children),
        "properties": list(properties),
    }


def fixture() -> dict:
    rows = [
        row("example.Base", "module", params=[{
            "name": "n", "type": "int", "isPattern": False,
        }], children=[{
            "name": "apps", "type": None, "likeType": "IApp",
            "vectorSizeExpression": "n", "likeExpression": None,
            "typenameHasDefault": False, "condition": None,
        }]),
        row("example.Owner", "module", extends=["Base"]),
        row("example.App", "module", extends=["Base"], implements=["IApp"],
            children=[{
                "name": "flow", "type": None, "likeType": "IApp",
                "vectorSizeExpression": None, "likeExpression": '""',
                "typenameHasDefault": True, "condition": None,
            }, {
                "name": "io", "type": "Fixed", "likeType": None,
                "vectorSizeExpression": None, "likeExpression": None,
                "condition": None,
            }]),
        row("example.IApp", "moduleinterface", properties=[{
            "name": "omittedTypename",
            "keys": [{"name": "", "literals": ["Fallback"]}],
        }]),
        row("example.Fallback", "simple", implements=["IApp"]),
        row("example.Fixed", "simple"),
    ]
    return {
        "schemaVersion": 1, "kind": "inet-ned-ast-source-shapes",
        "status": "DISCOVERED_AST_NOT_EXECUTABLE", "inetVersion": "4.7.0",
        "topLevelDeclarationsParsed": len(rows),
        "innerTypeDeclarationsParsed": 0,
        "inventoryMismatches": [], "declarations": rows,
    }


def audit(index: dict) -> dict:
    return audit_reviewed_contracts(
        index, model_contracts=MODELS,
        interface_contracts=INTERFACES, vector_contracts=VECTORS,
        gate_contracts=(), effective_gate_contracts=(),
        gate_vector_size_contracts=(), channel_contracts=(),
    )


def find(index: dict, name: str) -> dict:
    return next(row for row in index["declarations"] if row["type"] == name)


class ReviewedNedAuditTests(unittest.TestCase):
    def test_curated_provenance_and_shape_pass_without_executable_claims(self):
        report = audit(fixture())
        self.assertTrue(report["passed"], report["findings"])
        self.assertEqual(report["status"], STATUS)
        self.assertEqual(report["sourceContractsChecked"], 5)
        self.assertEqual(report["modelContractsChecked"], 3)
        self.assertEqual(len(report["verifiedReviewedLikeSelections"]), 1)
        self.assertEqual(
            report["verifiedReviewedLikeSelections"][0]["selectedType"],
            "example.Fallback",
        )
        self.assertEqual(report["vectorContractsChecked"], 1)
        self.assertEqual(report["interfaceContractsChecked"], 1)
        self.assertEqual(report["reviewedEffectiveParameterTypes"]["example.Base"],
                         {"n": "int"})
        self.assertEqual(report["reviewedEffectiveParameterTypes"]["example.App"],
                         {"n": "int"})
        self.assertNotIn("EXECUTABLE", str(report))

    def test_unknown_discovered_shape_is_not_automatically_granted(self):
        idx = fixture()
        idx["declarations"].append(row("example.Unreviewed", "simple"))
        idx["topLevelDeclarationsParsed"] += 1
        idx["inventoryMismatches"] = ["example.Unreviewed"]
        report = audit(idx)
        self.assertTrue(report["passed"])
        self.assertEqual(report["sourceContractsChecked"], 5)
        self.assertEqual(report["unreviewedInventoryMismatches"],
                         ["example.Unreviewed"])

    def test_rejects_hash_drift_and_unmatched_reviewed_sources(self):
        for field, value in (("sourceSha256", ALT), ("inventoryMatched", False),
                             ("status", "EXECUTABLE")):
            with self.subTest(field=field):
                idx = fixture()
                find(idx, "example.App")[field] = value
                self.assertFalse(audit(idx)["passed"])

    def test_rejects_parent_and_interface_drift(self):
        for changed in (
            lambda row: row["extends"].clear(),
            lambda row: row["extends"].__setitem__(0, "DifferentBase"),
            lambda row: row["implements"].clear(),
        ):
            idx = fixture()
            changed(find(idx, "example.App"))
            self.assertFalse(audit(idx)["passed"])

    def test_rejects_direct_parameter_change_and_pattern_substitution(self):
        for change in (
            lambda p: p.__setitem__("type", "string"),
            lambda p: p.__setitem__("name", "other"),
            lambda p: p.__setitem__("isPattern", True),
        ):
            idx = fixture()
            change(find(idx, "example.Base")["parameters"][0])
            self.assertFalse(audit(idx)["passed"])

    def test_rejects_parametric_default_and_interface_and_guard(self):
        for field, value in (
            ("likeExpression", '"NonFallback"'),
            ("likeExpression", "not-a-literal"),
            ("likeType", "IAlienApp"),
            ("typenameHasDefault", False),
            ("condition", 'typename != ""'),
            ("type", "ConcreteFlow"),
            ("vectorSizeExpression", "n"),
        ):
            with self.subTest(field=field):
                idx = fixture()
                child = find(idx, "example.App")["submodules"][0]
                child[field] = value
                self.assertFalse(audit(idx)["passed"])

    def test_rejects_static_child_drift_and_missing_or_extra_children(self):
        for mutation in ("wrong", "missing", "extra"):
            idx = fixture()
            children = find(idx, "example.App")["submodules"]
            if mutation == "wrong":
                children[1]["type"] = "BadIo"
            elif mutation == "missing":
                children.pop()
            else:
                children.append({"name": "rogue"})
            with self.subTest(mutation=mutation):
                self.assertFalse(audit(idx)["passed"])

    def test_rejects_vector_owner_chain_and_signature_drift(self):
        for mutation in ("chain", "vector", "size", "default", "guard"):
            idx = fixture()
            base = find(idx, "example.Base")
            if mutation == "chain":
                find(idx, "example.Owner")["extends"] = ["Other"]
            elif mutation == "vector":
                base["submodules"][0]["likeType"] = "IWrongApp"
            elif mutation == "size":
                base["submodules"][0]["vectorSizeExpression"] = "other"
            elif mutation == "default":
                base["submodules"][0]["likeExpression"] = '"Unexpected"'
            else:
                base["submodules"][0]["condition"] = 'n > 0'
            with self.subTest(mutation=mutation):
                self.assertFalse(audit(idx)["passed"])

    def test_rejects_interface_fallback_drift(self):
        idx = fixture()
        find(idx, "example.IApp")["properties"][0]["keys"][0]["literals"] = [
            "WrongFallback"
        ]
        self.assertIn("@omittedTypename", " ".join(audit(idx)["findings"]))
        idx = fixture()
        find(idx, "example.Fallback")["sourceSha256"] = ALT
        self.assertFalse(audit(idx)["passed"])

    def test_reviewed_nonempty_parametric_default_needs_interface_and_sha(self):
        idx = fixture()
        app = find(idx, "example.App")
        app["submodules"][0]["likeExpression"] = '"Selected"'
        selected = NedTypeContract(
            "example.Selected", SHA, implements=frozenset({"example.IApp"}),
            complete_parameter_inheritance=False,
        )
        with_default = (
            MODELS[0],
            NedTypeContract(
                "example.App", SHA, parent="example.Base",
                implements=frozenset({"example.IApp"}),
                parametric_slots={
                    "flow": NedSubmoduleSlot("example.IApp", "example.Selected", "always"),
                },
                static_submodules={"io": "example.Fixed"},
                complete_direct_submodules=True,
            ),
            MODELS[2], selected,
        )
        idx["declarations"].append(row("example.Selected", "simple",
                                        implements=["IApp"]))
        idx["topLevelDeclarationsParsed"] += 1
        def check():
            return audit_reviewed_contracts(
                idx, model_contracts=with_default,
                interface_contracts=INTERFACES, vector_contracts=VECTORS,
        gate_contracts=(), effective_gate_contracts=(),
        gate_vector_size_contracts=(), channel_contracts=(),
            )
        report = check()
        self.assertTrue(report["passed"], report["findings"])
        self.assertEqual(report["verifiedReviewedLikeSelections"][0]["selectedType"],
                         "example.Selected")
        # A syntactically valid typename with a wrong interface must be
        # rejected even if the spelling and SHA-reviewed name are unchanged.
        find(idx, "example.Selected")["implements"] = []
        self.assertFalse(check()["passed"])
        find(idx, "example.Selected")["implements"] = ["IApp"]
        find(idx, "example.Selected")["sourceSha256"] = ALT
        self.assertFalse(check()["passed"])

    def test_empty_omitted_typename_fallback_must_really_implement_interface(self):
        idx = fixture()
        find(idx, "example.Fallback")["implements"] = []
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("omitted typename fallback", " ".join(report["findings"]))

    def test_ambiguous_simple_fallback_typename_is_rejected(self):
        idx = fixture()
        idx["declarations"].append(row("other.Fallback", "simple"))
        idx["topLevelDeclarationsParsed"] += 1
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("ambiguous", " ".join(report["findings"]))

    def test_complete_reviewed_inheritance_rejects_unreviewed_typed_fields(self):
        idx = fixture()
        find(idx, "example.App")["parameters"] = [
            {"name": "newSourceField", "type": "string", "isPattern": False},
        ]
        result = audit(idx)
        self.assertFalse(result["passed"])
        self.assertIn("unreviewed typed parameter", " ".join(result["findings"]))

    def test_untyped_assignment_must_reference_inherited_field(self):
        idx = fixture()
        find(idx, "example.App")["parameters"] = [
            {"name": "n", "type": None, "isPattern": False},
        ]
        self.assertTrue(audit(idx)["passed"])
        find(idx, "example.App")["parameters"][0]["name"] = "missing"
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("untyped assignment", " ".join(report["findings"]))

    def test_complete_type_inheritance_cannot_hide_upstream_parent(self):
        idx = fixture()
        find(idx, "example.Base")["extends"] = ["Undisclosed"]
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("omits upstream parent", " ".join(report["findings"]))

    def test_unreviewed_ancestor_cannot_yield_complete_parameter_claim(self):
        idx = fixture()
        partial_base = NedTypeContract(
            "example.Base", SHA, own_parameters={"n": "int"},
            complete_parameter_inheritance=False,
        )
        result = audit_reviewed_contracts(
            idx, model_contracts=(partial_base, MODELS[1]),
            interface_contracts=INTERFACES, vector_contracts=VECTORS,
        gate_contracts=(), effective_gate_contracts=(),
        gate_vector_size_contracts=(), channel_contracts=(),
        )
        self.assertFalse(result["passed"])
        self.assertIn("unreviewed ancestor", " ".join(result["findings"]))

    def test_inner_ned_type_cannot_shadow_reviewed_interface(self):
        idx = fixture()
        scoped = find(idx, "example.App")
        scoped["innerTypes"].append({
            "name": "IApp", "kind": "moduleinterface",
            "qualifiedOwnerScopedName": "example.App.IApp",
            "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        })
        idx["innerTypeDeclarationsParsed"] += 1
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("inner NED type shadows", " ".join(report["findings"]))

    def test_inherited_inner_ned_type_cannot_shadow_reviewed_interface(self):
        idx = fixture()
        ancestor = find(idx, "example.Base")
        ancestor["innerTypes"].append({
            "name": "IApp", "kind": "moduleinterface",
            "qualifiedOwnerScopedName": "example.Base.IApp",
            "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        })
        idx["innerTypeDeclarationsParsed"] += 1
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("inner NED type shadows", " ".join(report["findings"]))

    def test_inconsistent_inner_ned_count_or_status_is_rejected(self):
        idx = fixture()
        idx["innerTypeDeclarationsParsed"] = 1
        with self.assertRaisesRegex(ValueError, "inner-type"):
            audit(idx)
        idx = fixture()
        find(idx, "example.App")["innerTypes"] = [{
            "name": "IApp", "status": "EXECUTABLE",
        }]
        idx["innerTypeDeclarationsParsed"] = 1
        with self.assertRaisesRegex(ValueError, "inner-type"):
            audit(idx)

    def test_full_gate_ancestry_is_part_of_main_native_contract_audit(self):
        idx = fixture()
        find(idx, "example.Base")["gates"] = []
        find(idx, "example.App")["gates"] = []
        gates = (
            NedGateContract("example.Base", SHA, "module", ()),
            NedGateContract("example.App", SHA, "module", ()),
        )
        ancestry = (NedEffectiveGateContract(
            "example.App", ("example.Base", "example.App"), (),
        ),)

        def run():
            return audit_reviewed_contracts(
                idx, model_contracts=MODELS,
                interface_contracts=INTERFACES, vector_contracts=VECTORS,
                gate_contracts=gates, effective_gate_contracts=ancestry,
                gate_vector_size_contracts=(), channel_contracts=(),
            )

        correct = run()
        self.assertTrue(correct["passed"], correct["findings"])
        self.assertEqual(correct["directGateContractsChecked"], 2)
        self.assertEqual(correct["inheritedGateContractsChecked"], 1)
        self.assertEqual(
            len(correct["verifiedInheritedGateShapes"]), 1,
        )
        # Source-only contracts can no longer certify an ancestral gate
        # chain after the immediate parent is modified.
        find(idx, "example.App")["extends"] = []
        wrong = run()
        self.assertFalse(wrong["passed"])
        self.assertEqual(wrong["verifiedInheritedGateShapes"], [])
        self.assertIn("missing or ambiguous parent", " ".join(wrong["findings"]))

    def test_vector_size_provenance_failure_fails_main_native_audit(self):
        idx = fixture()
        base = find(idx, "example.Base")
        app = find(idx, "example.App")
        base["parameters"][0].update({
            "declaredValue": "0", "isDefault": True,
        })
        app["parameters"] = [{
            "name": "n", "type": None, "isPattern": False,
            "isDefault": True, "declaredValue": "1",
        }]
        base["gates"] = [{
            "name": "ethg", "direction": "inout", "isVector": True,
            "sizeExpression": "n",
        }]
        app["gates"] = []
        vector = NedGateShape("ethg", "inout", True, "n")
        direct = (
            NedGateContract("example.Base", SHA, "module", (vector,)),
            NedGateContract("example.App", SHA, "module", ()),
        )
        ancestry = (NedEffectiveGateContract(
            "example.App", ("example.Base", "example.App"), (vector,),
        ),)
        sources = (NedGateVectorSizeSource(
            "example.App", "ethg", "n",
            (("example.Base", "0", True), ("example.App", "1", True)),
        ),)

        def run():
            return audit_reviewed_contracts(
                idx, model_contracts=MODELS,
                interface_contracts=INTERFACES, vector_contracts=VECTORS,
                gate_contracts=direct, effective_gate_contracts=ancestry,
                gate_vector_size_contracts=sources, channel_contracts=(),
            )

        correct = run()
        self.assertTrue(correct["passed"], correct["findings"])
        self.assertEqual(correct["gateVectorSizeSourceContractsChecked"], 1)
        self.assertEqual(len(correct["verifiedVectorSizeSourceExpressions"]), 1)
        self.assertIsNone(
            correct["verifiedVectorSizeSourceExpressions"][0][
                "evaluatedInstanceGateCount"
            ]
        )
        app["parameters"][0]["declaredValue"] = "2"
        bad = run()
        self.assertFalse(bad["passed"])
        self.assertIn("defaults/overrides drifted", " ".join(bad["findings"]))
        self.assertEqual(bad["verifiedVectorSizeSourceExpressions"], [])

    def test_scoped_imports_control_reviewed_parent_and_interface(self):
        idx = fixture()
        owner = find(idx, "example.App")
        idx["declarations"].append(row("another.Base", "simple"))
        idx["declarations"].append(row("another.IApp", "moduleinterface"))
        idx["topLevelDeclarationsParsed"] = len(idx["declarations"])
        # Imports take precedence over a same-package name, so shadowing
        # must be detected rather than comparing just the short spelling.
        owner["imports"] = ["another.Base", "another.IApp"]
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertTrue(any("extends changed" in x for x in report["findings"]))
        self.assertTrue(any("missing direct like interface" in x
                            for x in report["findings"]))
        owner["imports"] = ["example.Base", "example.IApp"]
        self.assertTrue(audit(idx)["passed"])

    def test_scoped_imports_detect_ambiguous_wildcards(self):
        idx = fixture()
        owner = find(idx, "example.App")
        idx["declarations"].append(row("another.IApp", "moduleinterface"))
        idx["topLevelDeclarationsParsed"] += 1
        owner["imports"] = ["example.*", "another.*"]
        report = audit(idx)
        self.assertFalse(report["passed"])
        self.assertIn("ambiguous wildcard", " ".join(report["findings"]))

    def test_unavailable_source_import_metadata_is_not_trusted(self):
        idx = fixture()
        find(idx, "example.App").pop("imports")
        with self.assertRaisesRegex(ValueError, "source imports"):
            audit(idx)

    def test_rejects_malformed_or_replayed_index_provenance(self):
        for field, bad in (
            ("inetVersion", "4.8.0"), ("schemaVersion", 2),
            ("status", "EXECUTABLE"),
            ("kind", "untrusted"),
        ):
            idx = fixture()
            idx[field] = bad
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "schema"):
                audit(idx)
        idx = fixture()
        idx["declarations"].append(copy.deepcopy(idx["declarations"][0]))
        idx["topLevelDeclarationsParsed"] += 1
        with self.assertRaisesRegex(ValueError, "duplicate"):
            audit(idx)


if __name__ == "__main__":
    unittest.main()
