"""Adversarial source-only checks for reviewed parametric NED like candidates."""
from __future__ import annotations

import unittest

from sim.ned_model_contracts import NedTypeContract
from tools.ned_parametric_types import verify_reviewed_like_candidate

SHA = "a" * 64


def entry(name, kind, *, implements=(), extends=(), imports=()):
    return {
        "type": name, "kind": kind, "inventoryMatched": True,
        "status": "DISCOVERED_AST_NOT_EXECUTABLE", "sourceSha256": SHA,
        "implements": list(implements), "extends": list(extends),
        "imports": list(imports),
    }


def fixture():
    rows = [
        entry("example.ILink", "moduleinterface"),
        entry("example.Parent", "simple", implements=["ILink"]),
        entry("example.Device", "simple", extends=["Parent"]),
        entry("example.Other", "simple"),
    ]
    models = [
        NedTypeContract("example.Parent", SHA, implements=frozenset({"example.ILink"}),
                        complete_parameter_inheritance=False),
        NedTypeContract("example.Device", SHA, parent="example.Parent",
                        complete_parameter_inheritance=False),
    ]
    return {row["type"]: row for row in rows}, models


class ReviewedParametricNedTypeTests(unittest.TestCase):
    def test_scoped_reviewed_parent_can_supply_interface(self):
        rows, models = fixture()
        result = verify_reviewed_like_candidate(
            "Device", "example.Device", "example.ILink", rows, models,
        )
        self.assertEqual(result["selectedType"], "example.Device")
        self.assertEqual(result["requiredInterface"], "example.ILink")
        self.assertEqual(result["sourceSha256"], SHA)
        self.assertEqual(result["verification"],
                         "SOURCE_REVIEWED_NED_LIKE_CANDIDATE_ONLY")

    def test_candidates_without_interface_or_curated_ancestor_are_rejected(self):
        rows, models = fixture()
        cases = [
            (rows, models[:1]),
            ({**rows, "example.Parent": entry("example.Parent", "simple")}, models),
            ({**rows, "example.Device": entry("example.Device", "simple",
                                             extends=["Other"])}, models),
        ]
        for source, reviewed in cases:
            with self.subTest(case=source.get("example.Device")), self.assertRaises(
                ValueError
            ):
                verify_reviewed_like_candidate(
                    "Device", "example.Device", "example.ILink", source, reviewed,
                )

    def test_wrong_interface_disallowed_even_with_matching_simple_name(self):
        rows, models = fixture()
        rows["example.IAlien"] = entry("example.IAlien", "moduleinterface")
        with self.assertRaisesRegex(ValueError, "does not implement"):
            verify_reviewed_like_candidate(
                "Device", "example.Device", "example.IAlien", rows, models,
            )

    def test_candidate_with_tampered_sha_or_unverified_inventory_is_rejected(self):
        for field, altered in (
            ("sourceSha256", "b" * 64),
            ("inventoryMatched", False),
            ("status", "EXECUTABLE"),
        ):
            rows, models = fixture()
            rows["example.Device"][field] = altered
            with self.subTest(field=field), self.assertRaisesRegex(
                ValueError, "not source-reviewed"
            ):
                verify_reviewed_like_candidate(
                    "Device", "example.Device", "example.ILink", rows, models,
                )

    def test_ambiguous_simple_name_rejected_but_exact_fqn_is_distinct(self):
        rows, models = fixture()
        rows["other.Device"] = entry("other.Device", "simple", implements=["ILink"])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            verify_reviewed_like_candidate(
                "Device", "example.Device", "example.ILink", rows, models,
            )
        self.assertEqual(
            verify_reviewed_like_candidate(
                "example.Device", "example.Device", "example.ILink", rows, models,
            )["selectedType"], "example.Device",
        )

    def test_import_of_declaring_ned_does_not_control_typename_literal(self):
        rows, models = fixture()
        rows["example.Device"]["imports"] = ["other.Other"]
        self.assertEqual(
            verify_reviewed_like_candidate(
                "Device", "example.Device", "example.ILink", rows, models,
            )["selectedType"], "example.Device",
        )

    def test_unreviewed_interface_and_invalid_typenames_fail_closed(self):
        rows, models = fixture()
        rows["example.ILink"]["inventoryMatched"] = False
        with self.assertRaisesRegex(ValueError, "not source-bound"):
            verify_reviewed_like_candidate(
                "Device", "example.Device", "example.ILink", rows, models,
            )
        rows, models = fixture()
        for value in ("", "Dev*ce", "Device;System.exit", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify_reviewed_like_candidate(
                    value, "example.Device", "example.ILink", rows, models,
                )


if __name__ == "__main__":
    unittest.main()
