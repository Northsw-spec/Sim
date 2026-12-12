"""NED source-scoped reference resolution adversarial tests."""
from __future__ import annotations

import unittest

from tools.ned_reference_resolution import resolve_ned_reference


def owner(*imports: str) -> dict:
    return {"type": "sample.group.Derived", "imports": list(imports)}


def declarations(*names: str) -> dict:
    return {name: {"type": name} for name in names}


class NedReferenceResolutionTests(unittest.TestCase):
    def test_explicit_import_takes_precedence_over_same_package(self):
        names = declarations("sample.group.Base", "other.Base")
        self.assertEqual(resolve_ned_reference(owner("other.Base"), "Base", names),
                         "other.Base")
        self.assertEqual(resolve_ned_reference(owner(), "Base", names),
                         "sample.group.Base")

    def test_explicit_import_takes_precedence_over_wildcard(self):
        names = declarations("other.Base", "third.Base", "sample.group.Base")
        self.assertEqual(resolve_ned_reference(
            owner("other.Base", "third.*"), "Base", names,
        ), "other.Base")

    def test_wildcard_respects_dots_and_recursive_double_star(self):
        names = declarations("inet.applications.ping.Ping",
                             "inet.applications.udp.Ping",
                             "inet.deep.applications.udp.Ping")
        self.assertEqual(resolve_ned_reference(
            owner("inet.applications.udp.*"), "Ping", names,
        ), "inet.applications.udp.Ping")
        self.assertEqual(resolve_ned_reference(
            owner("inet.**.udp.*"), "Ping", declarations(
                "inet.applications.ping.Ping",
                "inet.deep.applications.udp.Ping",
            ),
        ), "inet.deep.applications.udp.Ping")

    def test_no_implicit_global_basename_resolution(self):
        names = declarations("other.Base", "elsewhere.Base")
        with self.assertRaisesRegex(ValueError, "unresolved scoped"):
            resolve_ned_reference(owner(), "Base", names)

    def test_fully_qualified_reference_must_exist_exactly(self):
        names = declarations("other.Base")
        self.assertEqual(resolve_ned_reference(owner(), "other.Base", names),
                         "other.Base")
        with self.assertRaisesRegex(ValueError, "unknown fully qualified"):
            resolve_ned_reference(owner("other.Base"), "elsewhere.Base", names)

    def test_import_collision_fails_instead_of_guessing(self):
        names = declarations("other.Base", "elsewhere.Base")
        for imports in (
            ("other.Base", "elsewhere.Base"),
            ("other.*", "elsewhere.*"),
            ("other.B*", "elsewhere.*"),
        ):
            with self.subTest(imports=imports), self.assertRaisesRegex(
                ValueError, "ambiguous"
            ):
                resolve_ned_reference(owner(*imports), "Base", names)

    def test_lookups_use_source_imports_not_parametric_like_semantics(self):
        names = declarations("one.App", "two.App")
        with self.assertRaisesRegex(ValueError, "unresolved scoped"):
            resolve_ned_reference(owner(), "App", names)
        # Parametric <"App"> like IApp resolution is deliberately not
        # claimed by this normal-reference resolver.

    def test_missing_imports_and_malformed_references_fail_closed(self):
        names = declarations("sample.group.Base")
        for bad_owner in (
            {"type": "sample.group.Derived"},
            {"type": "sample.group.Derived", "imports": "sample.group.*"},
            {"type": "sample.group.Derived", "imports": ["sample..Base"]},
            {"type": "sample.group.Derived", "imports": [42]},
        ):
            with self.subTest(owner=bad_owner), self.assertRaises(ValueError):
                resolve_ned_reference(bad_owner, "Base", names)
        for ref in ("", "Base*", "bad type", None, 123):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                resolve_ned_reference(owner(), ref, names)

    def test_own_inner_type_shadows_explicit_import_and_package(self):
        names = declarations("other.Timer", "sample.group.Timer")
        own = owner("other.Timer")
        own["innerTypes"] = [{
            "name": "Timer", "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        }]
        with self.assertRaisesRegex(ValueError, "inner NED type shadows"):
            resolve_ned_reference(own, "Timer", names)
        self.assertEqual(
            resolve_ned_reference(own, "other.Timer", names),
            "other.Timer",
        )

    def test_inherited_inner_type_shadows_explicit_import(self):
        names = declarations("sample.group.Base", "other.Timer")
        names["sample.group.Base"] = {
            "type": "sample.group.Base", "imports": [], "extends": [],
            "innerTypes": [{
                "name": "Timer", "status": "DISCOVERED_AST_NOT_EXECUTABLE",
            }],
        }
        inherited = owner("other.Timer")
        inherited["extends"] = ["Base"]
        with self.assertRaisesRegex(ValueError, "inner NED type shadows"):
            resolve_ned_reference(inherited, "Timer", names)

    def test_nonconflicting_inner_type_does_not_prevent_import_resolution(self):
        names = declarations("sample.group.Base", "other.Timer")
        names["sample.group.Base"] = {
            "type": "sample.group.Base", "imports": [],
            "innerTypes": [{
                "name": "NotTimer", "status": "DISCOVERED_AST_NOT_EXECUTABLE",
            }],
        }
        derived = owner("other.Timer")
        derived["extends"] = ["Base"]
        self.assertEqual(
            resolve_ned_reference(derived, "Timer", names),
            "other.Timer",
        )

    def test_malformed_or_cyclic_owner_ancestry_fails_closed(self):
        names = declarations("sample.group.Derived")
        derived = owner()
        derived["extends"] = ["Derived"]
        names["sample.group.Derived"] = derived
        with self.assertRaisesRegex(ValueError, "cyclic"):
            resolve_ned_reference(derived, "Unrelated", names)
        derived["extends"] = []
        derived["innerTypes"] = [{"name": "Bad", "status": "EXECUTABLE"}]
        with self.assertRaisesRegex(ValueError, "malformed native inner"):
            resolve_ned_reference(derived, "Bad", names)

    def test_unindexed_inner_type_never_basename_falls_back(self):
        names = declarations("other.InnerType")
        with self.assertRaisesRegex(ValueError, "unindexed inner"):
            resolve_ned_reference(owner(), "InnerType", names)


if __name__ == "__main__":
    unittest.main()
