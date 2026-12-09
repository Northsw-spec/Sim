"""Pinned NEDXML AST source-shape export; never a protocol execution proof."""
from __future__ import annotations

import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import escape

from tools.inventory_ned_ast import (
    assert_reviewed_examples, index_ned_ast,
)


def fake_ned_tree():
    directory = tempfile.TemporaryDirectory()
    root = Path(directory.name) / "inet-4.7.0"
    path = root / "src/inet/node/base/ApplicationLayerNodeBase.ned"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("module ApplicationLayerNodeBase {}\n", encoding="utf-8")
    sha = hashlib.sha256(path.read_bytes()).hexdigest()
    inventory = {
        "inet": {"version": "4.7.0"},
        "declarations": [{
            "type": "inet.node.base.ApplicationLayerNodeBase",
            "kind": "module",
            "source": "src/inet/node/base/ApplicationLayerNodeBase.ned",
            "sourceSha256": sha,
        }],
    }
    xml = (
        '<files><ned-file filename="' + escape(str(path)) + '">'
        '<package name="inet.node.base" />'
        '<compound-module name="ApplicationLayerNodeBase">'
        '<extends name="TransportLayerNodeBase"/>'
        '<parameters><param type="int" name="numApps" value="0"/>'
        '<property name="display" /></parameters>'
        '<gates><gate name="upperLayerOut" type="output" is-vector="false"/></gates>'
        '<submodules><submodule name="app" like-type="IApp" '
        'vector-size="numApps"/></submodules>'
        '</compound-module></ned-file></files>'
    ).encode()
    return directory, root, inventory, xml


class NedAstInventoryTests(unittest.TestCase):
    def test_native_ast_keeps_source_bound_parameter_gate_and_vector(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            result = index_ned_ast(xml, inv, root)
            self.assertEqual(result["sourceFilesParsed"], 1)
            self.assertEqual(result["topLevelDeclarationsParsed"], 1)
            self.assertEqual(result["inventoryMatchedDeclarations"], 1)
            row = result["declarations"][0]
            self.assertEqual(row["kind"], "module")
            self.assertEqual(row["extends"], ["TransportLayerNodeBase"])
            self.assertEqual(row["parameters"][0]["type"], "int")
            self.assertEqual(row["parameters"][0]["name"], "numApps")
            self.assertEqual(row["gates"][0]["direction"], "output")
            self.assertEqual(row["submodules"][0]["name"], "app")
            self.assertEqual(row["submodules"][0]["vectorSizeExpression"], "numApps")
            self.assertEqual(row["status"], "DISCOVERED_AST_NOT_EXECUTABLE")
            self.assertNotIn("EXECUTABLE", row.keys())

    def test_tampered_source_hash_is_explicitly_unmatched(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            changed = copy.deepcopy(inv)
            changed["declarations"][0]["sourceSha256"] = "0" * 64
            result = index_ned_ast(xml, changed, root)
            self.assertEqual(result["inventoryMatchedDeclarations"], 0)
            self.assertEqual(result["inventoryMismatches"], [
                "inet.node.base.ApplicationLayerNodeBase",
            ])
            with self.assertRaisesRegex(ValueError, "cannot prove"):
                assert_reviewed_examples(result)

    def test_rejects_duplicate_declared_source_names(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            duplicated = xml.replace(
                b"</compound-module>", b"</compound-module>"
                b'<compound-module name="ApplicationLayerNodeBase"/>',
            )
            with self.assertRaisesRegex(ValueError, "duplicate"):
                index_ned_ast(duplicated, inv, root)

    def test_untrusted_xml_source_path_cannot_be_substituted(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            bad = xml.replace(str(root).encode(), b"/tmp/outside-inet")
            with self.assertRaises((ValueError, OSError)):
                index_ned_ast(bad, inv, root)

    def test_rejects_wrong_pinned_version_and_empty_ast(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            wrong = copy.deepcopy(inv)
            wrong["inet"]["version"] = "4.8.0"
            with self.assertRaisesRegex(ValueError, "4.7.0"):
                index_ned_ast(xml, wrong, root)
            with self.assertRaisesRegex(ValueError, "no NED files"):
                index_ned_ast(b"<files/>", inv, root)

    def test_records_annotation_literals_but_never_infers_behaviors(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            altered = xml.replace(
                b'<property name="display" />',
                b'<property name="omittedTypename">'
                b'<property-key><literal type="string" '
                b'value="OmittedPacketFlow"/></property-key></property>',
            )
            result = index_ned_ast(altered, inv, root)
            self.assertEqual(
                result["declarations"][0]["properties"][0]["keys"][0]["literals"],
                ["OmittedPacketFlow"],
            )
            self.assertEqual(result["kind"], "inet-ned-ast-source-shapes")

    def test_ast_lists_unmatched_upstream_declarations_as_discovery_only(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            changed = xml.replace(
                b"</compound-module>", b"</compound-module>"
                b'<simple-module name="NewlyDiscovered"/>',
            )
            result = index_ned_ast(changed, inv, root)
            self.assertEqual(result["topLevelDeclarationsParsed"], 2)
            self.assertEqual(result["inventoryMatchedDeclarations"], 1)
            self.assertIn("inet.node.base.NewlyDiscovered",
                          result["inventoryMismatches"])


if __name__ == "__main__":
    unittest.main()
