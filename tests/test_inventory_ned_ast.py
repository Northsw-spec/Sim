"""Pinned NEDXML AST source-shape export; never a protocol execution proof."""
from __future__ import annotations

import copy
import hashlib
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import escape

from tools.inventory_ned_ast import (
    assert_full_inventory_parity, assert_reviewed_examples, index_ned_ast,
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

    def test_connections_preserve_native_order_conditions_and_channel_parameters(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            source = xml.replace(
                b"</compound-module>",
                b'<connections allow-unconnected="true" src-loc="/host/path:1">'
                b'<connection src-module="a" src-gate="out" dest-module="b" '
                b'dest-gate="in" type="inet.node.ethernet.EthernetLink" '
                b'is-bidirectional="true" src-loc="/host/path:2">'
                b'<parameters><param name="delay" type="double" value="5ms"/>'
                b'</parameters><condition condition="enabled"/></connection>'
                b'<connection-group><loop param-name="i" from-value="0" '
                b'to-value="n-1"/><condition condition="useRadio"/>'
                b'<connection src-module="a" src-gate="port" '
                b'src-gate-index="i" dest-module="b" dest-gate="port" '
                b'dest-gate-plusplus="true"/></connection-group>'
                b'</connections></compound-module>',
            )
            row = index_ned_ast(source, inv, root)["declarations"][0]
            connections = row["connections"]
            self.assertEqual(connections["attributes"], {"allow-unconnected": "true"})
            self.assertEqual([entry["kind"] for entry in connections["entries"]],
                             ["connection", "connection-group"])
            direct, group = connections["entries"]
            self.assertEqual(direct["attributes"]["type"],
                             "inet.node.ethernet.EthernetLink")
            self.assertEqual(direct["parameters"][0]["attributes"]["value"], "5ms")
            self.assertEqual(direct["conditions"], [{"condition": "enabled"}])
            self.assertEqual(group["loops"][0]["to-value"], "n-1")
            self.assertEqual(group["conditions"], [{"condition": "useRadio"}])
            self.assertEqual(group["connections"][0]["attributes"]["src-gate-index"], "i")
            self.assertEqual(group["connections"][0]["attributes"]["dest-gate-plusplus"], "true")
            self.assertNotIn("src-loc", str(connections))

    def test_submodule_overrides_keep_typed_expression_and_gate_size(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            source = xml.replace(
                b'vector-size="numApps"/>',
                b'vector-size="numApps"><parameters is-implicit="true">'
                b'<param name="localPort" value="5000 + index" is-default="true"/>'
                b'<property name="display"/></parameters><gates>'
                b'<gate name="out" vector-size="numPorts"/>'
                b'</gates></submodule>',
            )
            app = index_ned_ast(source, inv, root)["declarations"][0]["submodules"][0]
            self.assertEqual(app["parameters"][0]["attributes"], {
                "is-default": "true", "name": "localPort", "value": "5000 + index",
            })
            self.assertEqual(app["properties"][0]["name"], "display")
            self.assertEqual(app["gates"][0]["attributes"],
                             {"name": "out", "vector-size": "numPorts"})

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


    def test_full_upstream_inventory_parity_is_bidirectional(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            result = index_ned_ast(xml, inv, root)
            self.assertEqual(result["inventoryOnlyDeclarations"], [])
            assert_full_inventory_parity(result)
            extra = copy.deepcopy(inv)
            extra["declarations"].append({
                "type": "inet.node.base.GhostModel",
                "kind": "simple",
                "source": inv["declarations"][0]["source"],
                "sourceSha256": inv["declarations"][0]["sourceSha256"],
            })
            result = index_ned_ast(xml, extra, root)
            self.assertEqual(result["inventoryOnlyDeclarations"],
                             ["inet.node.base.GhostModel"])
            with self.assertRaisesRegex(ValueError, "parity"):
                assert_full_inventory_parity(result)
            bad = copy.deepcopy(inv)
            bad["declarations"][0]["sourceSha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "parity"):
                assert_full_inventory_parity(index_ned_ast(xml, bad, root))

    def test_pinned_inventory_rejects_duplicate_declared_types(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            inv["declarations"].append(copy.deepcopy(inv["declarations"][0]))
            with self.assertRaisesRegex(ValueError, "duplicate types"):
                index_ned_ast(xml, inv, root)

    def test_native_inner_types_stay_owner_scoped_and_discovery_only(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            source = xml.replace(
                b'<submodules><submodule name="app"',
                b'<types><simple-module name="InnerTimer" />'
                b'<compound-module name="InnerSwitch"/></types>'
                b'<submodules><submodule name="app"',
            )
            result = index_ned_ast(source, inv, root)
            self.assertEqual(result["topLevelDeclarationsParsed"], 1)
            self.assertEqual(result["innerTypeDeclarationsParsed"], 2)
            self.assertEqual(result["inventoryMatchedDeclarations"], 1)
            names = result["declarations"][0]["innerTypes"]
            self.assertEqual([x["name"] for x in names],
                             ["InnerTimer", "InnerSwitch"])
            self.assertEqual([x["kind"] for x in names], ["simple", "module"])
            self.assertEqual(
                names[0]["qualifiedOwnerScopedName"],
                "inet.node.base.ApplicationLayerNodeBase.InnerTimer",
            )
            self.assertEqual(names[0]["status"],
                             "DISCOVERED_AST_NOT_EXECUTABLE")

    def test_duplicate_and_recursive_inner_types_fail_closed(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            cases = (
                b'<types><simple-module name="Inner"/>'
                b'<compound-module name="Inner"/></types>',
                b'<types><compound-module name="Inner">'
                b'<types><simple-module name="Deep"/></types>'
                b'</compound-module></types>',
                b'<types><simple-module name=""/></types>',
            )
            for payload in cases:
                with self.subTest(payload=payload):
                    altered = xml.replace(
                        b'<submodules><submodule name="app"',
                        payload + b'<submodules><submodule name="app"',
                    )
                    with self.assertRaisesRegex(ValueError, "inner"):
                        index_ned_ast(altered, inv, root)

    def test_import_specifications_are_source_scoped_and_preserved(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            source = xml.replace(
                b'<package name="inet.node.base" />',
                b'<package name="inet.node.base" />'
                b'<import import-spec="inet.applications.contract.IApp" />'
                b'<import import-spec="inet.**.Packet*" />',
            )
            result = index_ned_ast(source, inv, root)
            self.assertEqual(result["declarations"][0]["imports"], [
                "inet.applications.contract.IApp",
                "inet.**.Packet*",
            ])

    def test_rejects_empty_native_import_specification(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            source = xml.replace(
                b'<package name="inet.node.base" />',
                b'<package name="inet.node.base" />'
                b'<import import-spec="" />',
            )
            with self.assertRaisesRegex(ValueError, "import specification"):
                index_ned_ast(source, inv, root)

    def test_native_network_keyword_marker_reconciles_inventory_kind(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            path = root / inv["declarations"][0]["source"]
            path.write_text("network ApplicationLayerNodeBase {}\\n",
                            encoding="utf-8")
            inv["declarations"][0]["sourceSha256"] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
            inv["declarations"][0]["kind"] = "network"
            network_xml = xml.replace(
                b"<parameters>", b'<parameters><property name="isNetwork" />',
            )
            result = index_ned_ast(network_xml, inv, root)
            self.assertEqual(result["declarations"][0]["kind"], "network")
            self.assertEqual(result["inventoryMatchedDeclarations"], 1)
            self.assertEqual(result["inventoryMismatches"], [])
            # Without the native network annotation the kind MUST NOT match.
            no_marker = index_ned_ast(xml, inv, root)
            self.assertEqual(no_marker["inventoryMatchedDeclarations"], 0)

    def test_explicit_false_network_marker_stays_compound_module(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            with_false = xml.replace(
                b"<parameters>",
                b'<parameters><property name="isNetwork"><property-key>'
                b'<literal type="bool" value="false"/></property-key></property>',
            )
            result = index_ned_ast(with_false, inv, root)
            self.assertEqual(result["declarations"][0]["kind"], "module")
            self.assertEqual(result["inventoryMatchedDeclarations"], 1)

    def test_unrecognized_or_duplicate_network_markers_fail_closed(self):
        scope, root, inv, xml = fake_ned_tree()
        with scope:
            for marker in (
                b'<property name="isNetwork"><property-key>'
                b'<literal value="maybe"/></property-key></property>',
                b'<property name="isNetwork"/><property name="isNetwork"/>',
            ):
                with self.subTest(marker=marker):
                    modified = xml.replace(b"<parameters>", b"<parameters>" + marker)
                    with self.assertRaisesRegex(ValueError, "isNetwork"):
                        index_ned_ast(modified, inv, root)



if __name__ == "__main__":
    unittest.main()
