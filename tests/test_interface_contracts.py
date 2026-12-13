"""A test-only logical family exercises the product graph and execution gate."""
import ast
import inspect
import json
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sim import interface_registry, physical_bindings, v3_topology
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.interface_contracts import LogicalContract, Shape
from sim.physical_bindings import validate_physical_execution
from tools.typed_v3_ppp_fixture import ppp_direct_document

INV = json.loads((Path(__file__).resolve().parents[1] / "capabilities/inet-4.7.0.json").read_text())
HOST = "inet.node.inet.StandardHost"


def resolve_test_slot(model, binding, node, inventory):
    return binding["pool"] + str(binding["slot"])


TEST = LogicalContract("test.slot@1", "4.7.0", "test.slot",
                       Shape((("pool", str), ("slot", int)), ("pool", "slot")),
                       ((HOST, None),), resolve_test_slot)


def example():
    doc = ppp_direct_document()
    for i, owner in enumerate(("host-a", "host-a", "host-b")):
        doc["elements"].append({
            "id": f"slot-{i}", "parentId": owner, "kind": "network.interface",
            "properties": {"adminState": "up", "mediaKind": TEST.media_kind,
                           "binding": {"pool": "blue", "slot": i % 2}}})
    return doc


def install(*contracts):
    return patch.object(interface_registry, "LOGICAL", (*interface_registry.LOGICAL, *contracts))


class InterfaceContracts(unittest.TestCase):
    def test_registration_and_no_gate_or_cable_generation(self):
        doc = example()
        with self.assertRaises(DocumentError):
            validate_document(doc, INV)
        with install(TEST):
            self.assertEqual(validate_document(doc, INV), doc)
            validate_physical_execution(doc, INV)
            self.assertEqual(compile_document(doc, INV).ned_source,
                             compile_document(ppp_direct_document(), INV).ned_source)

    def test_identity_and_strict_shape(self):
        with install(TEST):
            for bad in ({"pool": "blue", "slot": 0}, {"slot": 1},
                        {"pool": "", "slot": 1}, {"pool": "blue", "slot": True},
                        {"pool": "blue", "slot": -1}, {"pool": "blue", "slot": "1"},
                        {"pool": "blue", "slot": 1, "index": 0}):
                doc = example()
                doc["elements"][-2]["properties"]["binding"] = bad
                with self.subTest(bad=bad), self.assertRaises(DocumentError):
                    validate_document(doc, INV)

    def test_resolved_alias_and_missing_resolution(self):
        for name in ("", "alias"):
            with install(replace(TEST, resolver=lambda *args: name)):
                with self.assertRaises(DocumentError):
                    validate_physical_execution(example(), INV)

    def test_owner_fact_scope_and_version(self):
        doc = example()
        required = replace(TEST, owners=((HOST, ("test.config", 1)),))
        with install(required):
            for owner, version in (("host-b", 1), ("host-a", 2), ("host-a", True)):
                doc["facts"] = [{"kind": "test.config", "kindVersion": version, "ownerId": owner}]
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    validate_physical_execution(doc, INV)
            doc["facts"] = [{"kind": "test.config", "kindVersion": 1, "ownerId": owner}
                            for owner in ("host-a", "host-b")]
            validate_physical_execution(doc, INV)
        with install(replace(TEST, owners=(("inet.node.inet.Router", None),))):
            with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                validate_physical_execution(doc, INV)

    def test_cable_blocked_at_both_boundaries(self):
        doc = example()
        doc["relations"][0].update(sourceId="slot-0", targetId="slot-2")
        with install(TEST):
            with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
                compile_document(doc, INV)
            with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                validate_physical_execution(doc, INV)

    def test_registry_conflicts_even_when_inactive(self):
        for entries in ((TEST, TEST), (TEST, replace(TEST, id="other")),
                        (replace(TEST, media_kind="network.ppp"),),
                        (replace(TEST, inet_version="unknown"),),
                        (replace(TEST, owners=TEST.owners * 2),),
                        (replace(TEST, shape=replace(TEST.shape, cable=True)),)):
            with install(*entries), self.assertRaises(DocumentError):
                validate_document(ppp_direct_document(), INV)

    def test_no_concrete_wireless_policy_in_generic_code(self):
        for module in (physical_bindings, v3_topology):
            tree = ast.parse(inspect.getsource(module))
            for node in ast.walk(tree):
                if isinstance(node, (ast.ImportFrom, ast.Import, ast.Name, ast.Constant, ast.Attribute)):
                    self.assertNotRegex(ast.unparse(node).lower(), r"wlan|adhoc_host|infrastructure_kind")
