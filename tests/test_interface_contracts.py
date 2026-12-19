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
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_ppp_fixture import ppp_direct_document

INV = json.loads((Path(__file__).resolve().parents[1] / "capabilities/inet-4.7.0.json").read_text())
HOST = "inet.node.inet.StandardHost"


def resolve_test_slot(model, binding, node, inventory):
    return binding["pool"] + str(binding["slot"])


TEST = LogicalContract("test.slot@1", "4.7.0", "test.slot",
                       Shape((("pool", str), ("slot", int)), ("pool", "slot")),
                       ((HOST, None),), resolve_test_slot)
OTHER_TEST = LogicalContract("test.other-slot@1", "4.7.0", "test.other-slot",
                              TEST.shape, ((HOST, None),),
                              lambda model, binding, node, inventory:
                              "other" + str(binding["slot"]))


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
                        {"pool": "", "slot": 1}, {"pool": "  ", "slot": 1},
                        {"pool": "blue", "slot": True},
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

    def test_blank_or_broken_native_resolution_fails_with_structured_error(self):
        def broken_resolver(*args):
            raise RuntimeError("adapter bug")

        for resolver, expected in (
                (lambda *args: "  ", "NOT_SEMANTICALLY_BOUND"),
                (broken_resolver, "INVALID_BINDING_EXECUTION")):
            with install(replace(TEST, resolver=resolver)):
                with self.assertRaises(DocumentError) as caught:
                    validate_physical_execution(example(), INV)
            self.assertEqual(caught.exception.code, expected)

    def test_logical_interface_cannot_alias_physical_inet_interface(self):
        doc = ppp_direct_document()
        doc["elements"].append({
            "id": "logical-alias", "parentId": "host-a", "kind": "network.interface",
            "properties": {"adminState": "up", "mediaKind": TEST.media_kind,
                           "binding": {"pool": "blue", "slot": 7}},
        })
        alias = replace(TEST, resolver=lambda *args: "ppp0")
        with install(alias), self.assertRaisesRegex(DocumentError, "DUPLICATE_BINDING"):
            validate_physical_execution(doc, INV)

    def test_equal_logical_indices_are_scoped_by_declared_family(self):
        doc = ppp_direct_document()
        for identity, family in (("logical-slot", TEST.media_kind),
                                 ("other-logical-slot", OTHER_TEST.media_kind)):
            doc["elements"].append({
                "id": identity, "parentId": "host-a", "kind": "network.interface",
                "properties": {"adminState": "up", "mediaKind": family,
                               "binding": {"pool": "blue", "slot": 0}},
            })
        with install(TEST, OTHER_TEST):
            validate_document(doc, INV)
            validate_physical_execution(doc, INV)
        same_family = json.loads(json.dumps(doc))
        same_family["elements"][-1]["properties"]["mediaKind"] = TEST.media_kind
        with install(TEST, OTHER_TEST), self.assertRaisesRegex(DocumentError,
                                                               "DUPLICATE_BINDING"):
            validate_physical_execution(same_family, INV)

    def test_adapter_registration_order_preserves_ir_and_failure_classification(self):
        doc = ppp_direct_document()
        doc["elements"].append({
            "id": "logical-slot", "parentId": "host-a", "kind": "network.interface",
            "properties": {"adminState": "up", "mediaKind": TEST.media_kind,
                           "binding": {"pool": "blue", "slot": 3}},
        })
        adapters = (*interface_registry.LOGICAL, TEST)
        physical = interface_registry.PHYSICAL_PORTS

        def compile_with_order(logical_order, physical_order, source):
            with patch.object(interface_registry, "LOGICAL", logical_order), \
                    patch.object(interface_registry, "PHYSICAL_PORTS", physical_order):
                plan = project_v3_for_engine(source, INV)
                result = compile_document(source, INV)
                validate_physical_execution(source, INV, contracts=physical_order)
            return plan, result

        normal_ir, normal = compile_with_order(adapters, physical, doc)
        reversed_result = compile_with_order(tuple(reversed(adapters)),
                                             tuple(reversed(physical)), doc)
        reversed_ir, reversed_model = reversed_result
        self.assertEqual(normal_ir, reversed_ir)
        self.assertEqual(normal.ned_source, reversed_model.ned_source)
        self.assertEqual(normal.ini_source, reversed_model.ini_source)

        collision = json.loads(json.dumps(doc))
        collision["elements"][-1]["properties"]["binding"] = {"pool": "ppp", "slot": 0}
        alias = replace(TEST, resolver=lambda *args: "ppp0")
        for logical_order, physical_order in (
                ((*interface_registry.LOGICAL, alias), physical),
                ((alias, *interface_registry.LOGICAL), tuple(reversed(physical)))):
            with patch.object(interface_registry, "LOGICAL", logical_order), \
                    patch.object(interface_registry, "PHYSICAL_PORTS", physical_order):
                with self.assertRaises(DocumentError) as caught:
                    compile_document(collision, INV)
            self.assertEqual(caught.exception.code, "DUPLICATE_BINDING")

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
                        (replace(TEST, shape=replace(TEST.shape, cable=True)),),
                        (replace(TEST, shape=replace(
                            TEST.shape, fields=((1, str), ("slot", int)),
                            identity=(1, "slot"),
                        )),)):
            with self.subTest(entries=entries):
                with install(*entries), self.assertRaises(DocumentError):
                    validate_document(ppp_direct_document(), INV)

    def test_no_concrete_wireless_policy_in_generic_code(self):
        for module in (physical_bindings, v3_topology):
            tree = ast.parse(inspect.getsource(module))
            for node in ast.walk(tree):
                if isinstance(node, (ast.ImportFrom, ast.Import, ast.Name, ast.Constant, ast.Attribute)):
                    self.assertNotRegex(ast.unparse(node).lower(), r"wlan|adhoc_host|infrastructure_kind")
