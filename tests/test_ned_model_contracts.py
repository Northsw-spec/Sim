"""Pinned effective NED inheritance and parametric submodule model tests."""
from __future__ import annotations

from dataclasses import replace
import copy
import json
from pathlib import Path
import unittest

from sim.binding_registry import GRAPH_BINDINGS, GraphBindingContract, project_v3_network
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineNode, EngineSetting
from sim.ned_model_contracts import (
    NED_CONTRACTS, effective_parameters, implements_interface,
    resolve_parametric_submodule, validate_profiled_module_effects,
)
from tools.typed_v3_ospf_fixture import typed_ospf_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class EffectiveNedContractTests(unittest.TestCase):
    def test_inherited_ipv6_configurator_parameters_have_exact_types(self):
        params = effective_parameters(
            "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
            INVENTORY,
        )
        self.assertEqual(params["dumpRoutes"], "bool")
        self.assertEqual(params["minLinkWeight"], "double")
        self.assertEqual(params["configureIsolatedNetworksSeparatly"], "bool")
        self.assertEqual(params["displayStringTextFormat"], "string")
        self.assertEqual(params["config"], "xml")
        self.assertTrue(implements_interface(
            "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
            "inet.networklayer.configurator.contract.IL3NetworkConfigurator",
            INVENTORY,
        ))

    def test_reviewed_source_hash_and_engine_version_are_bound(self):
        wrong = copy.deepcopy(INVENTORY)
        decl = next(x for x in wrong["declarations"] if x["type"] ==
                    "inet.networklayer.configurator.base.L3NetworkConfiguratorBase")
        decl["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            effective_parameters(
                "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
                wrong,
            )
        wrong = copy.deepcopy(INVENTORY)
        wrong["inet"]["version"] = "4.8.0"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            effective_parameters(
                "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
                wrong,
            )

    def test_incomplete_ancestor_is_not_claimed_as_complete(self):
        with self.assertRaisesRegex(DocumentError, "INCOMPLETE_NED_CONTRACT"):
            effective_parameters(
                "inet.queueing.sink.PassivePacketSink", INVENTORY,
            )

    def test_parametric_slot_requires_implemented_module_interface(self):
        sink_app = "inet.applications.common.SinkApp"
        sink = "inet.queueing.sink.PassivePacketSink"
        self.assertTrue(implements_interface(
            sink, "inet.queueing.contract.IPassivePacketSink", INVENTORY))
        resolve_parametric_submodule(sink_app, "sink", sink, INVENTORY)
        for slot, candidate in (
            ("sink", "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"),
            ("source", sink),
            ("sink", "inet.node.inet.StandardHost"),
        ):
            with self.subTest(slot=slot, candidate=candidate):
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    resolve_parametric_submodule(
                        sink_app, slot, candidate, INVENTORY,
                    )

    def test_inherited_ini_parameter_type_checked_before_renderer(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-curated-ipv6",
            "kind": "network.future.curated-ipv6", "kindVersion": 1,
            "data": {}, "references": [],
        })
        doc = validate_document(doc, INVENTORY)
        plan = EngineIR.from_graph(doc)
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        node = EngineNode("generated-curated-ipv6", kind, "curatedIpv6", {}, {})
        valid = EngineSetting("module", "minLinkWeight", 0.25, module_id=node.identity)
        def make_binding(setting, invoked):
            return GraphBindingContract(
                id="test-curated-ipv6", inet_version="4.7.0",
                kinds=frozenset({"network.future.curated-ipv6@1"}),
                renderer=lambda d, ir, inv: (
                    invoked.append(True) or replace(
                        ir, nodes=ir.nodes + (node,),
                        settings=ir.settings + (setting,),
                    )),
                module_source_contract=lambda d, ir, inv: (node,),
                setting_claims=frozenset({"minLinkWeight"}),
                setting_source_contract=lambda d, ir, inv: (setting,),
                allowed_setting_scopes=frozenset({"module"}),
                allowed_setting_node_types=frozenset({kind}),
                module_targets_must_own_facts=True,
            )
        observed = []
        result = project_v3_network(
            doc, plan, INVENTORY,
            bindings=GRAPH_BINDINGS + (make_binding(valid, observed),),
        )
        self.assertEqual(result.settings[-1], valid)
        self.assertEqual(observed, [True])
        for bad, expected_error in (
            (True, "INVALID_NED_PARAMETER"),
            ("wrong", "INVALID_NED_PARAMETER"),
            # Non-finite JSON is rejected by the existing independent source
            # oracle before NED-specific parameter typing ever runs.
            (float("inf"), "INVALID_BINDING_SOURCE_CONTRACT"),
        ):
            invoked = []
            with self.subTest(value=bad):
                with self.assertRaisesRegex(DocumentError, expected_error):
                    project_v3_network(
                        doc, plan, INVENTORY,
                        bindings=GRAPH_BINDINGS + (
                            make_binding(replace(valid, value=bad), invoked),),
                    )
                self.assertEqual(invoked, [])

    def test_unknown_nested_and_nonexistent_parameters_do_not_pass(self):
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        node = EngineNode("curated-ipv6", kind, "curatedIpv6", {}, {})
        for path, value in (
            ("noSuchParameter", True),
            ("ipv6.configurator.noSuchParameter", True),
            ("sink.typename", "inet.queueing.sink.PassivePacketSink"),
        ):
            with self.subTest(path=path):
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    validate_profiled_module_effects(
                        (node,), (EngineSetting("module", path, value, module_id=node.identity),),
                        (node,), INVENTORY,
                    )

    def test_parametric_slot_checked_as_source_owned_ini(self):
        kind = "inet.applications.common.SinkApp"
        node = EngineNode("source-owned-sink-app", kind, "sourceOwnedSinkApp", {}, {})
        supported = EngineSetting(
            "module", "sink.typename",
            "inet.queueing.sink.PassivePacketSink", module_id=node.identity,
        )
        validate_profiled_module_effects((node,), (supported,), (node,), INVENTORY)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_profiled_module_effects(
                (node,), (replace(supported, value=
                    "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"),),
                (node,), INVENTORY,
            )

    def test_typed_parameters_of_source_created_modules(self):
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        valid = EngineNode("typed-ipv6", kind, "typedIpv6", {},
                           {"minLinkWeight": 0.1, "dumpRoutes": True})
        validate_profiled_module_effects((valid,), (), (valid,), INVENTORY)
        for bad_parameters in (
            {"dumpRoutes": 1}, {"unknown": 2},
            {"config": "<config/>"}, {"minLinkWeight": False},
        ):
            with self.subTest(parameters=bad_parameters):
                with self.assertRaisesRegex(
                        DocumentError, "INVALID_NED_PARAMETER|NOT_SEMANTICALLY_BOUND"):
                    changed = replace(valid, parameters=bad_parameters)
                    validate_profiled_module_effects((changed,), (), (changed,), INVENTORY)
        good_xml = replace(valid, parameters={
            "config": {"type": "xml", "value": "<config/>"},
        })
        validate_profiled_module_effects((good_xml,), (), (good_xml,), INVENTORY)


if __name__ == "__main__":
    unittest.main()
