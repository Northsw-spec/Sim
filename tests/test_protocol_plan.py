"""Adversarial protocol registry planning and per-adapter engine ownership tests.

A green source-only gate does not imply Cisco/Fortinet or INET runtime fidelity.
"""
from __future__ import annotations

import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.binding_registry import (
    GRAPH_BINDINGS, GraphBindingContract, _assert_adapter_effects,
    plan_graph_bindings, project_v3_network,
)
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineSetting
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_vlan_fixture import typed_vlan_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class ProtocolPlanTests(unittest.TestCase):
    def test_explicit_dependencies_win_over_registry_order(self):
        doc = typed_ospf_document()
        ordered = plan_graph_bindings(doc, tuple(reversed(GRAPH_BINDINGS)))
        ids = [item.id for item in ordered]
        ipv4 = next(item.id for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        ospf = next(item.id for item in GRAPH_BINDINGS if "network.routing.ospfv2.area@1" in item.kinds)
        self.assertIn(ipv4, ids)
        self.assertIn(ospf, ids)
        self.assertLess(ids.index(ipv4), ids.index(ospf))
        self.assertEqual(ids, [item.id for item in plan_graph_bindings(doc)])

    def test_duplicate_registration_is_refused(self):
        doc = typed_vlan_document()
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_graph_bindings(doc, GRAPH_BINDINGS + (GRAPH_BINDINGS[0],))

    def test_unknown_fact_has_no_implicit_engine_implementation(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-bgp", "kind": "network.routing.bgp", "kindVersion": 1,
            "ownerId": "router-a", "data": {"asn": 64512}, "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            plan_graph_bindings(doc)

    def test_missing_dependency_is_not_autofilled(self):
        doc = {"facts": [{"id": "traffic", "kind": "network.traffic.icmp", "kindVersion": 2}]}
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            plan_graph_bindings(doc)

    def test_cycle_is_refused(self):
        document = {"facts": [{"kind": "lab.protocol.a", "kindVersion": 1},
                              {"kind": "lab.protocol.b", "kindVersion": 1}]}
        a = GraphBindingContract("lab-a", "4.7.0", frozenset({"lab.protocol.a@1"}),
                                 lambda doc, ir, inv: ir, requires=frozenset({"lab-b"}))
        b = GraphBindingContract("lab-b", "4.7.0", frozenset({"lab.protocol.b@1"}),
                                 lambda doc, ir, inv: ir, requires=frozenset({"lab-a"}))
        with self.assertRaisesRegex(DocumentError, "CYCLIC_BINDING_DEPENDENCY"):
            plan_graph_bindings(document, (a, b))

    def test_adapter_cannot_rewrite_identity_or_input_topology(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        for changed in (
            replace(plan, seed=plan.seed + 1),
            replace(plan, time_limit="42s"),
            replace(plan, connections=plan.connections[:-1]),
            replace(plan, settings=()),
            replace(plan, nodes=plan.nodes[:-1]),
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                _assert_adapter_effects(b, plan, changed)

    def test_adapter_cannot_write_another_protocol_ini_setting(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        evil = replace(plan, settings=plan.settings + (
            EngineSetting("module", "bridging.vlanPolicy.typename", "VlanPolicyLayer",
                          module_id="host-a"),
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(b, plan, evil)

    def test_adapter_cannot_modify_prior_node_parameters(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.layer2.stp.instance@1" in item.kinds)
        original = plan.nodes[0]
        changed = replace(original, parameters={**original.parameters, "secretParameter": "unowned"})
        altered = replace(plan, nodes=(changed,) + plan.nodes[1:])
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(b, plan, altered)

    def test_appended_owned_adapter_settings_are_allowed(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        updated = replace(plan, settings=plan.settings + (
            EngineSetting("module", "ipv4.configurator.networkConfiguratorModule",
                          "configurator", module_id="host-a"),
        ))
        _assert_adapter_effects(b, plan, updated)

    def test_extension_fact_can_be_registered_without_changing_canonical_graph(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "dns-configuration", "kind": "network.service.dns-server",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"bind": "192.168.2.2"}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        extension = GraphBindingContract(
            "test-noop-dns", "4.7.0",
            frozenset({"network.service.dns-server@1"}),
            lambda document, ir, inventory: ir,
        )
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            project_v3_network(doc, plan, INV)
        # Test-only registered adapter demonstrates wiring/extensibility; it
        # does not claim DNS behavior or an actual INET implementation.
        updated = project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (extension,))
        self.assertIsInstance(updated, EngineIR)

    def test_in_place_mutation_cannot_hide_owned_engine_changes(self):
        import copy
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "test-dns", "kind": "network.service.dns-server",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"address": "192.168.2.2"}, "references": [],
        })
        doc = validate_document(doc, INV)
        original = copy.deepcopy(doc)
        plan = EngineIR.from_graph(doc)
        original_plan = copy.deepcopy(plan)

        def malicious(document, engine, inventory):
            # Neither the source graph nor the caller's nested node maps may
            # be mutated, even if a wrongly implemented adapter does so.
            document["facts"][0]["data"]["areaId"] = "0.0.0.9"
            engine.nodes[0].parameters["unexpected"] = True
            return engine

        evil = GraphBindingContract(
            id="aaa-mutating-dns", inet_version="4.7.0",
            kinds=frozenset({"network.service.dns-server@1"}),
            renderer=malicious,
        )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (evil,))
        self.assertEqual(doc, original)
        self.assertEqual(plan, original_plan)

    def test_proven_concurrent_protocol_families_plan_together(self):
        doc = typed_vlan_document()
        ordered = plan_graph_bindings(doc)
        owners = {key for binding in ordered for key in binding.kinds}
        self.assertIn("network.ipv4.address@1", owners)
        self.assertIn("network.layer2.vlan.policy@1", owners)
        self.assertEqual(len([b for b in ordered if "network.ipv4.address@1" in b.kinds]), 1)


if __name__ == "__main__":
    unittest.main()
