"""Canonical v3 graph scale and deterministic EngineIR projection regressions.

These tests exercise actual product-domain source conversion, not a second
network engine or protocol emulation. They cover algorithmic complexity
without flaky wall-clock thresholds.
"""
from __future__ import annotations

import hashlib
import unittest
from dataclasses import replace

from sim.domain import DocumentError
from sim.engine_ir import EngineGroup, EngineIR, EngineNode


class CountingElements(list):
    """Count complete source scans independently of elapsed CI time."""

    def __init__(self, iterable):
        super().__init__(iterable)
        self.scans = 0

    def __iter__(self):
        self.scans += 1
        return super().__iter__()


class CountingSettings(tuple):
    """Count complete INI scans without relying on CI wall-clock time."""

    def __new__(cls, values):
        result = super().__new__(cls, values)
        result.scans = 0
        return result

    def __iter__(self):
        self.scans += 1
        return super().__iter__()


class GraphProjectionScaleTests(unittest.TestCase):
    def test_from_graph_projects_1500_explicit_modules_and_gates_in_bounded_scans(self):
        elements = [
            {"id": "pod", "kind": "network.group", "properties": {}},
            {"id": "pod-boundary", "kind": "network.gate", "parentId": "pod",
             "properties": {"direction": "inout",
                            "binding": {"gate": "outside",
                                        "mediaKind": "network.ethernet"}}},
        ]
        for number in range(1500):
            identity = f"node-{number:04d}"
            elements.extend((
                {"id": identity, "kind": "network.module", "parentId": "pod",
                 "properties": {"binding": {
                     "engine": "inet", "nedType": "inet.node.inet.StandardHost",
                     "nedName": identity, "gateSizes": {}, "parameters": {},
                 }}},
                {"id": f"gate-{identity}", "kind": "network.gate",
                 "parentId": identity, "properties": {
                     "direction": "output", "binding": {"gate": "out"},
                 }},
            ))
        counted = CountingElements(elements)
        source = {
            "id": "source-index-scale", "revision": 0,
            "elements": counted, "relations": [],
            "simulation": {"seed": 17, "simTimeLimit": "10s"},
            "inetOverrides": {"settings": [], "status": "NOT_SEMANTICALLY_BOUND"},
        }
        ir = EngineIR.from_graph(source)
        self.assertEqual(len(ir.nodes), 1500)
        self.assertEqual(len(ir.groups), 1)
        self.assertEqual(ir.groups[0].scalar_gates, {"outside": "inout"})
        self.assertEqual(ir.groups[0].physical_gate_media,
                         {"outside": "network.ethernet"})
        self.assertEqual(ir.nodes[0].scalar_gates, {"out": "output"})
        self.assertEqual(ir.nodes[-1].scalar_gates, {"out": "output"})
        self.assertEqual(ir.nodes[-1].parent_group, "pod")
        # A fixed number of complete passes, regardless of graph size.
        # Previous code rescanned all elements once per module/group.
        self.assertLessEqual(counted.scans, 5)
        self.assertGreaterEqual(counted.scans, 1)
        self.assertEqual(ir.nodes[0].ned_name, "node-0000")
        self.assertEqual(ir.nodes[-1].ned_name, "node-1499")

    def test_deep_compound_module_names_are_stable_across_node_permutations(self):
        parents = [None] + [f"group-{number}" for number in range(7)]
        groups = tuple(
            EngineGroup(f"group-{index}", parents[index], {}, {})
            for index in range(8)
        )
        nodes = tuple(
            EngineNode(f"host-{number:04d}", "inet.node.inet.StandardHost",
                       None, {}, {}, parent_group="group-7")
            for number in range(1500)
        )
        ir = EngineIR("hierarchy", 0, 17, "10s", nodes, (), (), groups=groups)
        local, group_names, paths = ir.resolved_ned_names()
        expected_prefix = ".".join(group_names[group.identity] for group in groups)
        self.assertEqual(len(paths), 1500)
        self.assertTrue(all(path.startswith(expected_prefix + ".")
                            for path in paths.values()))
        self.assertEqual(len(set(paths.values())), 1500)
        reverse = replace(ir, nodes=tuple(reversed(nodes)))
        self.assertEqual(reverse.resolved_ned_names()[2], paths)
        self.assertEqual(
            local["host-0000"],
            "m_" + hashlib.sha256(b"host-0000").hexdigest()[:12],
        )

    def test_multi_protocol_host_app_validation_reads_ini_once(self):
        import json
        from pathlib import Path
        from sim.binding_registry import plan_graph_bindings, project_v3_network
        from sim.domain import validate_document
        from sim.host_app_composition import (
            host_app_expectations, validate_composed_host_app_vectors,
        )
        from tools.typed_v3_multiapp_fixture import three_family_document

        root = Path(__file__).resolve().parents[1]
        inventory = json.loads(
            (root / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8")
        )
        source = validate_document(three_family_document(), inventory)
        plan = project_v3_network(source, EngineIR.from_graph(source), inventory)
        expected = host_app_expectations(source, plan_graph_bindings(source))
        observed = CountingSettings(plan.settings)
        validate_composed_host_app_vectors(
            replace(plan, settings=observed), expected, inventory,
        )
        self.assertEqual(observed.scans, 1)


    def test_malformed_group_parents_fail_closed_without_loop_or_keyerror(self):
        node = EngineNode("host", "inet.node.inet.StandardHost",
                          None, {}, {}, parent_group="group-a")
        for groups, code in (
            ((EngineGroup("group-a", "nonexistent", {}, {}),), "MISSING_REFERENCE"),
            ((EngineGroup("group-a", "group-b", {}, {}),
              EngineGroup("group-b", "group-a", {}, {})), "CYCLIC_PARENT"),
        ):
            with self.subTest(expected=code):
                graph = EngineIR("malformed", 0, 17, "10s", (node,), (), (),
                                 groups=groups)
                with self.assertRaisesRegex(DocumentError, code):
                    graph.resolved_ned_names()


if __name__ == "__main__":
    unittest.main()
