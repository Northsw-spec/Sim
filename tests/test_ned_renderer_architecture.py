"""NED renderer architecture and indexed large-compound regressions."""
from __future__ import annotations

import inspect
import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.compiler import compile_document
from sim.engine_ir import EngineGroup, EngineIR, EngineNode
from sim.ned_renderer import render_ned
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_compound_fixture import hierarchical_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class NedRendererArchitectureTests(unittest.TestCase):
    def test_ned_renderer_matches_full_compile_for_true_nested_v3_compounds(self):
        doc = hierarchical_document()
        topology = render_ned(project_v3_for_engine(doc, INV))
        compiled = compile_document(doc, INV)
        self.assertEqual(topology.ned_source, compiled.ned_source)
        self.assertEqual(topology.module_names, compiled.module_names)
        self.assertEqual("sim.generated." + topology.network_name,
                         compiled.network_type)
        self.assertEqual(len(topology.groups), 3)
        self.assertEqual(len(topology.links), 2)
        reverse = dict(doc)
        reverse["elements"] = list(reversed(doc["elements"]))
        reverse["relations"] = list(reversed(doc["relations"]))
        self.assertEqual(compile_document(reverse, INV).ned_source,
                         compiled.ned_source)

    def test_canonical_v3_ned_bytes_match_the_independent_renderer(self):
        doc = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json").read_text(
            encoding="utf-8"))
        rendered = render_ned(project_v3_for_engine(doc, INV))
        product = compile_document(doc, INV)
        self.assertEqual(rendered.ned_source, product.ned_source)
        self.assertEqual(rendered.module_names, product.module_names)

    def test_compound_emission_groups_nodes_and_links_once(self):
        # Exercises the real renderer, not a synthetic network packet engine.
        groups = tuple(EngineGroup(f"pod-{i:03d}", None, {}, {})
                       for i in range(75))
        nodes = tuple(
            EngineNode(f"host-{i:04d}", "inet.node.inet.StandardHost",
                       None, {}, {}, parent_group=f"pod-{i % 75:03d}")
            for i in range(1500)
        )
        plan = EngineIR("large-group-render", 0, 17, "10s", nodes, (), (),
                        groups=groups, naming_policy="canonical-v3")
        result = render_ned(plan)
        self.assertEqual(len(result.modules), 1500)
        self.assertEqual(len(result.groups), 75)
        self.assertEqual(result.ned_source.count(": StandardHost {"), 1500)
        self.assertEqual(len(result.module_names), 1500)
        self.assertEqual(result.ned_source, render_ned(replace(
            plan, nodes=tuple(reversed(nodes)), groups=tuple(reversed(groups))
        )).ned_source)
        source = inspect.getsource(render_ned)
        for index_name in ("nodes_by_parent", "groups_by_parent", "links_by_scope"):
            self.assertIn(index_name, source)
        self.assertNotIn("for node in modules if node.parent_group", source)
        self.assertNotIn("for link in links\\n            if", source)

    def test_ned_renderer_does_not_depend_on_compiler_or_protocol_adapters(self):
        for path in ("sim/ned_renderer.py", "sim/render_literals.py"):
            code = (ROOT / path).read_text(encoding="utf-8")
            self.assertNotIn("from .compiler", code)
            self.assertNotIn("from .inet_", code)
            self.assertNotIn("from .protocol_projection", code)
            self.assertNotIn("pcapRecorder", code)


if __name__ == "__main__":
    unittest.main()
