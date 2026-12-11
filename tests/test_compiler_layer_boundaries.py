"""Compiler layer extraction must preserve actual NED/INI product bytes."""
from __future__ import annotations

import inspect
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.ini_renderer import render_ini
from sim.ned_renderer import render_ned
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_compound_fixture import hierarchical_document
from tests.test_wireless_boundary import fixture as wireless_fixture

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


class CompilerLayerBoundaryTests(unittest.TestCase):
    def _render_direct(self, document, *, eventlog=False, ethernet=False, wifi=False):
        plan = project_v3_for_engine(document, INV)
        ned = render_ned(plan)
        ini = render_ini(
            plan, ned.network_name, ned.module_names, document, INV,
            ned.modules, ned.links, record_eventlog=eventlog,
            record_pcap=ethernet, record_wifi_pcap=wifi,
        )
        return ned, ini

    def test_scoped_compound_ini_matches_product_compiler(self):
        document = hierarchical_document()
        topology, config = self._render_direct(document, eventlog=True)
        product = compile_document(document, INV, record_eventlog=True)
        self.assertEqual(topology.ned_source, product.ned_source)
        self.assertEqual(config.ini_source, product.ini_source)
        self.assertEqual(config.pcap_captures, ())
        self.assertEqual(config.wifi_pcap_captures, ())
        self.assertIn("record-eventlog = true", config.ini_source)

    def test_wifi_capture_is_separate_from_plain_ini_and_preserves_product(self):
        document = wireless_fixture()
        topology, plain = self._render_direct(document)
        _, captured = self._render_direct(document, wifi=True)
        product = compile_document(document, INV, record_wifi_pcap=True)
        self.assertEqual(captured.ini_source, product.ini_source)
        self.assertEqual(captured.wifi_pcap_captures, product.wifi_pcap_captures)
        self.assertEqual(len(captured.wifi_pcap_captures), 2)
        self.assertNotEqual(captured.ini_source, plain.ini_source)
        self.assertEqual(topology.module_names, product.module_names)
        self.assertNotIn(".pcapFile", plain.ini_source)
        self.assertIn(".pcapFile", captured.ini_source)

    def test_compiler_is_orchestrator_not_inline_capture_or_ned_writer(self):
        compiler = (ROOT / "sim/compiler.py").read_text(encoding="utf-8")
        self.assertLess(len(compiler.splitlines()), 240)
        self.assertIn("topology = render_ned(plan)", compiler)
        self.assertIn("settings_render = render_ini(", compiler)
        self.assertNotIn("def append_scope(", compiler)
        self.assertNotIn("pcapRecorder[0].fileFormat", compiler)
        self.assertNotIn("    for index, setting in enumerate(plan.settings):", compiler)
        self.assertNotIn("    for group in groups:", compiler)
        for path in ("sim/ned_renderer.py", "sim/ini_renderer.py",
                     "sim/capture_planner.py"):
            code = (ROOT / path).read_text(encoding="utf-8")
            self.assertNotIn("from .compiler", code)
            self.assertNotIn("from .inet_", code)
        self.assertNotIn("GRAPH_BINDINGS",
                         (ROOT / "sim/ini_renderer.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
