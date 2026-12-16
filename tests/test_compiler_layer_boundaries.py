"""Compiler layer extraction must preserve actual NED/INI product bytes."""
from __future__ import annotations

import inspect
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR, EngineNode, EngineSetting
from sim.ini_renderer import render_ini
from sim.ned_renderer import render_ned
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_compound_fixture import hierarchical_document
from tools.typed_v3_wireless_fixture import RADIO

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


# Source-only product test fixture, independent of unittest import topology.
def wireless_fixture():
    def device(identity, kind, x):
        return {"id": identity, "kind": "network.device", "properties": {"binding": {
            "engine": "inet", "nedType": kind, "nedName": identity.replace("-", ""),
            "nedPosition": {"x": x, "y": 120}, "gateSizes": {},
            "parameters": {"numWlanInterfaces": 1},
        }}}
    return {
        "schemaVersion": 3, "id": "explicit-stationary-wifi-boundary", "revision": 0,
        "elements": [
            device("host-a", "inet.node.inet.WirelessHost", 180),
            device("ap-a", "inet.node.wireless.AccessPoint", 210),
            {"id": "medium", "kind": "network.module", "properties": {"binding": {
                "engine": "inet", "nedType": RADIO, "nedName": "radioMedium",
                "gateSizes": {}, "parameters": {},
            }}},
        ], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "10s", "seed": 17},
        "inetOverrides": {"status": "NOT_SEMANTICALLY_BOUND", "settings": [
            {"scope": "module", "moduleId": name, "path": key, "value": value}
            for name in ("host-a", "ap-a")
            for key, value in (("mobility.typename", "StationaryMobility"),
                               ("mobility.initFromDisplayString", True),
                               ("mobility.updateFromDisplayString", False))
        ]},
    }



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

    def test_direct_media_follow_registry_and_reject_conflicts(self):
        from dataclasses import replace
        from unittest.mock import patch
        from sim import physical_bindings as ports
        from sim.domain import DocumentError
        from tools.typed_v3_ppp_fixture import ethernet_hub_document
        document = ethernet_hub_document()
        baseline = compile_document(document, INV)
        existing = ports.PHYSICAL_PORTS[0]
        extra = replace(existing, id="test.other-model", module_types=frozenset({"test.OtherModel"}),
                        media_kind="test.medium")
        with patch.object(ports, "PHYSICAL_PORTS", (*ports.PHYSICAL_PORTS, extra)):
            self.assertEqual(ports.direct_gate_media(INV)[("test.OtherModel", existing.gate)],
                             "test.medium")
            self.assertEqual(compile_document(document, INV), baseline)
        conflict = replace(extra, module_types=existing.module_types)
        with patch.object(ports, "PHYSICAL_PORTS", (*ports.PHYSICAL_PORTS, conflict)):
            with self.assertRaises(DocumentError) as caught:
                compile_document(document, INV)
            self.assertEqual(caught.exception.code, "AMBIGUOUS_PHYSICAL_BINDING")

    def test_ini_renderer_rejects_unknown_scope_in_direct_engine_ir(self):
        plan = EngineIR(
            "direct-render-scope", 0, 1, "1s", (), (),
            (EngineSetting("unknown", "cmdenv-express-mode", False),),
        )
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_SCOPE"):
            render_ini(
                plan, "TestNetwork", {}, {}, {}, (), (),
                record_eventlog=False, record_pcap=False, record_wifi_pcap=False,
            )

    def test_ini_renderer_does_not_infer_ipv4_observability_from_module_parameters(self):
        # Protocol-specific runtime choices belong to the versioned adapter.
        # A renderer receiving an IR with the native NED parameter must only
        # serialize explicit EngineSetting records.
        plan = EngineIR(
            "direct-render-ipv4", 0, 1, "1s",
            (EngineNode(
                "config", "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
                "config", {}, {"dumpRoutes": True}, parameters_present=True,
            ),), (), (),
        )
        rendered = render_ini(
            plan, "TestNetwork", {}, {}, {}, (), (),
            record_eventlog=False, record_pcap=False, record_wifi_pcap=False,
        )
        self.assertNotIn("cmdenv-express-mode", rendered.ini_source)

        # The generic layer still honors an explicitly adapter-owned option.
        explicit = EngineIR(
            "direct-render-explicit", 0, 1, "1s", (), (),
            (EngineSetting("global", "cmdenv-express-mode", False),),
        )
        rendered_explicit = render_ini(
            explicit, "TestNetwork", {}, {}, {}, (), (),
            record_eventlog=False, record_pcap=False, record_wifi_pcap=False,
        )
        self.assertIn("cmdenv-express-mode = false", rendered_explicit.ini_source)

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
        self.assertNotIn("    settings: list[tuple[int, str, str, Any]]", compiler)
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
