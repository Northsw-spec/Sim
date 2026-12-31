"""Focused native SCTP projection and source-contract tests."""
from dataclasses import replace
import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR, EngineSetting
from sim.inet_sctp_binding import (
    BINDING_ID, CLIENT_APP, KINDS, project_v3_sctp_to_ir, source_sctp_settings,
)
from sim.binding_registry import GRAPH_BINDINGS
from tools.typed_v3_sctp_fixture import sctp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class SctpBindingTests(unittest.TestCase):
    def test_native_client_server_and_silent_control(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, KINDS)
        for silent in (False, True):
            with self.subTest(silent=silent):
                doc = sctp_document(silent=silent)
                original = copy.deepcopy(doc)
                plan = EngineIR.from_graph(doc)
                projected = project_v3_sctp_to_ir(doc, plan, INVENTORY)
                self.assertEqual(projected.settings[len(plan.settings):],
                                 source_sctp_settings(doc, plan, INVENTORY))
                self.assertEqual(doc, original)
                ini = compile_document(doc, INVENTORY).ini_source
                self.assertIn(".hasSctp = true", ini)
                self.assertIn(".app[0].typename = \"SctpClient\"", ini)
                self.assertIn(".app[0].typename = \"SctpServer\"", ini)
                self.assertIn(".app[0].numRequestsPerSession = 12", ini)
                self.assertIn(".app[0].outboundStreams = 4", ini)
                self.assertIn(f".app[0].echo = {'false' if silent else 'true'}", ini)
                self.assertFalse(any(f["kind"] == "network.fault.link-down" for f in doc["facts"]))

    def test_rejects_mismatches_and_raw_authorities(self):
        base = sctp_document()
        plan = EngineIR.from_graph(base)
        def client(doc):
            return next(f for f in doc["facts"] if f["kind"] == "network.traffic.sctp-association")
        def server(doc):
            return next(f for f in doc["facts"] if f["kind"] == "network.service.sctp-echo")
        mutations = [
            lambda d: client(d)["data"].update(destinationPort=5001),
            lambda d: client(d)["data"].update(destinationAddress="192.168.42.1"),
            lambda d: client(d)["data"].update(messageCount=True),
            lambda d: client(d)["data"].update(streams=17),
            lambda d: client(d)["data"].update(startTime="10s"),
            lambda d: server(d)["data"].update(streams=3),
            lambda d: client(d)["references"][0].update(targetId="host-a"),
            lambda d: d["facts"].append({**copy.deepcopy(client(d)), "id": "duplicate-client"}),
        ]
        for mutate in mutations:
            doc = copy.deepcopy(base)
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                project_v3_sctp_to_ir(doc, plan, INVENTORY)
        for path in ("hasSctp", "sctp.typename", "numApps", "app[0].typename"):
            setting = EngineSetting("module", path, False, module_id="host-a")
            with self.subTest(path=path), self.assertRaises(DocumentError):
                project_v3_sctp_to_ir(base, replace(plan, settings=plan.settings + (setting,)), INVENTORY)

    def test_pinned_source_drift(self):
        inventory = copy.deepcopy(INVENTORY)
        next(d for d in inventory["declarations"] if d["type"] == CLIENT_APP)["sourceSha256"] = "0" * 64
        doc = sctp_document()
        with self.assertRaises(DocumentError):
            project_v3_sctp_to_ir(doc, EngineIR.from_graph(doc), inventory)


if __name__ == "__main__":
    unittest.main()
