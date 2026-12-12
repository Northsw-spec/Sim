"""Typed TCP session and echo listener bind into the real INET TCP app family."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.binding_registry import plan_graph_bindings
from tools.typed_v3_tcp_fixture import typed_tcp_vlan_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TcpEchoBindingTests(unittest.TestCase):
    def _doc(self):
        return typed_tcp_vlan_document()

    def test_typed_tcp_vlan_compiles_without_legacy_application_overrides(self):
        doc = validate_document(self._doc(), INV)
        plan = plan_graph_bindings(doc)
        self.assertEqual(len(plan), 3)  # IPv4 + VLAN policy + TCP.
        self.assertIn("network.traffic.tcp-session@1",
                      {kind for binding in plan for kind in binding.kinds})
        self.assertFalse(any(s["path"] == "numApps" or s["path"].startswith("app[")
                             for s in doc["inetOverrides"]["settings"]))
        generated = compile_document(doc, INV)
        for marker in ('= "TcpSessionApp"', '= "TcpEchoApp"',
                       '.app[0].connectPort = 1000',
                       '.app[0].sendBytes = 1048576B',
                       '.app[0].tOpen = 0s',
                       '.app[0].tSend = 0s',
                       'VlanPolicyLayer'):
            self.assertIn(marker, generated.ini_source)

    def test_positive_and_negative_controls_preserve_topology_and_seed(self):
        a,b = typed_tcp_vlan_document(),typed_tcp_vlan_document(bad_tag=True)
        for field in ("elements", "relations", "simulation"):
            self.assertEqual(a[field],b[field])
        self.assertIn("81",compile_document(b, INV).ini_source)

    def test_no_server_is_a_hard_missing_binding(self):
        doc = self._doc()
        doc["facts"] = [f for f in doc["facts"] if f["id"] != "tcp-echo-listener"]
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_wrong_listener_port_is_not_guessed(self):
        doc = self._doc()
        next(f for f in doc["facts"] if f["id"] == "tcp-echo-transfer")["data"]["destinationPort"] = 1001
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_wrong_ipv4_is_not_inferred(self):
        doc = self._doc()
        next(f for f in doc["facts"] if f["id"] == "tcp-echo-transfer")["data"]["destinationAddress"] = "10.44.0.2"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_start_time_after_send_or_end_is_refused(self):
        for t_open,t_send in (("2s","1s"),("0s","3s")):
            with self.subTest(open=t_open,send=t_send):
                doc=self._doc()
                f=next(f for f in doc["facts"] if f["id"] == "tcp-echo-transfer")
                f["data"]["tOpen"]=t_open
                f["data"]["tSend"]=t_send
                with self.assertRaisesRegex(DocumentError, "INVALID_DURATION"):
                    # The simulation ends at 1s; both controls are invalid.
                    compile_document(doc, INV)

    def test_duplicate_tcp_listener_or_source_is_rejected(self):
        for identity in ("tcp-echo-listener","tcp-echo-transfer"):
            with self.subTest(identity=identity):
                doc=self._doc()
                fact=copy.deepcopy(next(f for f in doc["facts"] if f["id"]==identity))
                fact["id"]="duplicate-"+identity
                doc["facts"].append(fact)
                with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
                    compile_document(doc, INV)

    def test_raw_tcp_app_override_cannot_compete(self):
        doc=self._doc()
        doc["inetOverrides"]["settings"].append({
            "scope":"module","moduleId":"host-a","path":"numApps","value":2,
        })
        with self.assertRaisesRegex(DocumentError,"DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc,INV)

    def test_excessive_tcp_size_is_refused_by_schema(self):
        doc=self._doc()
        next(f for f in doc["facts"] if f["id"]=="tcp-echo-transfer")["data"]["sendBytes"]=1<<25
        with self.assertRaisesRegex(DocumentError,"INVALID_FACT_VALUE"):
            validate_document(doc,INV)


if __name__=="__main__":
    unittest.main()
