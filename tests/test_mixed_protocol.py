"""Mixed protocol evidence must require explicit, independently bound graph facts."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.binding_registry import plan_graph_bindings
from tools.typed_v3_mixed_fixture import (
    expectations, ospf_icmp_document, vlan_rstp_icmp_document,
    ospf_v2_instance_icmp_document, ospf_multiarea_abr_icmp_document,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class MixedProtocolContracts(unittest.TestCase):
    def test_ospf_and_icmp_bind_together_with_ipv4(self):
        for negative in (False, True):
            with self.subTest(mismatch=negative):
                doc = validate_document(ospf_icmp_document(area_mismatch=negative), INV)
                kinds = {item["kind"] for item in doc["facts"]}
                self.assertIn("network.ipv4.address", kinds)
                self.assertIn("network.routing.ospfv2.area", kinds)
                self.assertIn("network.traffic.icmp", kinds)
                active = plan_graph_bindings(doc)
                self.assertEqual(len(active), 3)
                model = compile_document(doc, INV)
                self.assertIn("OSPFASConfig", model.ini_source)
                self.assertIn("PingApp", model.ini_source)
                self.assertIn("Ipv4NetworkConfigurator", model.ned_source)
                self.assertEqual(len(expectations("host-a", negative=negative)["assertions"]), 3)

    def test_explicit_ospf_instance_v2_compiles_with_interface_owned_areas(self):
        doc = validate_document(ospf_v2_instance_icmp_document(), INV)
        router_facts = [f for f in doc["facts"]
                        if f["kind"] == "network.routing.ospfv2.instance"]
        self.assertEqual(len(router_facts), 2)
        self.assertTrue(all(f["kindVersion"] == 2 for f in router_facts))
        self.assertTrue(all("areaId" not in f["data"] for f in router_facts))
        rendered = compile_document(doc, INV).ini_source
        self.assertIn("OSPFASConfig", rendered)
        self.assertIn("PingApp", rendered)
        self.assertIn("areaID", rendered)

    def test_multi_area_border_routers_have_explicit_backbone_and_two_remote_areas(self):
        doc = validate_document(ospf_multiarea_abr_icmp_document(), INV)
        areas = {
            f["data"]["areaId"] for f in doc["facts"]
            if f["kind"] == "network.routing.ospfv2.area"
        }
        self.assertEqual(areas, {"0.0.0.0", "0.0.0.1", "0.0.0.2"})
        instances = [
            f for f in doc["facts"] if f["kind"] == "network.routing.ospfv2.instance"
        ]
        self.assertEqual(len(instances), 2)
        self.assertTrue(all(f["kindVersion"] == 2 for f in instances))
        config = compile_document(doc, INV).ini_source
        for marker in ('OSPFASConfig', 'PingApp', 'areaID',
                       '0.0.0.0', '0.0.0.1', '0.0.0.2'):
            self.assertIn(marker, config)

    def test_vlan_rstp_and_icmp_bind_together_with_ipv4(self):
        for bad_tag in (False, True):
            with self.subTest(bad_tag=bad_tag):
                doc = validate_document(vlan_rstp_icmp_document(bad_tag=bad_tag), INV)
                schedule = plan_graph_bindings(doc)
                self.assertEqual(len(schedule), 4)
                model = compile_document(doc, INV)
                configs = [e for e in doc["elements"] if e["kind"] == "network.device"
                           and e["properties"]["binding"]["nedType"]
                           == "inet.linklayer.configurator.common.L2NetworkConfigurator"]
                self.assertEqual(len(configs), 1)
                self.assertEqual(configs[0]["properties"]["binding"]["nedName"],
                                 "l2NetworkConfigurator")
                self.assertIn("VlanPolicyLayer", model.ini_source)
                self.assertIn("PingApp", model.ini_source)
                self.assertIn("spanningTreeProtocol = ", model.ned_source)
                self.assertIn("Rstp", model.ned_source)
                self.assertIn("81" if bad_tag else "42", model.ini_source)
                self.assertEqual(len(expectations("host-a", negative=bad_tag)["assertions"]), 3)

    def test_mixed_vlan_rstp_requires_active_llc_service(self):
        doc = vlan_rstp_icmp_document()
        llc = [s for s in doc["inetOverrides"]["settings"]
               if s["path"] == "llc.typename"]
        self.assertEqual(len(llc), 1)
        self.assertEqual(llc[0]["value"], "Ieee8022Llc")
        llc[0]["value"] = ""
        validate_document(doc, INV)
        from sim.domain import DocumentError
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            compile_document(doc, INV)

    def test_raw_source_app_settings_are_eliminated_before_typed_traffic(self):
        for doc in (ospf_icmp_document(), vlan_rstp_icmp_document()):
            bad = [setting for setting in doc["inetOverrides"]["settings"]
                   if setting["scope"] == "module"
                   and setting.get("moduleId") == "host-a"
                   and (setting["path"] == "numApps" or setting["path"].startswith("app["))]
            self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
