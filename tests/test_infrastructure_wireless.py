"""Static falsification of the first AP/SSID real-engine research fixture.

These tests certify only source contracts. Radio bridging, association and
packet delivery require the separately pinned INET raw-observation suite.
"""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.physical_bindings import resolve_port
from tools.typed_v3_infrastructure_fixture import (
    AP, ETH_CHANNEL, SSID, infrastructure_document, infrastructure_expectations,
    infrastructure_pcap_document, infrastructure_native_arp_document,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class InfrastructureWirelessTests(unittest.TestCase):
    def test_exact_ap_wired_bridge_and_station_radio_compile_source_only(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch):
                doc = infrastructure_document(ssid_mismatch=mismatch)
                original = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), original)
                self.assertEqual(len(doc["relations"]), 1)
                cable = doc["relations"][0]
                self.assertEqual(cable["id"], "ap-to-wired")
                self.assertEqual(cable["properties"]["channelType"], ETH_CHANNEL)
                self.assertEqual({cable["sourceId"], cable["targetId"]},
                                 {"ap-eth0", "host-b-eth0"})
                self.assertNotIn("host-a", cable["sourceId"] + cable["targetId"])
                compiled = compile_document(doc, INV)
                self.assertEqual(compiled.status, "GENERATED_NOT_RUN")
                # GeneratedModel.network_type includes sim.generated package;
                # the engine's .vec signals have only the network instance.
                self.assertTrue(compiled.network_type.startswith("sim.generated.SimNetwork_"))
                sta_agent = (compiled.network_type.rsplit(".", 1)[-1] + "." +
                             compiled.module_names["host-a"] + ".wlan[0].agent")
                self.assertTrue(sta_agent.startswith("SimNetwork_"))
                self.assertNotIn("sim.generated.", sta_agent)
                self.assertTrue(sta_agent.endswith(".hostA.wlan[0].agent"))
                self.assertIn("radioMedium: Ieee80211ScalarRadioMedium",
                              compiled.ned_source)
                self.assertIn("accessPoint: AccessPoint", compiled.ned_source)
                self.assertIn("Eth100M", compiled.ned_source)
                self.assertIn("Ieee80211MgmtAp", compiled.ini_source)
                self.assertIn("Ieee80211MgmtSta", compiled.ini_source)
                self.assertIn("Ieee80211AgentSta", compiled.ini_source)
                self.assertIn("defaultSsid", compiled.ini_source)
                self.assertEqual(original, doc)

    def test_ap_physical_ethg_is_not_a_wireless_gate_or_inferred_port(self):
        mapped = resolve_port(AP, "ethg", "network.ethernet", INV)
        self.assertEqual(mapped.inet_interface_prefix, "eth")
        for gate, media in (("radioIn", "network.ethernet"),
                            ("ethg", "network.wlan"),
                            ("radioIn", "network.wlan")):
            with self.subTest(gate=gate, media=media):
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    resolve_port(AP, gate, media, INV)

    def test_both_cases_have_identical_runtime_sources_except_ssid_and_document_id(self):
        positive = infrastructure_document(ssid_mismatch=False)
        negative = infrastructure_document(ssid_mismatch=True)
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["relations"], negative["relations"])
        self.assertEqual(positive["facts"], negative["facts"])
        def changed_settings(document):
            return {
                (s["scope"], s.get("moduleId"), s.get("pattern"), s["path"]):
                s["value"] for s in document["inetOverrides"]["settings"]
            }
        a = changed_settings(positive)
        b = changed_settings(negative)
        different = {key for key in a if a[key] != b[key]}
        self.assertEqual(different, {
            ("module", "host-a", None, "wlan[0].agent.defaultSsid")
        })
        self.assertEqual(a[("module", "access-point", None, "wlan[0].mgmt.ssid")], SSID)
        self.assertEqual(a[("module", "host-a", None, "wlan[0].agent.defaultSsid")], SSID)
        self.assertNotEqual(b[("module", "host-a", None, "wlan[0].agent.defaultSsid")], SSID)
        positive_claim = infrastructure_expectations(ssid_mismatch=False)
        negative_claim = infrastructure_expectations(ssid_mismatch=True)
        self.assertEqual(positive_claim["assertions"][0], negative_claim["assertions"][0])
        self.assertEqual(positive_claim["assertions"][1]["value"], 4)
        self.assertEqual(positive_claim["assertions"][1]["operator"], ">=")
        self.assertEqual(negative_claim["assertions"][1]["value"], 0)
        self.assertEqual(negative_claim["assertions"][1]["operator"], "=")
        # A green UDP result alone cannot claim association. Demand raw
        # native station-agent management confirmation counters as well.
        for rubric in (positive_claim, negative_claim):
            self.assertEqual(len(rubric["assertions"]), 5)
            self.assertEqual(
                {a["scalar"] for a in rubric["assertions"][2:]},
                {"sentRequest:count", "acceptConfirm:count", "dropConfirm:count"},
            )
            self.assertTrue(all(a["moduleSuffix"] == "wlan[0].agent"
                                for a in rubric["assertions"][2:]))
        self.assertEqual(positive_claim["assertions"][3]["value"], 3)
        self.assertEqual(positive_claim["assertions"][3]["operator"], ">=")
        self.assertEqual(positive_claim["assertions"][4]["value"], 0)
        self.assertEqual(negative_claim["assertions"][3]["value"], 0)
        self.assertEqual(negative_claim["assertions"][3]["operator"], "=")
        self.assertEqual(negative_claim["assertions"][4]["value"], 3)

    def test_source_authored_wlan_capture_does_not_invent_ned_radio_cable(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch):
                doc = infrastructure_pcap_document(ssid_mismatch=mismatch)
                original = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), original)
                unrecorded = compile_document(doc, INV)
                self.assertNotIn(".recordPcap = true", unrecorded.ini_source)
                model = compile_document(doc, INV, record_wifi_pcap=True,
                                         record_eventlog=True)
                self.assertIn("record-eventlog = true", model.ini_source)
                self.assertIn("eventlog-max-size = 16MiB", model.ini_source)
                self.assertEqual(model.status, "GENERATED_NOT_RUN")
                self.assertEqual(len(model.wifi_pcap_captures), 2)
                self.assertEqual(
                    {cap["sourceModuleId"] for cap in model.wifi_pcap_captures},
                    {"host-a", "access-point"})
                self.assertEqual(len(doc["relations"]), 1)
                self.assertEqual(doc["relations"][0]["id"], "ap-to-wired")
                self.assertIn("Eth100M", model.ned_source)
                self.assertNotIn("hostA.ethg[", model.ned_source)
                self.assertNotIn("radioIn[1]", model.ned_source)
                ini = model.ini_source
                self.assertEqual(ini.count(".recordPcap = true"), 2)
                self.assertEqual(ini.count(".fileFormat = \"pcap\""), 2)
                self.assertEqual(ini.count('.mac.fcsMode = "computed"'), 2)
                self.assertIn('**.checksumMode = "computed"', ini)
                self.assertNotIn('.mac.fcsMode = "computed"', unrecorded.ini_source)
                for capture in model.wifi_pcap_captures:
                    self.assertIn(capture["relativePath"].split("/")[-1], ini)
                    self.assertTrue(capture["engineInterfaceModule"].endswith(".wlan[0]"))
                self.assertFalse(any("pcap" in item["path"].casefold()
                                     for item in doc["inetOverrides"]["settings"]))
                self.assertEqual(doc, original)
        matching = infrastructure_pcap_document(ssid_mismatch=False)
        different = infrastructure_pcap_document(ssid_mismatch=True)
        self.assertEqual(matching["elements"], different["elements"])
        self.assertEqual(matching["relations"], different["relations"])
        self.assertEqual(matching["simulation"], different["simulation"])
        a = {x["path"]:(x.get("moduleId"), x["value"])
             for x in matching["inetOverrides"]["settings"]}
        b = {x["path"]:(x.get("moduleId"), x["value"])
             for x in different["inetOverrides"]["settings"]}
        self.assertEqual(
            {key for key in a if a[key] != b[key]},
            {"wlan[0].agent.defaultSsid"},
        )

    def test_joint_native_arp_wifi_and_ethernet_capture_is_source_bound(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch):
                doc = infrastructure_native_arp_document(ssid_mismatch=mismatch)
                old = copy.deepcopy(doc)
                model = compile_document(doc, INV, record_eventlog=True,
                                         record_pcap=True, record_wifi_pcap=True)
                self.assertEqual(doc, old)
                self.assertEqual(len(model.pcap_captures), 2)
                self.assertEqual(len(model.wifi_pcap_captures), 2)
                self.assertEqual(
                    {cap["sourceModuleId"] for cap in model.pcap_captures},
                    {"access-point", "host-b"})
                self.assertEqual(
                    {cap["sourcePortId"] for cap in model.pcap_captures},
                    {"ap-eth0", "host-b-eth0"})
                self.assertEqual(
                    {cap["sourceModuleId"] for cap in model.wifi_pcap_captures},
                    {"access-point", "host-a"})
                for cap in model.pcap_captures:
                    module = model.module_names[cap["sourceModuleId"]]
                    self.assertEqual(
                        model.ini_source.count(
                            f'*.{module}.fcsMode = "computed"'), 1)
                    self.assertNotIn(
                        f'*.{module}.eth[0].fcsMode = "computed"', model.ini_source)
                    self.assertNotIn(
                        f'*.{module}.ethernet.fcsMode = "computed"', model.ini_source)
                self.assertEqual(model.ini_source.count(".recordPcap = true"), 4)
                self.assertEqual(model.ini_source.count('.fileFormat = "pcap"'), 4)
                self.assertEqual(model.ini_source.count('**.checksumMode = "computed"'), 1)
                self.assertNotIn('.fcsMode = "computed"',
                                 compile_document(doc, INV).ini_source)

    def test_native_wifi_recording_is_runner_only_and_rejects_user_ini(self):
        for path, value in (
            ("wlan[0].recordPcap", True),
            ("wlan[0].pcapRecorder[0].pcapFile", "spoof.pcap"),
            ("wlan[0].pcapRecorder[0].fileFormat", "pcap"),
        ):
            with self.subTest(path=path):
                doc = infrastructure_pcap_document()
                doc["inetOverrides"]["settings"].append({
                    "scope": "module", "moduleId": "host-a",
                    "path": path, "value": value,
                })
                with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
                    compile_document(doc, INV, record_wifi_pcap=True)
        for notbool in (1, "true", None):
            with self.assertRaises(ValueError):
                compile_document(infrastructure_pcap_document(), INV,
                                 record_wifi_pcap=notbool)
        # The prior version-pinned physical-port adapter may reject an
        # incompatible INET inventory even before the WLAN capture guard.
        # Either route must fail closed; no hardcoded error ordering.
        with self.assertRaises(DocumentError):
            compile_document(infrastructure_document(), {
                **INV, "inet": {**INV["inet"], "version": "0.0.0"}
            }, record_wifi_pcap=True)

    def test_broken_ap_gate_or_invented_station_cable_fails_closed(self):
        for case in ("missing-ap-gate", "bad-ap-index", "radio-as-cable",
                     "no-medium", "missing-position", "missing-mobility"):
            with self.subTest(case=case):
                doc = infrastructure_document()
                by_id = {e["id"]: e for e in doc["elements"]}
                if case == "missing-ap-gate":
                    by_id["access-point"]["properties"]["binding"]["gateSizes"] = {}
                elif case == "bad-ap-index":
                    by_id["ap-eth0"]["properties"]["binding"]["index"] = 1
                elif case == "radio-as-cable":
                    doc["relations"].append({
                        "id": "radio-wire", "kind": "network.physical-link",
                        "sourceId": "host-a", "targetId": "access-point",
                        "properties": {"channelType": ETH_CHANNEL,
                                       "channelParameters": {}},
                    })
                elif case == "no-medium":
                    doc["elements"] = [e for e in doc["elements"] if e["id"] != "medium"]
                elif case == "missing-position":
                    del by_id["access-point"]["properties"]["binding"]["nedPosition"]
                else:
                    doc["inetOverrides"]["settings"] = [
                        s for s in doc["inetOverrides"]["settings"]
                        if not (s.get("moduleId") == "host-a"
                                and s["path"] == "mobility.initFromDisplayString")
                    ]
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
