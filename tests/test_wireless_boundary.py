"""Fail-closed static checks: a Wi-Fi topology is not yet a radio proof."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
RADIO = "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium"


def fixture():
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


class WirelessBoundaryTests(unittest.TestCase):
    def test_typed_infrastructure_uses_full_station_and_ap_management(self):
        from tools.typed_v3_wireless_fixture import infrastructure_wlan_document

        document = infrastructure_wlan_document()
        compiled = compile_document(document, INV)
        self.assertIn("Ieee80211MgmtSta", compiled.ini_source)
        self.assertIn("Ieee80211AgentSta", compiled.ini_source)
        self.assertIn("Ieee80211MgmtAp", compiled.ini_source)
        self.assertIn('defaultSsid = "SimLab"', compiled.ini_source)
        self.assertIn("Eth100M", compiled.ned_source)
        self.assertNotIn("radioIn", compiled.ned_source)

    def test_typed_infrastructure_fails_closed(self):
        from tools.typed_v3_wireless_fixture import infrastructure_wlan_document

        for case, error in (
            ("missing-fact", "NOT_SEMANTICALLY_BOUND"),
            ("missing-port", "UNSUPPORTED_WLAN_PROFILE"),
            ("missing-medium", "UNSUPPORTED_WLAN_PROFILE"),
            ("missing-uplink", "UNSUPPORTED_WLAN_PROFILE"),
            ("gate-index", "NOT_SEMANTICALLY_BOUND"),
            ("wrong-model", "NOT_SEMANTICALLY_BOUND|UNSUPPORTED_WLAN_PROFILE"),
            ("bad-channel", "INVALID_FACT"),
            ("bad-band", "INVALID_FACT"),
            ("wrong-cable-channel", "NOT_SEMANTICALLY_BOUND|INVALID_CHANNEL"),
            ("fake-physical-radio", "INVALID"),
            ("bad-mac", "INVALID_WLAN_MAC"),
            ("ambiguous-ssid", "INVALID_WLAN_SSID"),
            ("other-ssid", "UNSUPPORTED_WLAN_PROFILE"),
            ("override", "DUPLICATE_SEMANTIC_AUTHORITY"),
        ):
            with self.subTest(case=case):
                document = infrastructure_wlan_document()
                station = document["elements"][0]
                radio = document["facts"][-1]
                if case == "missing-fact":
                    document["facts"].pop()
                elif case == "missing-port":
                    document["elements"].pop()
                elif case == "missing-medium":
                    document["elements"] = [node for node in document["elements"]
                                            if node["id"] != "medium"]
                elif case == "missing-uplink":
                    document["relations"].clear()
                elif case == "gate-index":
                    document["elements"][4]["properties"]["binding"]["wlanIndex"] = 1
                elif case == "wrong-model":
                    station["properties"]["binding"]["nedType"] = "inet.node.inet.AdhocHost"
                elif case == "bad-channel":
                    radio["data"]["channelIndex"] = 11
                elif case == "bad-band":
                    radio["data"]["band"] = "5 GHz"
                elif case == "wrong-cable-channel":
                    document["relations"][0]["properties"]["channelType"] = "inet.common.Cable"
                elif case == "fake-physical-radio":
                    document["elements"][4]["properties"]["binding"] = {"gate": "radioIn", "index": 0}
                elif case == "bad-mac":
                    radio["data"]["macAddress"] = "01:00:00:00:00:01"
                elif case == "ambiguous-ssid":
                    radio["data"]["ssid"] = "Sim Lab"
                elif case == "other-ssid":
                    radio["data"]["ssid"] = "OtherLab"
                else:
                    document["inetOverrides"]["settings"].append({
                        "scope": "module", "moduleId": "host-a",
                        "path": "wlan[0].agent.typename", "value": "",
                    })
                with self.assertRaisesRegex(DocumentError, error):
                    compile_document(document, INV)

    def test_explicit_source_only_compiles_without_claiming_packets(self):
        doc = fixture()
        snapshot = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), snapshot)
        compiled = compile_document(doc, INV)
        self.assertEqual(compiled.status, "GENERATED_NOT_RUN")
        self.assertIn("radioMedium: Ieee80211ScalarRadioMedium", compiled.ned_source)
        self.assertIn('@display("p=180,120")', compiled.ned_source)
        self.assertNotIn("    connections:", compiled.ned_source)
        self.assertEqual(snapshot, doc)

    def test_no_missing_duplicate_or_misnamed_radio_medium(self):
        for case in ("missing", "extra", "name", "nested"):
            with self.subTest(case=case):
                doc = fixture()
                medium = doc["elements"][-1]
                if case == "missing":
                    doc["elements"].pop()
                elif case == "extra":
                    extra = copy.deepcopy(medium)
                    extra["id"] = "another-medium"
                    extra["properties"]["binding"]["nedName"] = "radioMedium2"
                    doc["elements"].append(extra)
                elif case == "name":
                    medium["properties"]["binding"]["nedName"] = "wrong"
                else:
                    doc["elements"].insert(0, {"id": "group", "kind": "network.group",
                                                "properties": {}})
                    medium["parentId"] = "group"
                with self.assertRaisesRegex(DocumentError, "UNBOUND_RADIO_MEDIUM"):
                    compile_document(doc, INV)

    def test_positions_wlan_count_and_ownership_not_inferred(self):
        for case in ("position", "count", "zero", "bool", "nested"):
            with self.subTest(case=case):
                doc = fixture()
                binding = doc["elements"][0]["properties"]["binding"]
                if case == "position":
                    del binding["nedPosition"]
                elif case == "count":
                    del binding["parameters"]["numWlanInterfaces"]
                elif case == "zero":
                    binding["parameters"]["numWlanInterfaces"] = 0
                elif case == "bool":
                    binding["parameters"]["numWlanInterfaces"] = True
                else:
                    doc["elements"].insert(0, {"id": "group", "kind": "network.group",
                                                "properties": {}})
                    doc["elements"][1]["parentId"] = "group"
                error = ("UNBOUND_RADIO_POSITION" if case in ("position", "nested")
                         else "UNBOUND_RADIO_INTERFACE")
                with self.assertRaisesRegex(DocumentError, error):
                    compile_document(doc, INV)

    def test_mobility_override_cannot_invalidate_physical_source(self):
        for case in ("missing", "disabled", "moving", "display-update", "wildcard", "count-setting", "radio-redirect"):
            with self.subTest(case=case):
                doc = fixture()
                settings = doc["inetOverrides"]["settings"]
                if case == "missing":
                    del settings[1]
                elif case == "disabled":
                    settings[1]["value"] = False
                elif case == "moving":
                    settings[0]["value"] = "MassMobility"
                elif case == "display-update":
                    settings[2]["value"] = True
                elif case == "wildcard":
                    settings.append({"scope": "pattern", "pattern": "**",
                                     "path": "mobility.initFromDisplayString",
                                     "value": False})
                elif case == "count-setting":
                    settings.append({"scope": "pattern", "pattern": "**",
                                     "path": "numWlanInterfaces", "value": 2})
                else:
                    settings.append({"scope": "module", "moduleId": "host-a",
                                     "path": "wlan[0].radio.radioMediumModule",
                                     "value": "rogue-medium"})
                # Conflicting universal INI values are now rejected at the
                # common fixed-NED authority boundary before WLAN policy.
                error = ("DUPLICATE_SEMANTIC_AUTHORITY" if case == "count-setting"
                         else "UNBOUND_RADIO_MEDIUM" if case == "radio-redirect"
                         else "UNBOUND_RADIO_MOBILITY")
                with self.assertRaisesRegex(DocumentError, error):
                    compile_document(doc, INV)

    def test_wireless_proximity_never_invents_ethernet_cable(self):
        doc = fixture()
        doc["relations"] = [{"id": "imaginary-wire", "kind": "network.physical-link",
                             "sourceId": "host-a", "targetId": "ap-a", "properties": {}}]
        with self.assertRaisesRegex(DocumentError, "INVALID_LINK"):
            compile_document(doc, INV)


    def test_typed_wlan_is_indexed_not_a_physical_radio_gate(self):
        from tools.typed_v3_wireless_fixture import (
            typed_adhoc_ping_document, typed_adhoc_ping_expectations,
        )
        for distant in (False, True):
            with self.subTest(distant=distant):
                doc = typed_adhoc_ping_document(distant=distant)
                before = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), before)
                self.assertEqual(len([e for e in doc["elements"]
                                      if e["kind"] == "network.interface"]), 2)
                compiled = compile_document(doc, INV)
                self.assertEqual(compiled.status, "GENERATED_NOT_RUN")
                self.assertNotIn("    connections:", compiled.ned_source)
                self.assertNotIn("radioIn[1]", compiled.ned_source)
                self.assertIn("wlan0", compiled.ini_source)
                self.assertIn("192.168.42.1", compiled.ini_source)
                self.assertIn("192.168.42.2", compiled.ini_source)
                self.assertIn("PingApp", compiled.ini_source)
                self.assertNotIn("netmaskRoutes", compiled.ini_source)
                self.assertEqual(doc, before)
                assert_schema = typed_adhoc_ping_expectations(distant=distant)
                self.assertEqual(len(assert_schema["assertions"]), 3)

    def test_wlan_index_only_no_gate_rename_or_duplicate(self):
        from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document
        cases = ("gate-masquerade", "missing-index", "index-1", "wrong-index-type",
                 "duplicate-index", "wrong-device", "invented-air-cable")
        for case in cases:
            with self.subTest(case=case):
                doc = typed_adhoc_ping_document()
                port = next(e for e in doc["elements"] if e["id"] == "if-host-a-wlan0")
                if case == "gate-masquerade":
                    port["properties"]["binding"] = {"gate": "radioIn", "index": 0}
                elif case == "missing-index":
                    port["properties"]["binding"] = {}
                elif case == "index-1":
                    port["properties"]["binding"]["wlanIndex"] = 1
                elif case == "wrong-index-type":
                    port["properties"]["binding"]["wlanIndex"] = True
                elif case == "duplicate-index":
                    duplicate = copy.deepcopy(port)
                    duplicate["id"] = "if-duplicate"
                    doc["elements"].append(duplicate)
                elif case == "wrong-device":
                    next(e for e in doc["elements"] if e["id"] == "host-a")[
                        "properties"]["binding"]["nedType"] = "inet.node.inet.StandardHost"
                else:
                    doc["relations"].append({
                        "id": "invented-wlan-cable", "kind": "network.physical-link",
                        "sourceId": "if-host-a-wlan0", "targetId": "if-host-b-wlan0",
                        "properties": {},
                    })
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_typed_wlan_does_not_infer_missing_ip_or_allow_competing_override(self):
        from tools.typed_v3_wireless_fixture import typed_adhoc_ping_document
        for case in ("missing-ip", "missing-source-ip", "missing-radio", "bad-mobility", "override-ip", "disable-connected-routes"):
            with self.subTest(case=case):
                doc = typed_adhoc_ping_document()
                if case == "missing-ip":
                    doc["facts"] = [f for f in doc["facts"] if f["id"] != "ip-b"]
                elif case == "missing-source-ip":
                    doc["facts"] = [f for f in doc["facts"] if f["id"] != "ip-a"]
                elif case == "missing-radio":
                    doc["elements"] = [e for e in doc["elements"] if e["id"] != "medium"]
                elif case == "bad-mobility":
                    for setting in doc["inetOverrides"]["settings"]:
                        if setting.get("moduleId") == "host-a" and setting["path"] == "mobility.initFromDisplayString":
                            setting["value"] = False
                elif case == "override-ip":
                    doc["inetOverrides"]["settings"].append({
                        "scope": "module", "moduleId": "ip-config", "path": "config",
                        "value": {"type": "xml", "value": "<config/>"},
                    })
                else:
                    doc["inetOverrides"]["settings"].append({
                        "scope": "pattern", "pattern": "**",
                        "path": "netmaskRoutes", "value": "",
                    })
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)



if __name__ == "__main__":
    unittest.main()
