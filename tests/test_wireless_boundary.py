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
                error = ("UNBOUND_RADIO_INTERFACE" if case == "count-setting"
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


    def test_upstream_adhoc_research_fixture_is_deterministic_and_has_no_cable(self):
        from tools.typed_v3_wireless_fixture import adhoc_document, adhoc_expectations
        a, b = adhoc_document(distant=False), adhoc_document(distant=True)
        for document in (a, b):
            self.assertEqual(validate_document(document, INV), document)
            self.assertFalse(document["relations"])
            self.assertFalse(document["facts"])
            self.assertEqual(document["inetOverrides"]["status"], "NOT_SEMANTICALLY_BOUND")
            compiled = compile_document(document, INV)
            self.assertEqual(compiled.status, "GENERATED_NOT_RUN")
            self.assertNotIn("    connections:", compiled.ned_source)
            self.assertIn("radioMedium: Ieee80211ScalarRadioMedium", compiled.ned_source)
        self.assertNotEqual(compile_document(a, INV).network_type,
                            compile_document(b, INV).network_type)
        self.assertEqual(adhoc_expectations(distant=False)["assertions"][1]["value"], 4)
        self.assertEqual(adhoc_expectations(distant=True)["assertions"][1]["value"], 0)



if __name__ == "__main__":
    unittest.main()
