"""Adversarial tabular v2 import tests: no guessing, partial mutation or fake engine claims."""
from __future__ import annotations

import base64
import copy
import json
import unittest
from pathlib import Path

from sim.domain import DocumentError
from sim.import_service import apply_import
from sim.importers import ImportError as DocumentImportError
from sim.semantic import migrate_v1_to_v2

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def upload(name: str, csv: str) -> dict[str, str]:
    return {"fileName": name, "contentBase64": base64.b64encode(csv.encode("utf-8")).decode("ascii")}


def mapping(name: str, target: str, names: list[str]) -> dict:
    return {"fileName": name, "tableIndex": 0, "target": target,
            "columns": {field: index for index, field in enumerate(names)}}


def new_document() -> dict:
    fixture = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
    return migrate_v1_to_v2(fixture, INVENTORY)


class V2ImportTests(unittest.TestCase):
    def test_explicit_vlan_rows_are_grouped_without_erasing_previous_semantics(self):
        original = new_document()
        ports = [entry["id"] for entry in original["interfaces"] if entry["binding"]["gate"] == "ethg"]
        text = f"vlanId,interfaceId,mode\n42,{ports[0]},access\n42,{ports[1]},access\n"
        result = apply_import({"document": original, "files": [upload("VLAN.csv", text)],
                               "mappings": [mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])]}, INVENTORY)
        self.assertEqual(len(result["document"]["vlans"]), 1)
        self.assertEqual(len(result["document"]["vlans"][0]["memberships"]), 2)
        self.assertEqual(result["added"]["vlans"], 2)
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(result["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(original["vlans"], [])
        receipt = result["receipt"]["objects"][1]
        self.assertEqual(receipt["sourceCells"]["vlanId"], "VLAN.csv:R3C1")
        self.assertEqual(len(result["document"]["provenance"]["imports"]), 1)

    def test_invalid_port_import_is_rejected_without_mutating_document(self):
        original = new_document()
        snapshot = copy.deepcopy(original)
        text = "vlanId,interfaceId,mode\n20,missing-port,access\n"
        with self.assertRaisesRegex(DocumentError, "INVALID_VLAN"):
            apply_import({"document": original, "files": [upload("VLAN.csv", text)],
                          "mappings": [mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])]}, INVENTORY)
        self.assertEqual(original, snapshot)

    def test_v2_devices_and_explicit_links_import_with_real_port_references(self):
        original = new_document()
        devices = ('id,nedType,gateSizes,parameters\n'
                   'extra-a,inet.node.inet.StandardHost,"{""ethg"":1}",{}\n'
                   'extra-b,inet.node.inet.StandardHost,"{""ethg"":1}",{}\n')
        cables = ('id,sourceModuleId,sourceGate,sourceIndex,destinationModuleId,destinationGate,destinationIndex,channelType\n'
                  'cable-new,extra-a,ethg,0,extra-b,ethg,0,inet.node.ethernet.Eth100M\n')
        result = apply_import({
            "document": original,
            "files": [upload("Devices.csv", devices), upload("Links.csv", cables)],
            "mappings": [
                mapping("Devices.csv", "devices", ["id", "nedType", "gateSizes", "parameters"]),
                mapping("Links.csv", "links", ["id", "sourceModuleId", "sourceGate", "sourceIndex",
                                              "destinationModuleId", "destinationGate", "destinationIndex", "channelType"]),
            ],
        }, INVENTORY)
        self.assertEqual(result["added"]["devices"], 2)
        self.assertEqual(result["added"]["links"], 1)
        self.assertEqual(len(result["document"]["devices"]), len(original["devices"]) + 2)
        cable = next(item for item in result["document"]["links"] if item["id"] == "cable-new")
        ports = {item["id"]: item for item in result["document"]["interfaces"]}
        self.assertEqual(ports[cable["sourceInterfaceId"]]["deviceId"], "extra-a")
        self.assertEqual(ports[cable["destinationInterfaceId"]]["deviceId"], "extra-b")

    def test_duplicate_upload_name_and_missing_column_are_fail_closed(self):
        doc = new_document()
        text = "vlanId,interfaceId,mode\n"
        upload_entry = upload("VLAN.csv", text)
        plan = mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId", "mode"])
        with self.assertRaisesRegex(DocumentImportError, "DUPLICATE_FILENAME"):
            apply_import({"document": doc, "files": [upload_entry, upload_entry],
                          "mappings": [plan]}, INVENTORY)
        bad_plan = mapping("VLAN.csv", "vlans", ["vlanId", "interfaceId"])
        with self.assertRaisesRegex(DocumentImportError, "MISSING_MAPPING"):
            apply_import({"document": doc, "files": [upload_entry],
                          "mappings": [bad_plan]}, INVENTORY)

    def test_static_route_import_cannot_be_falsely_engine_verified(self):
        doc = new_document()
        text = "deviceId,destination,nextHop\nhost-a,203.0.113.0/24,192.0.2.1\n"
        result = apply_import({"document": doc, "files": [upload("Routes.csv", text)],
                               "mappings": [mapping("Routes.csv", "staticRoutes", ["deviceId", "destination", "nextHop"])]}, INVENTORY)
        self.assertEqual(result["added"]["staticRoutes"], 1)
        self.assertFalse(result["engineCompilable"])
        self.assertEqual(result["document"]["staticRoutes"][0]["destination"], "203.0.113.0/24")


if __name__ == "__main__":
    unittest.main()
