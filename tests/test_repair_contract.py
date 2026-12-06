"""Adversarial constrained repair tests for committed negative scenarios."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.domain import DocumentError
from sim.repair import validate_repair_candidate

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
CATALOG = {s["id"]: s for s in json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))["scenarios"]}


def baseline(case: str):
    return json.loads((ROOT / CATALOG[case]["document"]).read_text(encoding="utf-8"))


def check(case: str, candidate):
    return validate_repair_candidate(CATALOG[case], candidate, root=ROOT, inventory=INVENTORY)


class RepairConstraintsTests(unittest.TestCase):
    def test_vlan_corrected_outbound_policy_is_allowed(self):
        candidate = baseline("vlan-two-switch-bad-tag")
        good = baseline("vlan-two-switch")
        replacements = {(s["scope"], s.get("moduleId"), s["path"]): s["value"] for s in good["settings"]}
        for setting in candidate["settings"]:
            key = (setting["scope"], setting.get("moduleId"), setting["path"])
            if key in replacements and replacements[key] != setting["value"]:
                setting["value"] = replacements[key]
        result = check("vlan-two-switch-bad-tag", candidate)
        self.assertTrue(result["constraintsChecked"])
        self.assertEqual(len(result["changed"]), 2)

    def test_unmodified_vlan_failure_is_not_an_attempted_repair(self):
        with self.assertRaisesRegex(DocumentError, "REPAIR_NOT_APPLIED"):
            check("vlan-two-switch-bad-tag", baseline("vlan-two-switch-bad-tag"))

    def test_topology_replacement_is_rejected(self):
        candidate = baseline("vlan-two-switch-bad-tag")
        candidate["modules"][0]["nedName"] = "replacementNode"
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("vlan-two-switch-bad-tag", candidate)

    def test_unrelated_setting_or_seed_change_is_rejected(self):
        candidate = baseline("vlan-two-switch-bad-tag")
        candidate["settings"][0]["value"] = 999
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("vlan-two-switch-bad-tag", candidate)
        candidate = baseline("vlan-two-switch-bad-tag")
        candidate["seed"] += 1
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("vlan-two-switch-bad-tag", candidate)

    def test_ospf_repaired_area_can_change_without_replacing_routers(self):
        candidate = baseline("ospfv2-area-mismatch")
        good = baseline("ospfv2-path")
        good_value = next(s["value"] for s in good["settings"] if s["path"] == "ospf.ospfConfig")
        next(s for s in candidate["settings"] if s["path"] == "ospf.ospfConfig")["value"] = good_value
        self.assertTrue(check("ospfv2-area-mismatch", candidate)["constraintsChecked"])
        candidate["modules"][0]["nedName"] = "replacementNode"
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_ospf_repair_cannot_disable_interface_or_change_router_config(self):
        candidate = baseline("ospfv2-area-mismatch")
        setting = next(s for s in candidate["settings"] if s["path"] == "ospf.ospfConfig")
        setting["value"]["value"] = setting["value"]["value"].replace("interfaceOutputCost='2'", "interfaceOutputCost='999'")
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_stp_repair_can_activate_existing_bridge_protocol_only(self):
        candidate = baseline("rstp-disabled-loop-control")
        for module in candidate["modules"]:
            if module["id"].startswith("bridge-"):
                module["parameters"].update({"hasStp": True, "spanningTreeProtocol": "Rstp"})
        self.assertTrue(check("rstp-disabled-loop-control", candidate)["constraintsChecked"])
        candidate["modules"][0]["nedName"] = "fakeBridge"
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("rstp-disabled-loop-control", candidate)

    def test_missing_route_repair_must_preserve_existing_ip_interfaces(self):
        candidate = baseline("missing-route")
        setting = next(s for s in candidate["settings"] if s["path"] == "config")
        xml = setting["value"]["value"]
        setting["value"]["value"] = xml.replace("</config>", "<route hosts='{{module:source-node}}' destination='10.40.0.2' netmask='255.255.255.255' gateway='10.40.0.2'/></config>")
        self.assertTrue(check("missing-route", candidate)["constraintsChecked"])
        setting["value"]["value"] = setting["value"]["value"].replace("10.30.0.1", "10.40.0.1")
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("missing-route", candidate)

    def test_ospf_repair_rejects_modified_address_ranges(self):
        candidate = baseline("ospfv2-area-mismatch")
        setting = next(s for s in candidate["settings"] if s["path"] == "ospf.ospfConfig")
        setting["value"]["value"] = setting["value"]["value"].replace(
            "address='192.168.1.0'", "address='0.0.0.0'", 1
        )
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_ospf_repair_rejects_added_range_and_root_modification(self):
        candidate = baseline("ospfv2-area-mismatch")
        setting = next(s for s in candidate["settings"] if s["path"] == "ospf.ospfConfig")
        xml = setting["value"]["value"]
        setting["value"]["value"] = xml.replace(
            "</Area>", "<AddressRange address='203.0.113.0' mask='255.255.255.0'/></Area>", 1
        )
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)
        setting["value"]["value"] = xml.replace("<OSPFASConfig>", "<OSPFASConfig dangerous='yes'>", 1)
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_ospf_repair_rejects_duplicated_area_and_changed_router_identity(self):
        candidate = baseline("ospfv2-area-mismatch")
        setting = next(s for s in candidate["settings"] if s["path"] == "ospf.ospfConfig")
        xml = setting["value"]["value"]
        setting["value"]["value"] = xml.replace("<Area id='0.0.0.1'>", "<Area id='0.0.0.0'>", 1)
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)
        setting["value"]["value"] = xml.replace("<Router name='R1'", "<Router name='R999'", 1)
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_ipv4_repair_rejects_modified_root_even_with_added_route(self):
        candidate = baseline("missing-route")
        setting = next(s for s in candidate["settings"] if s["path"] == "config")
        xml = setting["value"]["value"]
        setting["value"]["value"] = xml.replace(
            "</config>", "<route hosts='{{module:source-node}}' destination='10.40.0.2' "
            "netmask='255.255.255.255' gateway='10.40.0.2'/></config>", 1
        ).replace("<config>", "<config unexpected='true'>", 1)
        with self.assertRaisesRegex(DocumentError, "REPAIR_XML_CHANGED"):
            check("missing-route", candidate)

    def test_positive_reference_has_no_causal_repair_policy(self):
        self.assertFalse(check("direct-hosts", baseline("direct-hosts"))["constraintsChecked"])


if __name__ == "__main__":
    unittest.main()
