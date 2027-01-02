"""Focused source, ownership and topology tests for typed MRP."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from tools.typed_v3_mrp_fixture import mrp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def instance(doc, owner):
    return next(f for f in doc["facts"] if f["kind"] == "network.layer2.mrp"
                and f["ownerId"] == owner)


class MrpBindingTests(unittest.TestCase):
    def test_native_switch_configuration_and_legacy_port_derivation(self):
        doc = mrp_document()
        output = compile_document(doc, INVENTORY)
        self.assertEqual(output.ned_source.count("hasMrp = true;"), 3)
        self.assertIn('SwitchA.mrp.mrpRole = "MRM"', output.ini_source)
        self.assertIn('SwitchB.mrp.mrpRole = "MRC"', output.ini_source)
        self.assertIn("SwitchA.mrp.timingProfile = 500ms", output.ini_source)
        self.assertIn('SwitchA.bridging.typename = "sim.observers.SimMrpRelay"', output.ini_source)
        self.assertIn('**.cmdenv-log-level = "warn"', output.ini_source)
        self.assertIn('cmdenv-event-banners = false', output.ini_source)
        for owner in ("switch-a", "switch-b", "switch-c"):
            instance(doc, owner)["references"] = []
        legacy = compile_document(doc, INVENTORY)
        self.assertEqual(legacy.ini_source, output.ini_source)

    def test_invalid_source_authority_and_topology_are_rejected(self):
        def second_manager(doc):
            instance(doc, "switch-b")["data"]["manager"] = True

        def other_domain(doc):
            instance(doc, "switch-b")["data"]["domain"] = 43

        def duplicate_port(doc):
            refs = instance(doc, "switch-a")["references"]
            refs[1]["targetId"] = refs[0]["targetId"]

        def access_port(doc):
            instance(doc, "switch-a")["references"][0]["targetId"] = "if-switch-a-eth2"

        def missing_link(doc):
            doc["relations"] = [r for r in doc["relations"] if r["id"] != "ring-a-b"]

        def raw_owner(doc):
            node = next(e for e in doc["elements"] if e["id"] == "switch-a")
            node["properties"]["binding"]["parameters"]["hasMrp"] = True

        def raw_setting(doc):
            doc["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "switch-a", "path": "mrp.uuid1", "value": 7})

        def competing_stp(doc):
            doc["facts"].append({"id": "stp-a", "kind": "network.layer2.stp.instance",
                "kindVersion": 1, "ownerId": "switch-a", "data": {"protocol": "rstp"},
                "references": []})

        for change in (second_manager, other_domain, duplicate_port, access_port, missing_link,
                       raw_owner, raw_setting, competing_stp):
            with self.subTest(change=change.__name__):
                doc = copy.deepcopy(mrp_document())
                change(doc)
                with self.assertRaises(DocumentError):
                    compile_document(doc, INVENTORY)

    def test_source_hash_drift_is_rejected(self):
        inventory = copy.deepcopy(INVENTORY)
        next(d for d in inventory["declarations"]
             if d["type"] == "inet.linklayer.mrp.Mrp")["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(mrp_document(), inventory)


if __name__ == "__main__":
    unittest.main()
