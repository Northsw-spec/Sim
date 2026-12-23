"""Tests of ephemeral, source-bound real INET link interruption candidates."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.link_fault_probes import prepare_link_fault_probe
from sim.verified_isolated_probe import validate_probe_source_binding
from tools.typed_v3_fault_fixture import direct_link_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class LinkFaultProbeTests(unittest.TestCase):
    def request(self):
        return {"document":direct_link_document(broken=False),
                "linkId":"access-cable","downAt":"39s","restoreAt":"41s"}

    def test_disconnection_and_recovery_compile_exact_port_scenario(self):
        payload=self.request()
        original=copy.deepcopy(payload["document"])
        candidate,receipt=prepare_link_fault_probe(payload,INV)
        self.assertEqual(payload["document"],original)
        self.assertEqual(candidate["id"],original["id"])
        self.assertEqual(candidate["revision"],original["revision"])
        binding = {
            "kind": "LINK_FAULT",
            **{key: receipt[key] for key in (
                "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
                "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
                "temporaryScenarioManagerAdded", "originalNetworkModified",
                "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
                "claim")},
            "kernelEventlogRequested": True, "pcapCaptureRequested": False,
        }
        validate_probe_source_binding(original, candidate, INV, binding)
        for field in (
            "temporaryScenarioManagerAdded", "originalNetworkModified",
            "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "receipt differs"):
                validate_probe_source_binding(
                    original, candidate, INV, {**binding, field: not binding[field]})
        tampered_binding = {**binding, "sourcePortId": "different-port"}
        with self.assertRaisesRegex(ValueError, "cannot be reproduced|differs from the original"):
            validate_probe_source_binding(original, candidate, INV, tampered_binding)
        self.assertFalse(receipt["originalNetworkModified"])
        self.assertFalse(receipt["physicalTransitionObserved"])
        self.assertFalse(receipt["packetLossObserved"])
        self.assertFalse(receipt["recoveryVerified"])
        self.assertFalse(receipt["temporaryScenarioManagerAdded"])
        faults=[f for f in candidate["facts"] if f["kind"].startswith("network.fault.link-")]
        self.assertEqual(len(faults),2)
        self.assertEqual({f["ownerId"] for f in faults},{"access-cable"})
        self.assertEqual({(f["kind"],f["kindVersion"],f["data"]["at"]) for f in faults},{
            ("network.fault.link-down",2,"39s"),("network.fault.link-up",1,"41s")})
        generated=compile_document(candidate,INV)
        self.assertIn("disconnect",generated.ini_source)
        self.assertIn("connect",generated.ini_source)
        self.assertIn('src-module=\\\"HHosta\\\"',generated.ini_source)
        self.assertIn('dest-module=\\\"HHostb\\\"',generated.ini_source)
        self.assertIn('src-gate=\\\"ethg[0]\\\"',generated.ini_source)
        self.assertIn('dest-gate=\\\"ethg[0]\\\"',generated.ini_source)

    def test_probe_replay_rejects_type_changed_source_metadata(self):
        payload = self.request()
        source = payload["document"]
        source["provenance"] = {"reviewed": True}
        candidate, receipt = prepare_link_fault_probe(payload, INV)
        binding = {
            "kind": "LINK_FAULT",
            **{key: receipt[key] for key in (
                "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
                "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
                "temporaryScenarioManagerAdded", "originalNetworkModified",
                "physicalTransitionObserved", "packetLossObserved", "recoveryVerified", "claim")},
            "kernelEventlogRequested": True, "pcapCaptureRequested": False,
        }
        validate_probe_source_binding(source, candidate, INV, binding)
        candidate["provenance"]["reviewed"] = 1
        with self.assertRaisesRegex(ValueError, "cannot be reproduced"):
            validate_probe_source_binding(source, candidate, INV, binding)

    def test_source_has_no_scenario_manager_then_temporary_manager_is_explicit(self):
        payload=self.request()
        payload["document"]["elements"]=[
            e for e in payload["document"]["elements"] if e["id"]!="scenario-manager"]
        source=copy.deepcopy(payload["document"])
        candidate,receipt=prepare_link_fault_probe(payload,INV)
        self.assertTrue(receipt["temporaryScenarioManagerAdded"])
        binding = {
            "kind": "LINK_FAULT",
            **{key: receipt[key] for key in (
                "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
                "linkId", "sourcePortId", "targetPortId", "downAt", "restoreAt",
                "temporaryScenarioManagerAdded", "originalNetworkModified",
                "physicalTransitionObserved", "packetLossObserved", "recoveryVerified",
                "claim")},
            "kernelEventlogRequested": True, "pcapCaptureRequested": False,
        }
        validate_probe_source_binding(source, candidate, INV, binding)
        self.assertEqual(payload["document"],source)
        self.assertEqual(len(candidate["elements"]),len(source["elements"])+1)
        self.assertTrue(any(e["properties"].get("binding",{}).get("nedType")==
            "inet.common.scenario.ScenarioManager" for e in candidate["elements"]))
        compile_document(candidate,INV)

    def test_rejects_bad_times_links_existing_faults_or_missing_traffic(self):
        for changed in (
            {"linkId":"host-a"},
            {"linkId":"missing-cable"},
            {"downAt":"0s"},
            {"downAt":"110s"},
            {"downAt":"39 s"},
            {"restoreAt":"39s"},
            {"restoreAt":"38s"},
            {"restoreAt":"111s"},
            {"downAt":7},
            {"restoreAt":7},
        ):
            with self.subTest(changed=changed),self.assertRaises((ValueError,DocumentError)):
                prepare_link_fault_probe({**self.request(),**changed},INV)
        prior=self.request()
        prior["document"]["facts"].append({
            "id":"another-fault","kind":"network.fault.link-down","kindVersion":2,
            "ownerId":"access-cable","data":{"at":"10s"},"references":[]})
        with self.assertRaisesRegex(DocumentError,"existing link faults"):
            prepare_link_fault_probe(prior,INV)
        without_traffic=self.request()
        without_traffic["document"]["facts"]=[
            f for f in without_traffic["document"]["facts"]
            if not f["kind"].startswith("network.traffic.")]
        with self.assertRaisesRegex(DocumentError,"engine-bound source traffic"):
            prepare_link_fault_probe(without_traffic,INV)


if __name__=="__main__":
    unittest.main()
