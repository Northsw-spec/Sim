"""Fail-closed, source-bound real INET probe candidate preparation."""
from __future__ import annotations
import copy
import unittest
from pathlib import Path
import json
from sim.icmp_probes import prepare_icmp_probe
from sim.verified_isolated_probe import match_probe_bindings, validate_probe_source_binding
from sim.domain import DocumentError
from tools.legacy_ui_100_fixture import hundred_host_document

ROOT=Path(__file__).resolve().parents[1]
INV=json.loads((ROOT/"capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def request():
    return {"document":hundred_host_document(),
            "sourceInterfaceId":"host-000-ethg-000", "sourceIPv4":"10.77.0.1",
            "destinationIPv4":"10.77.0.100", "requestTtl":8,"replyTtl":64,
            "acknowledgeUnboundTtl":True}


class IcmpProbeApiTests(unittest.TestCase):
    def test_isolated_probe_keeps_source_unchanged_and_disclaims_hops_and_ttl(self):
        payload=request()
        original=copy.deepcopy(payload["document"])
        candidate,meta=prepare_icmp_probe(payload,INV)
        self.assertEqual(payload["document"],original)
        self.assertEqual(meta["sourceDocumentId"],original["id"])
        self.assertEqual(meta["sourceRevision"],original["revision"])
        self.assertFalse(meta["ttlApplied"])
        self.assertFalse(meta["packetPathObservable"])
        self.assertEqual(meta["probeSourceInterfaceId"],"host-000-ethg-000")
        self.assertEqual(meta["probeDestinationIPv4"],"10.77.0.100")
        traffic=[f for f in candidate["facts"] if f["kind"].startswith("network.traffic.")]
        self.assertEqual(len(traffic),1)
        self.assertEqual((traffic[0]["kind"],traffic[0]["kindVersion"]),
                         ("network.traffic.icmp",2))
        self.assertEqual(traffic[0]["ownerId"],"host-000")
        self.assertEqual(traffic[0]["references"],[
            {"role":"destination","targetId":"host-099"}])
        self.assertEqual(candidate["simulation"]["seed"],original["simulation"]["seed"])
        self.assertEqual(candidate["simulation"]["simTimeLimit"],"2s")
        binding = {
            "kind": "ICMP",
            **{key: meta[key] for key in (
                "sourceDocumentId", "sourceRevision", "sourceDocumentSha256",
                "probeSourceId", "probeSourceInterfaceId", "probeSourceIPv4",
                "probeDestinationIPv4", "excludedExistingTrafficFacts", "ttlApplied",
                "packetPathObservable", "claim")},
            "kernelEventlogRequested": True, "pcapCaptureRequested": False,
        }
        validate_probe_source_binding(original, candidate, INV, binding)
        for field, altered in (
            ("excludedExistingTrafficFacts", meta["excludedExistingTrafficFacts"] + 1),
            ("ttlApplied", not meta["ttlApplied"]),
            ("packetPathObservable", not meta["packetPathObservable"]),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "receipt differs"):
                validate_probe_source_binding(
                    original, candidate, INV, {**binding, field: altered})
        with self.assertRaisesRegex(ValueError, "receipt differs"):
            validate_probe_source_binding(
                original, candidate, INV, {**binding, "ttlApplied": int(meta["ttlApplied"])})
        missing = {key: value for key, value in binding.items() if key != "ttlApplied"}
        with self.assertRaisesRegex(ValueError, "missing or unknown fields"):
            validate_probe_source_binding(original, candidate, INV, missing)
        with self.assertRaisesRegex(ValueError, "missing or unknown fields"):
            validate_probe_source_binding(
                original, candidate, INV, {**binding, "recoveryVerified": True})
        self.assertEqual(match_probe_bindings(binding, binding), binding)
        with self.assertRaisesRegex(ValueError, "differs from independent evidence"):
            match_probe_bindings(binding, {**binding, "ttlApplied": int(binding["ttlApplied"])})
        with self.assertRaisesRegex(ValueError, "differs from independent evidence"):
            match_probe_bindings(binding, {**binding, "sourceDocumentSha256": "0" * 64})
        tampered_binding = {**binding, "sourceDocumentSha256": "0" * 64}
        with self.assertRaisesRegex(ValueError, "source archive"):
            validate_probe_source_binding(original, candidate, INV, tampered_binding)
        tampered_candidate = copy.deepcopy(candidate)
        tampered_candidate["simulation"]["seed"] += 1
        with self.assertRaisesRegex(ValueError, "cannot be reproduced"):
            validate_probe_source_binding(original, tampered_candidate, INV, binding)

    def test_fails_closed_for_wrong_port_ip_destination_or_ttl(self):
        for changed in (
            {"acknowledgeUnboundTtl":False},
            {"requestTtl":True},
            {"requestTtl":0},
            {"replyTtl":256},
            {"sourceInterfaceId":"switch-a-ethg-000"},
            {"sourceIPv4":"10.77.0.5"},
            {"destinationIPv4":"10.77.0.254"},
            {"destinationIPv4":"10.77.0.1"},
        ):
            with self.subTest(changed=changed), self.assertRaises((ValueError,DocumentError)):
                prepare_icmp_probe({**request(),**changed},INV)

    def test_rejects_multihomed_and_duplicate_destination(self):
        request_data=request()
        doc=request_data["document"]
        doc["facts"].append({"id":"extra-host-address","kind":"network.ipv4.address",
            "kindVersion":1,"ownerId":"host-000-ethg-000",
            "data":{"address":"10.77.0.250","prefixLength":24},"references":[]})
        with self.assertRaisesRegex(DocumentError,"exactly one"):
            prepare_icmp_probe(request_data,INV)
        second=request()
        second["document"]["facts"].append({
            "id":"duplicate-target-ip","kind":"network.ipv4.address",
            "kindVersion":1,"ownerId":"host-098-ethg-000",
            "data":{"address":"10.77.0.100","prefixLength":24},"references":[]})
        with self.assertRaisesRegex(DocumentError,"exactly one"):
            prepare_icmp_probe(second,INV)


if __name__=="__main__":
    unittest.main()
