"""Adversarial native ARP source-contract tests; real engine validated separately."""
from __future__ import annotations

import json
import unittest

from sim.verified_wifi_arp_wire import verify_wifi_real_arp
from tools.typed_v3_infrastructure_fixture import (
    infrastructure_native_arp_document, infrastructure_native_arp_expectations,
)

ROOT = "SimNetwork_realwifiarp"
STATION = ROOT + ".hostA.ipv4.arp"
SINK = ROOT + ".hostB.ipv4.arp"


def raw_arp(*, negative: bool = False) -> tuple[bytes, bytes]:
    scalars = ["version 3\n"]
    vectors = ["version 3\n"]
    for owner, module in (("station", STATION), ("wiredSink", SINK)):
        scalars.append(f'par {module} typename "\\"inet.networklayer.arp.ipv4.Arp\\""\n')
        initiated, completed, requests, replies = (
            (0, 0, 0, 0) if negative and owner == "station" else
            (1, 1, 1, 0) if owner == "station" else
            (0, 0, 0, 0) if negative else (0, 0, 0, 1)
        )
        for name,value in (
            ("arpResolutionInitiated", initiated),
            ("arpResolutionCompleted", completed),
            ("arpResolutionFailed", 0),
            ("arpRequestSent", requests),
            ("arpReplySent", replies),
        ):
            scalars.append(f"scalar {module} {name}:count {value}\n")
        for code,name,n in ((11 if owner=="station" else 21,"arpRequestSent",requests),
                            (12 if owner=="station" else 22,"arpReplySent",replies)):
            vectors.append(f"vector {code} {module} {name}:vector(packetBytes) ETV\n")
            for idx in range(n):
                vectors.append(f"{code} {100+idx} 5.{idx+1} 28\n")
    return "".join(scalars).encode(), "".join(vectors).encode()


def inspect(sca: bytes, vec: bytes, negative: bool = False) -> dict:
    return verify_wifi_real_arp(
        sca, vec, network_instance=ROOT,
        station_name="hostA", wired_host_name="hostB", wrong_ssid=negative)


class NativeWifiArpTests(unittest.TestCase):
    def test_source_controls_only_swap_in_local_arp_not_global_or_topology(self):
        positive=infrastructure_native_arp_document(ssid_mismatch=False)
        negative=infrastructure_native_arp_document(ssid_mismatch=True)
        self.assertEqual(positive["elements"], negative["elements"])
        self.assertEqual(positive["relations"], negative["relations"])
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(len(positive["relations"]),1)
        for document in (positive,negative):
            arp = [s for s in document["inetOverrides"]["settings"]
                   if s["path"] == "arp.typename"]
            self.assertEqual(len(arp),1)
            self.assertEqual(arp[0]["value"],"Arp")
            self.assertNotIn("GlobalArp",json.dumps(document))
            rubric=infrastructure_native_arp_expectations(
                ssid_mismatch=(document is negative))["assertions"]
            self.assertEqual(len(rubric),7)
            self.assertEqual(rubric[5]["scalar"],"arpRequestSent:count")
            self.assertEqual(rubric[5]["operator"],
                             "=" if document is negative else ">=")
            self.assertEqual(rubric[5]["value"],0 if document is negative else 1)

    def test_actual_arp_type_and_exact_native_vectors_required(self):
        for negative in (False,True):
            with self.subTest(negative=negative):
                sca,vec=raw_arp(negative=negative)
                evidence=inspect(sca,vec,negative)
                self.assertEqual(json.loads(json.dumps(evidence)),evidence)
                self.assertEqual(evidence["stationRequestCount"],
                                 0 if negative else 1)
                self.assertEqual(evidence["wiredHostReplyCount"],0 if negative else 1)
                self.assertEqual(evidence["globalArpUsed"],False)
                self.assertFalse(evidence["arpRequestReplyCausallyPaired"])
                self.assertFalse(evidence["radioMacFrameIdentityVerified"])

    def test_wrong_arp_type_missing_vector_duplicate_counter_and_early_reply_fail(self):
        sca,vec=raw_arp()
        for candidate in (
            sca.replace(b"inet.networklayer.arp.ipv4.Arp",
                        b"inet.networklayer.arp.ipv4.GlobalArp",1),
            sca.replace(b"arpReplySent:count 1", b"arpReplySent:count 0"),
            sca.replace(b"arpRequestSent:count 1",b"arpRequestSent:count 0",1),
            sca + f"scalar {STATION} arpRequestSent:count 1\n".encode(),
            sca.replace(b"arpResolutionCompleted:count 1",
                        b"arpResolutionCompleted:count -1"),
        ):
            with self.subTest(candidate=candidate[-80:]),self.assertRaises(ValueError):
                inspect(candidate,vec)
        for candidate in (
            vec.replace(b"11 100 5.1 28",b"11 100 5.1 29"),
            vec.replace(b"11 100 5.1 28",b"11 100 5.1 28\n11 100 5.2 28"),
            vec.replace(b"11 100 5.1 28",b"11 100 4.1 28"),
            vec.replace(b"11 100 5.1 28",b"11 100 NaN 28"),
            vec.replace(b"22 100 5.1 28",b"22 100 0.1 28"),
            vec.replace(b"vector 11 ",b"vector 12 ",1),
            vec.replace(b"vector 11 ",b"vector 11z ",1),
            vec.replace(b" ETV",b" TV",1),
            vec.replace(b"hostA.ipv4.arp",b"wrongHost.ipv4.arp",1),
            vec + f"vector 11 {STATION} arpRequestSent:vector(packetBytes) ETV\n".encode(),
        ):
            with self.subTest(candidate=candidate[-80:]),self.assertRaises(ValueError):
                inspect(sca,candidate)

    def test_negative_control_cannot_contain_real_remote_arp_reply(self):
        sca,vec=raw_arp(negative=True)
        with self.assertRaises(ValueError):
            inspect(sca,vec,False)
        with self.assertRaises(ValueError):
            inspect(sca.replace(b"arpReplySent:count 0",b"arpReplySent:count 1"),
                    vec,True)
        with self.assertRaises(ValueError):
            inspect(sca.replace(b"arpResolutionInitiated:count 0",
                                b"arpResolutionInitiated:count 1",1),vec,True)
        with self.assertRaises(ValueError):
            inspect(sca.replace(b"arpRequestSent:count 0",
                                b"arpRequestSent:count 1",1),vec,True)
        with self.assertRaises(ValueError):
            inspect(sca,b"\xff"+vec,True)


if __name__=="__main__":
    unittest.main()
