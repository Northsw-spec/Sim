"""Adversarial static contracts only: pinned real INET proof runs separately."""
from __future__ import annotations

import json
import unittest

from sim.verified_wifi_mac_boundary import verify_wifi_mac_boundary

ROOT = "SimNetwork_macproof"
MAC_AP = ROOT + ".accessPoint.wlan[0].mac"
MAC_STA = ROOT + ".hostA.wlan[0].mac"
MODULES = (MAC_AP, MAC_STA)
SIGNALS = (
    "packetReceivedFromLower",
    "packetSentToUpper",
    "packetDrop",
)


def make_raw(*, wrong_ssid: bool = False) -> tuple[bytes, bytes]:
    received = 5
    upstream = 0 if wrong_ssid else 4
    scalars = ["version 3\n"]
    vectors = ["version 3\n"]
    ids = 40
    for module in MODULES:
        for signal in SIGNALS:
            n = received if signal == "packetReceivedFromLower" else (
                upstream if signal == "packetSentToUpper" and module == MAC_AP
                else 0
            )
            scalars.append(f"scalar {module} {signal}:count {n}\n")
            vectors.append(
                f"vector {ids} {module} {signal}:vector(packetBytes) ETV\n"
            )
            for i in range(n):
                time = f"5.{i}" if signal == "packetSentToUpper" else f"0.{i+1}"
                vectors.append(f"{ids} {100+i} {time} {110+i}\n")
            ids += 1
    scalars.append(f"scalar {ROOT}.hostA.app[0] packetSent:count 4\n")
    scalars.append(f"scalar {ROOT}.hostB.app[0] packetReceived:count {upstream}\n")
    return "".join(scalars).encode(), "".join(vectors).encode()


def inspect(raw_sca: bytes, raw_vec: bytes, *, wrong_ssid: bool = False) -> dict:
    return verify_wifi_mac_boundary(
        raw_sca, raw_vec,
        network_instance=ROOT,
        station_name="hostA",
        access_point_name="accessPoint",
        wired_host_name="hostB",
        wrong_ssid=wrong_ssid,
    )


class NativeMacBoundaryTests(unittest.TestCase):
    def test_exact_native_upper_mac_crossing_and_negative_control(self):
        for mismatch in (False, True):
            with self.subTest(wrong_ssid=mismatch):
                sca, vec = make_raw(wrong_ssid=mismatch)
                proof = inspect(sca, vec, wrong_ssid=mismatch)
                self.assertEqual(json.loads(json.dumps(proof)), proof)
                self.assertEqual(proof["claim"],
                                 "NATIVE_INET_WIFI_MAC_UPPER_BOUNDARY_VECTOR_AND_SCALAR_ONLY")
                self.assertEqual(proof["ssidMismatch"], mismatch)
                self.assertEqual(proof["macCounts"]["station"]["receivedFromLower"], 5)
                self.assertEqual(proof["macCounts"]["accessPoint"]["receivedFromLower"], 5)
                self.assertEqual(proof["macCounts"]["accessPoint"]["sentToUpper"],
                                 0 if mismatch else 4)
                self.assertEqual(proof["wiredSinkUdpPackets"], 0 if mismatch else 4)
                self.assertEqual(len(proof["apForwardToUpperSamples"]),0 if mismatch else 4)
                self.assertEqual(proof["reportedMacDropCount"],
                                 {"accessPoint": 0, "station": 0})
                self.assertFalse(proof["individualFrameAcceptedByMacVerified"])
                self.assertFalse(proof["perFrameRadioToMacIdentityVerified"])
                self.assertFalse(proof["perFrameMacToApplicationIdentityVerified"])
                self.assertFalse(proof["malformedFrameDropBehaviorVerified"])

    def test_tampered_scalars_or_application_claims_fail_closed(self):
        sca, vec = make_raw()
        for candidate in (
            sca.replace(b"packetSentToUpper:count 4", b"packetSentToUpper:count 5"),
            sca.replace(b"packetSentToUpper:count 4", b"packetSentToUpper:count 0"),
            sca.replace(b"packetDrop:count 0", b"packetDrop:count 1"),
            sca.replace(b"packetReceivedFromLower:count 5",
                        b"packetReceivedFromLower:count 0"),
            sca.replace(b"packetSent:count 4", b"packetSent:count 1"),
            sca.replace(b"packetReceived:count 4", b"packetReceived:count 0"),
            sca.replace(b"packetReceived:count 4", b"packetReceived:count 5"),
            sca + f"scalar {MAC_AP} packetDrop:count 0\n".encode(),
            sca.replace(b"packetSentToUpper:count 4",b"packetSentToUpper:count NaN"),
            sca.replace(b"packetDrop:count 0\n",b"",1),
        ):
            with self.subTest(candidate=candidate[-80:]):
                with self.assertRaises(ValueError):
                    inspect(candidate,vec)

    def test_original_vector_samples_must_match_exact_scalars(self):
        sca,vec=make_raw()
        for candidate in (
            vec.replace(b"40 100 0.1 110\n",b""),
            vec.replace(b"40 100 0.1 110",b"40 100 NaN 110"),
            vec.replace(b"40 100 0.1 110",b"40 100 -0.1 110"),
            vec.replace(b"40 100 0.1 110",b"40 100 0.1 0"),
            vec.replace(b"40 100 0.1 110",b"40 100 0.1 1.5"),
            vec.replace(b"40 100 0.1 110",b"40 100 0.1 110 0"),
            vec.replace(b"40 100 0.1 110\n",b"40 100 0.1 110\n40 100 0.1 110\n"),
            vec.replace(b"40 101 0.2 111",b"40 100 0.2 111"),
            vec.replace(b"40 101 0.2 111",b"40 101 0.05 111"),
            vec.replace(b"vector 40 ",b"vector 42 ",1),
            vec.replace(b"packetSentToUpper:vector(packetBytes)",
                        b"packetFakeSentToUpper:vector(packetBytes)",1),
            vec.replace(b"packetSentToUpper:vector(packetBytes) ETV",
                        b"packetSentToUpper:vector(packetBytes) TV",1),
            vec + f"vector 40 {MAC_AP} packetReceivedFromLower:vector(packetBytes) ETV\n".encode(),
            vec.replace(b"41 100 5.0 110",b"41 100 4.0 110"),
            vec.replace(b"41 100 5.0 110",b"41 100 14.0 110"),
            b"\xff" + vec,
        ):
            with self.subTest(candidate=candidate[-90:]):
                with self.assertRaises(ValueError):
                    inspect(sca,candidate)

    def test_negative_ssid_cannot_fabricate_accepted_mac_upper_packet(self):
        sca,vec=make_raw(wrong_ssid=True)
        for candidate in (
            sca.replace(b"packetReceived:count 0",b"packetReceived:count 4"),
            sca.replace(b"packetDrop:count 0",b"packetDrop:count 1"),
            sca.replace(b"packetSentToUpper:count 0",
                        b"packetSentToUpper:count 1",1),
        ):
            with self.subTest(candidate=candidate[-100:]):
                with self.assertRaises(ValueError):
                    inspect(candidate,vec,wrong_ssid=True)
        with self.assertRaises(ValueError):
            inspect(sca,vec,wrong_ssid=False)

    def test_refuse_wrong_source_module_ambiguous_names_and_unbounded_input(self):
        sca,vec=make_raw()
        for kwargs in (
            {"station_name": "accessPoint"}, {"station_name": "fakeStation"},
            {"wrong_ssid": "false"}, {"network_instance": "FakeNetwork"},
        ):
            parameters={
                "network_instance":ROOT,"station_name":"hostA",
                "access_point_name":"accessPoint","wired_host_name":"hostB",
                "wrong_ssid":False,
            }
            parameters.update(kwargs)
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                verify_wifi_mac_boundary(sca,vec,**parameters)
        with self.assertRaises(ValueError):
            inspect(sca,b"x"*(16*1024*1024+1))


if __name__=="__main__":
    unittest.main()
