"""Bounded UDP multicast source contracts and native PIM replay guards."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_udp_multicast_binding import source_udp_multicast_apps
from sim.verified_pim_forwarding import _join_prune, verify_pim_forwarding
from tools.typed_v3_pim_forwarding_fixture import CASE_IDS, forwarding_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


class UdpMulticastBindingTests(unittest.TestCase):
    def test_routed_and_control_documents_compile_without_mutation(self):
        for identity in CASE_IDS:
            with self.subTest(identity=identity):
                doc = forwarding_document(identity)
                original = copy.deepcopy(doc)
                generated = compile_document(doc, INVENTORY, record_pcap=True)
                self.assertEqual(doc, original)
                self.assertEqual(len(generated.pcap_captures), 6)
                self.assertRegex(generated.ini_source, r'\*\.m_[0-9a-f]+\.app\[0\]\.typename = "UdpBasicApp"')
                self.assertRegex(generated.ini_source, r'\*\.m_[0-9a-f]+\.app\[0\]\.typename = "UdpSink"')
                self.assertIn('.app[0].multicastInterface = "eth0"', generated.ini_source)
                self.assertIn('.app[0].timeToLive = 16', generated.ini_source)
                self.assertIn('.app[0].localPort = 5000', generated.ini_source)
                self.assertIn("multicast-group", generated.ini_source)
                self.assertEqual(source_udp_multicast_apps(doc)["source"][0]["destAddresses"],
                                 "239.1.2.3")

    def test_invalid_multicast_facts_fail_closed(self):
        def fact(doc, kind):
            return next(f for f in doc["facts"] if f["kind"] == kind)

        source, sink = "network.traffic.udp-multicast", "network.service.udp-multicast"
        member = "network.ipv4.igmp-membership"
        mutations = (
            lambda d: fact(d, source)["data"].update(destinationAddress="192.0.2.1"),
            lambda d: fact(d, source)["data"].update(destinationAddress="224.0.0.1"),
            lambda d: fact(d, source)["data"].update(destinationPort=5001),
            lambda d: fact(d, source)["data"].update(timeToLive=1),
            lambda d: fact(d, source)["data"].update(messageBytes=1201),
            lambda d: fact(d, source)["data"].update(stopTime="21s"),
            lambda d: fact(d, source)["data"].update(sendInterval="0s"),
            lambda d: fact(d, sink)["references"][0].update(targetId="source-eth"),
            lambda d: d["facts"].remove(fact(d, member)),
            lambda d: d["facts"].append({**copy.deepcopy(fact(d, member)), "id": "duplicate-member"}),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "source", "path": "app[0].destPort", "value": 5001}),
        )
        for mutate in mutations:
            doc = forwarding_document(CASE_IDS[0])
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INVENTORY)

    def test_join_prune_rejects_truncation_and_invalid_masks(self):
        # IPv4 (*,G) Join with S/W/R flags, as encoded by the bounded native profile.
        message = (bytes.fromhex("2300000001000a4d02010001003c")
                   + bytes.fromhex("01000020ef01020300010000")
                   + bytes.fromhex("010007200a4d0201"))
        decoded = _join_prune(message)
        self.assertEqual(decoded["upstream"], "10.77.2.1")
        self.assertEqual(decoded["groups"][0]["joined"],
                         [{"address": "10.77.2.1", "flags": 7}])
        for malformed in (message[:-1], message + b"\0",
                          message[:17] + b"\x18" + message[18:]):
            with self.subTest(malformed=malformed), self.assertRaises(ValueError):
                _join_prune(malformed)

    def test_replay_rejects_tampered_capture_before_parsing(self):
        doc = forwarding_document(CASE_IDS[0])
        ports = ("source-eth", "r1-source", "r1-transit", "r2-transit",
                 "r2-receiver", "receiver-eth")
        captures = [{"sourcePortId": port, "relativePath":
                     "results/sim-ethernet-" + format(i, "020x") + ".pcap"}
                    for i, port in enumerate(ports)]
        manifest = {"pcapCaptureRequested": True, "pcapCaptures": captures,
                    "rawFilesSha256": {c["relativePath"]: "0" * 64 for c in captures}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / captures[0]["relativePath"]
            path.parent.mkdir()
            path.write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "original hash"):
                verify_pim_forwarding(root, manifest, doc)


if __name__ == "__main__":
    unittest.main()
