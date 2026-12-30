"""Focused source contracts and native-capture replay for the IGMPv2 profile."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.inet_igmp_binding import BINDING_ID, IGMP, KINDS, PATHS
from sim.binding_registry import GRAPH_BINDINGS
from sim.pcap_igmp import inspect_igmpv2_capture, verify_igmp_capture
from tools.typed_v3_igmp_fixture import GROUP, HOST_IP, ROUTER_IP, igmp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    total = sum(v[0] for v in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(typ, source, destination, group, response=0):
    import ipaddress
    ip = lambda value: ipaddress.IPv4Address(value).packed
    igmp = struct.pack("!BBH4s", typ, response, 0, ip(group))
    igmp = igmp[:2] + struct.pack("!H", checksum(igmp)) + igmp[4:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28, 1, 0, 1, 2, 0,
                         ip(source), ip(destination))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    packet = bytes.fromhex("01005e0000010200000000010800") + header + igmp
    return packet + struct.pack("<I", zlib.crc32(packet) & 0xffffffff)


def pcap(records):
    raw = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for sec, packet in records:
        raw += struct.pack("<IIII", sec, 0, len(packet), len(packet)) + packet
    return raw


class IgmpBindingTests(unittest.TestCase):
    def test_native_projection_and_source_ownership(self):
        binding, = (b for b in GRAPH_BINDINGS if b.id == BINDING_ID)
        self.assertEqual(binding.kinds, KINDS)
        self.assertEqual(binding.setting_claims, PATHS)
        for member in (True, False):
            with self.subTest(member=member):
                doc = igmp_document(member=member)
                original = copy.deepcopy(doc)
                result = compile_document(doc, INVENTORY)
                self.assertEqual(doc, original)
                self.assertIn(IGMP, result.ini_source)
                self.assertIn(".multicastForwarding = true", result.ini_source)
                self.assertIn(".ipv4.igmp.queryInterval = 4s", result.ini_source)
                self.assertIn(".ipv4.igmp.queryResponseInterval = 1s", result.ini_source)
                self.assertEqual("multicast-group" in result.ini_source, member)
                if member:
                    self.assertIn(GROUP, result.ini_source)
                    self.assertIn(".multicastForwarding = false", result.ini_source)
                    self.assertIn("eth0", result.ini_source)

    def test_rejects_bad_or_competing_source(self):
        def fact(doc, kind):
            return next(f for f in doc["facts"] if f["kind"] == kind)

        querier = "network.ipv4.igmp-querier"
        member = "network.ipv4.igmp-membership"
        mutations = [
            lambda d: fact(d, querier)["data"].update(responseSeconds=4),
            lambda d: fact(d, querier)["data"].update(robustness=True),
            lambda d: fact(d, querier).update(ownerId="host"),
            lambda d: fact(d, member)["data"].update(group="192.0.2.1"),
            lambda d: fact(d, member)["data"].update(group="224.0.0.1"),
            lambda d: fact(d, member).update(ownerId="if-router-eth0"),
            lambda d: d["facts"].append({**copy.deepcopy(fact(d, member)), "id": "duplicate"}),
            lambda d: d["facts"].append({**copy.deepcopy(fact(d, querier)), "id": "duplicate"}),
            lambda d: d["facts"].remove(next(f for f in d["facts"] if f["id"] == "ip-host-eth0")),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "module", "moduleId": "router", "path": "multicastForwarding", "value": False}),
            lambda d: d["inetOverrides"]["settings"].append(
                {"scope": "pattern", "pattern": "**", "path": "ipv4.igmp.enabled", "value": False}),
        ]
        for mutate in mutations:
            doc = igmp_document(member=True)
            mutate(doc)
            with self.subTest(mutation=mutate), self.assertRaises(DocumentError):
                compile_document(doc, INVENTORY)

    def test_rejects_pinned_source_drift(self):
        inventory = copy.deepcopy(INVENTORY)
        next(d for d in inventory["declarations"] if d["type"] == IGMP)["sourceSha256"] = "0" * 64
        with self.assertRaises(DocumentError):
            compile_document(igmp_document(member=True), inventory)


class IgmpCaptureTests(unittest.TestCase):
    def test_hash_bound_positive_and_negative_controls(self):
        query = frame(0x11, ROUTER_IP, "224.0.0.1", "0.0.0.0", 10)
        report = frame(0x16, HOST_IP, GROUP, GROUP)
        for member in (True, False):
            records = [(1, query), (5, query)]
            if member:
                records.append((6, report))
            raw = pcap(records)
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                relative = "results/sim-ethernet-" + "a" * 20 + ".pcap"
                (root / "results").mkdir()
                (root / relative).write_bytes(raw)
                manifest = {"pcapCaptureRequested": True,
                            "pcapCaptures": [{"sourcePortId": "if-host-eth0", "relativePath": relative}],
                            "rawFilesSha256": {relative: hashlib.sha256(raw).hexdigest()}}
                observed = verify_igmp_capture(root, manifest, igmp_document(member=member))
                self.assertEqual(observed["membershipConfigured"], member)
                self.assertEqual(len(observed["reports"]), int(member))
                with self.assertRaises(ValueError):
                    verify_igmp_capture(root, manifest, igmp_document(member=not member))
                (root / relative).write_bytes(raw + b"x")
                with self.assertRaises(ValueError):
                    verify_igmp_capture(root, manifest, igmp_document(member=member))

    def test_invalid_fcs_checksum_and_interval_are_rejected(self):
        query = frame(0x11, ROUTER_IP, "224.0.0.1", "0.0.0.0", 10)
        damaged = bytearray(query)
        damaged[-1] ^= 1
        with self.assertRaises(ValueError):
            inspect_igmpv2_capture(pcap([(1, bytes(damaged))]))
        damaged = bytearray(query[:-4])
        damaged[-1] ^= 1
        damaged += struct.pack("<I", zlib.crc32(damaged) & 0xffffffff)
        with self.assertRaises(ValueError):
            inspect_igmpv2_capture(pcap([(1, bytes(damaged))]))
        raw = pcap([(1, query), (4, query)])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            relative = "results/sim-ethernet-" + "a" * 20 + ".pcap"
            (root / "results").mkdir()
            (root / relative).write_bytes(raw)
            manifest = {"pcapCaptureRequested": True,
                        "pcapCaptures": [{"sourcePortId": "if-host-eth0", "relativePath": relative}],
                        "rawFilesSha256": {relative: hashlib.sha256(raw).hexdigest()}}
            with self.assertRaises(ValueError):
                verify_igmp_capture(root, manifest, igmp_document(member=False))


if __name__ == "__main__":
    unittest.main()
