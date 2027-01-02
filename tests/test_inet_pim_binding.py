from __future__ import annotations

import copy
import hashlib
import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.pcap_pim import inspect_pimv2_capture, verify_pim_captures
from tools.typed_v3_pim_fixture import pim_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def _checksum(raw: bytes) -> int:
    if len(raw) % 2:
        raw += b"\x00"
    total = sum(int.from_bytes(raw[index:index + 2], "big")
                for index in range(0, len(raw), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _native_pim_pcap(*, valid_pim_checksum: bool = True) -> bytes:
    pim = bytearray(b"\x20\x00\x00\x00"
                    + struct.pack("!HHH", 1, 2, 105)
                    + struct.pack("!HHI", 20, 4, 0x12345678))
    if valid_pim_checksum:
        pim[2:4] = _checksum(bytes(pim)).to_bytes(2, "big")
    ip = bytearray(struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(pim), 7, 0, 1, 103, 0,
        bytes((192, 168, 60, 1)), bytes((224, 0, 0, 13)),
    ))
    ip[10:12] = _checksum(bytes(ip)).to_bytes(2, "big")
    ethernet = (bytes.fromhex("01005e00000d0200000000010800")
                + bytes(ip) + bytes(pim))
    ethernet += (zlib.crc32(ethernet) & 0xFFFFFFFF).to_bytes(4, "little")
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    return header + struct.pack("<IIII", 10, 250000, len(ethernet), len(ethernet)) + ethernet


class InetPimBindingTests(unittest.TestCase):
    def test_pim_dm_and_sm_compile_to_pinned_multicast_router_settings_and_capture_ports(self):
        for mode in ("dm", "sm"):
            with self.subTest(mode=mode):
                generated = compile_document(
                    pim_document(mode=mode, enabled_pair=True), INVENTORY, record_pcap=True,
                )
                self.assertIn("RA: MulticastRouter", generated.ned_source)
                self.assertIn("RB: MulticastRouter", generated.ned_source)
                self.assertNotIn("*.RA.hasPim =", generated.ini_source)
                self.assertNotIn("*.RA.multicastForwarding =", generated.ini_source)
                self.assertIn('*.RA.pim.addressFamily = "ipv4"', generated.ini_source)
                self.assertIn("*.RA.pim.checksumMode = \"computed\"", generated.ini_source)
                self.assertIn('names=\\\"eth[0]\\\" mode=\\\"' + ("dense" if mode == "dm" else "sparse"),
                              generated.ini_source)
                self.assertEqual(len(generated.pcap_captures), 4)
                self.assertNotIn("multicastForwarding", generated.ini_source)
                if mode == "sm":
                    self.assertIn('*.RA.pim.pimSM.RP = "192.168.60.1"', generated.ini_source)

    def test_pim_dm_rejects_state_refresh_on_pinned_engine(self):
        document = pim_document(mode="dm", enabled_pair=True)
        fact = next(f for f in document["facts"] if f["kind"] == "network.routing.pim-dm")
        fact["data"]["stateRefresh"] = True
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_PIM_STATE_REFRESH"):
            compile_document(document, INVENTORY)

    def test_pim_rejects_bad_rp_and_raw_duplicate_authority(self):
        bad_rp = pim_document(mode="sm", enabled_pair=True)
        next(f for f in bad_rp["facts"] if f["kind"] == "network.routing.pim-sm")["data"]["rpAddress"] = "192.168.60.254"
        with self.assertRaises(DocumentError):
            compile_document(bad_rp, INVENTORY)

        raw = pim_document(mode="dm", enabled_pair=True)
        router = next(e for e in raw["elements"] if e["id"] == "router-a")
        router["properties"]["binding"]["parameters"]["hasPim"] = False
        with self.assertRaises(DocumentError):
            compile_document(raw, INVENTORY)

    def test_pim_rejects_plain_router_without_multicast_profile(self):
        document = pim_document(mode="dm", enabled_pair=True)
        router = next(e for e in document["elements"] if e["id"] == "router-a")
        router["properties"]["binding"]["nedType"] = "inet.node.inet.Router"
        with self.assertRaisesRegex(DocumentError, "MulticastRouter"):
            compile_document(document, INVENTORY)

    def test_pim_is_bound_to_the_pinned_inet_source_digest(self):
        inventory = copy.deepcopy(INVENTORY)
        declaration = next(d for d in inventory["declarations"]
                           if d["type"] == "inet.routing.pim.Pim")
        declaration["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "MODEL_SOURCE_DRIFT"):
            compile_document(pim_document(mode="dm", enabled_pair=True), inventory)

    def test_pim_capture_parser_requires_valid_pim_checksum_and_hello_options(self):
        observations = inspect_pimv2_capture(_native_pim_pcap())
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]["source"], "192.168.60.1")
        self.assertEqual(observations[0]["optionTypes"], [1, 20])
        with self.assertRaisesRegex(ValueError, "PIM Hello checksum"):
            inspect_pimv2_capture(_native_pim_pcap(valid_pim_checksum=False))

    def test_pim_capture_replay_checks_original_raw_hash(self):
        raw = _native_pim_pcap()
        relative = "results/sim-ethernet-0123456789abcdefabcd.pcap"
        document = {"facts": [
            {"kind": "network.ipv4.address", "kindVersion": 1,
             "ownerId": "if-router-eth0", "data": {"address": "192.168.60.1"}},
            {"kind": "network.routing.pim-dm", "kindVersion": 1,
             "ownerId": "router", "data": {"stateRefresh": True},
             "references": [{"role": "interface", "targetId": "if-router-eth0"}]},
        ], "elements": []}
        manifest = {"pcapCaptureRequested": True,
                    "pcapCaptures": [{"sourcePortId": "if-router-eth0", "relativePath": relative}],
                    "rawFilesSha256": {relative: hashlib.sha256(raw).hexdigest()}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
            report = verify_pim_captures(Path(directory), manifest, document)
            self.assertEqual(report["claim"], "NATIVE_PIMV2_HELLO_HEADERS_ONLY")
            self.assertEqual(report["observedSourceAddresses"], ["192.168.60.1"])
            path.write_bytes(raw[:-1] + bytes((raw[-1] ^ 1,)))
            with self.assertRaisesRegex(ValueError, "raw hash"):
                verify_pim_captures(Path(directory), manifest, document)


if __name__ == "__main__":
    unittest.main()

