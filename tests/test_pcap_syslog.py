"""Independent syslog replay rejects modified payloads and capture hashes."""
import hashlib
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.pcap_syslog import verify_syslog_capture
from tools.typed_v3_syslog_fixture import COLLECTOR_IP, SENDER_IP, syslog_document


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def frame(payload):
    udp = struct.pack("!HHHH", 1025, 514, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     ipaddress.IPv4Address(SENDER_IP).packed, ipaddress.IPv4Address(COLLECTOR_IP).packed)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    raw = bytes.fromhex("0200000000020200000000010800") + ip + udp
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)


def capture(corrupt=False):
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for index in (1, 2):
        payload = f"<133>1 - {SENDER_IP} Sim - event{index} - Link established".encode()
        if corrupt and index == 2:
            payload = payload.replace(b"<133>", b"<134>")
        packet = frame(payload)
        raw += struct.pack("<IIII", index + 1, 0, len(packet), len(packet)) + packet
    return raw


class SyslogReplayTests(unittest.TestCase):
    def verify(self, mode, corrupt=False, bad_hash=False):
        doc, raw = syslog_document(mode), capture(corrupt)
        relative = "results/sim-ethernet-0123456789abcdef0123.pcap"
        cp = doc["facts"][-1]["references"][0]["targetId"]
        manifest = {"pcapCaptureRequested": True,
                    "pcapCaptures": [{"sourcePortId": cp, "relativePath": relative}],
                    "rawFilesSha256": {relative: "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest()}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            (root / relative).write_bytes(raw)
            return verify_syslog_capture(root, manifest, doc)

    def test_same_wire_messages_with_different_collector_thresholds(self):
        self.assertTrue(all(x["accepted"] for x in self.verify("accepted")["observations"]))
        self.assertFalse(any(x["accepted"] for x in self.verify("filtered")["observations"]))

    def test_rejects_modified_priority_and_hash(self):
        with self.assertRaisesRegex(ValueError, "datagram differs"):
            self.verify("accepted", corrupt=True)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.verify("accepted", bad_hash=True)


if __name__ == "__main__":
    unittest.main()
