"""NTP replay rejects altered clocks, origins and untrusted capture bytes."""
import hashlib
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.pcap_ntp import EPOCH, SCALE, verify_ntp_capture
from tools.typed_v3_ntp_fixture import CLIENT_IP, SERVER_IP, ntp_document


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def frame(server, payload):
    cm, sm = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    src, dst = (SERVER_IP, CLIENT_IP) if server else (CLIENT_IP, SERVER_IP)
    mac_s, mac_d = (sm, cm) if server else (cm, sm)
    sport, dport = (123, 1025) if server else (1025, 123)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    raw = mac_d + mac_s + b"\x08\x00" + ip + udp
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)


def capture(mode, corrupt=False):
    offset = -400 if mode == "behind" else 250
    records = []
    for seconds in (2, 18):
        t1 = (EPOCH + seconds) * SCALE
        request = bytes([0x23, 0, 4, 0]) + bytes(36) + t1.to_bytes(8, "big")
        records.append((seconds, 0, frame(False, request)))
        if mode != "silent":
            t2 = t1 + offset * SCALE // 1000
            reply = bytearray(48)
            reply[:4] = bytes([0x24, 1, 4, 236])
            reply[12:16] = b"GPS\0"
            for pos, stamp in ((16, t2), (24, t1 + int(corrupt)), (32, t2), (40, t2)):
                reply[pos:pos+8] = stamp.to_bytes(8, "big")
            records.append((seconds, 0, frame(True, bytes(reply))))
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for sec, fraction, packet in records:
        raw += struct.pack("<IIII", sec, fraction, len(packet), len(packet)) + packet
    return raw


class NtpReplayTests(unittest.TestCase):
    def verify(self, mode, corrupt=False, bad_hash=False):
        doc, raw = ntp_document(mode), capture(mode, corrupt)
        relative = "results/sim-ethernet-0123456789abcdef0123.pcap"
        cp = doc["facts"][-1]["references"][0]["targetId"]
        manifest = {"pcapCaptureRequested": True,
                    "pcapCaptures": [{"sourcePortId": cp, "relativePath": relative}],
                    "rawFilesSha256": {relative: "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest()}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            (root / relative).write_bytes(raw)
            return verify_ntp_capture(root, manifest, doc)

    def test_positive_offsets_and_silent_server(self):
        self.assertAlmostEqual(self.verify("ahead")["exchanges"][0]["offsetMs"], 250, places=4)
        self.assertAlmostEqual(self.verify("behind")["exchanges"][0]["offsetMs"], -400, places=4)
        self.assertEqual(self.verify("silent")["replies"], 0)

    def test_rejects_modified_origin_and_hash(self):
        with self.assertRaisesRegex(ValueError, "reply"):
            self.verify("ahead", corrupt=True)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.verify("ahead", bad_hash=True)


if __name__ == "__main__":
    unittest.main()
