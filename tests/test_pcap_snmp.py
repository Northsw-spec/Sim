"""Exercise independent SNMP BER decoding and capture integrity checks."""
import hashlib
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.inet_snmp_binding import SYS_NAME, UNKNOWN_OBJECT
from sim.pcap_snmp import _decode, verify_snmp_capture
from tools.typed_v3_snmp_fixture import AGENT_IP, MANAGER_IP, snmp_document


def tlv(tag, data):
    return bytes((tag, len(data))) + data


def message(identifier, reply, known):
    oid = bytes((43, 6, 1, 2, 1, 1, 5 if known else 99, 0))
    value = tlv(5, b"") if not reply else tlv(4, b"router-01") if known else tlv(0x80, b"")
    binding = tlv(0x30, tlv(6, oid) + value)
    pdu = tlv(2, bytes((identifier,))) + tlv(2, b"\0") * 2 + tlv(0x30, binding)
    return tlv(0x30, tlv(2, b"\1") + tlv(4, b"public") + tlv(0xa2 if reply else 0xa0, pdu))


def frame(reply, payload):
    src, dst = (AGENT_IP, MANAGER_IP) if reply else (MANAGER_IP, AGENT_IP)
    sm, dm = (b"\x02\0\0\0\0\2", b"\x02\0\0\0\0\1") if reply else (b"\x02\0\0\0\0\1", b"\x02\0\0\0\0\2")
    sport, dport = (161, 1025) if reply else (1025, 161)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    total = sum(int.from_bytes(ip[i:i+2], "big") for i in range(0, 20, 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    ip = ip[:10] + struct.pack("!H", ~total & 65535) + ip[12:]
    raw = dm + sm + b"\x08\x00" + ip + udp
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)


def capture(known, corrupt=False):
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for identifier in (1, 2):
        for reply in (False, True):
            payload = message(identifier + int(corrupt and reply), reply, known)
            packet = frame(reply, payload)
            raw += struct.pack("<IIII", identifier + 1, 0, len(packet), len(packet)) + packet
    return raw


class SnmpReplayTests(unittest.TestCase):
    def verify(self, mode, corrupt=False, bad_hash=False):
        doc, raw = snmp_document(mode), capture(mode == "known", corrupt)
        relative = "results/sim-ethernet-0123456789abcdef0123.pcap"
        port = doc["facts"][-1]["references"][0]["targetId"]
        manifest = {"pcapCaptureRequested": True, "pcapCaptures": [{"sourcePortId": port, "relativePath": relative}],
                    "rawFilesSha256": {relative: "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest()}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            (root / relative).write_bytes(raw)
            return verify_snmp_capture(root, manifest, doc)

    def test_known_and_unknown(self):
        self.assertFalse(self.verify("known")["exchanges"][0]["noSuchObject"])
        self.assertTrue(self.verify("unknown")["exchanges"][0]["noSuchObject"])

    def test_rejects_tampering(self):
        with self.assertRaisesRegex(ValueError, "identifier"):
            self.verify("known", corrupt=True)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.verify("known", bad_hash=True)
        with self.assertRaises(ValueError):
            _decode(message(1, True, True) + b"\0", True, SYS_NAME, "router-01")
        with self.assertRaises(ValueError):
            _decode(message(1, True, False), True, SYS_NAME, "router-01")


if __name__ == "__main__":
    unittest.main()
