"""Exercise TFTP replay with independently constructed Ethernet frames."""
import hashlib
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.pcap_tftp import verify_tftp_capture
from tools.typed_v3_tftp_fixture import CLIENT_IP, SERVER_IP, FILE_NAME, tftp_document


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return ~total & 65535


def frame(server, sport, dport, data):
    client_mac, server_mac = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    sm, dm = (server_mac, client_mac) if server else (client_mac, server_mac)
    si, di = (SERVER_IP, CLIENT_IP) if server else (CLIENT_IP, SERVER_IP)
    udp = struct.pack("!HHHH", sport, dport, len(data) + 8, 0) + data
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0x4000, 64, 17, 0,
                     ipaddress.IPv4Address(si).packed, ipaddress.IPv4Address(di).packed)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    raw = dm + sm + b"\x08\x00" + ip + udp
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)


def capture(mode, corrupt=False):
    doc = tftp_document(mode)
    name = doc["facts"][-1]["data"]["fileName"].encode()
    messages = [(False, 49152, 69, b"\0\1" + name + b"\0octet\0")]
    if mode == "missing":
        messages.append((True, 49000, 49152, b"\0\5\0\1Not found\0"))
    else:
        content = doc["facts"][-2]["data"]["fileText"].encode()
        chunks = [content[i:i+512] for i in range(0, len(content), 512)]
        if len(content) % 512 == 0:
            chunks.append(b"")
        for number, chunk in enumerate(chunks, 1):
            block = number.to_bytes(2, "big")
            messages.append((True, 49000, 49152, b"\0\3" + block + chunk))
            messages.append((False, 49152, 49000, b"\0\4" + block))
    if corrupt:
        server, sport, dport, data = messages[-1]
        messages[-1] = (server, sport, dport, data[:-1] + b"\xff")
    raw = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    for index, msg in enumerate(messages):
        packet = frame(*msg)
        raw += struct.pack("<IIII", index, 0, len(packet), len(packet)) + packet
    return raw


class TftpReplayTests(unittest.TestCase):
    def verify(self, mode, corrupt=False, bad_hash=False):
        doc, raw = tftp_document(mode), capture(mode, corrupt)
        relative = "results/sim-ethernet-0123456789abcdef0123.pcap"
        interface = doc["facts"][-1]["references"][0]["targetId"]
        manifest = {"pcapCaptureRequested": True,
                    "pcapCaptures": [{"sourcePortId": interface, "relativePath": relative}],
                    "rawFilesSha256": {relative: "0" * 64 if bad_hash else hashlib.sha256(raw).hexdigest()}}
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            (root / relative).write_bytes(raw)
            return verify_tftp_capture(root, manifest, doc)

    def test_replays_small_boundary_and_missing(self):
        self.assertEqual(self.verify("small")["datagrams"], 3)
        self.assertEqual(self.verify("multi")["datagrams"], 5)
        self.assertEqual(self.verify("multi")["bytes"], 512)
        self.assertEqual(self.verify("missing")["errorCode"], 1)

    def test_rejects_modified_ack_and_untrusted_capture(self):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.verify("multi", corrupt=True)
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.verify("small", bad_hash=True)


if __name__ == "__main__":
    unittest.main()
