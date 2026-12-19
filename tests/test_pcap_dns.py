"""Independent DNS replay tests over native-shaped Ethernet PCAP bytes."""
from __future__ import annotations

import hashlib
import ipaddress
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.pcap_dns import verify_dns_capture
from tools.typed_v3_dns_fixture import RECORD_IP, RECORD_NAME, RECORD_TTL, dns_document


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[pos] << 8) | data[pos + 1]
                for pos in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _dns_question(name: str) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii")
                      for label in name.split(".")) + b"\x00"
    return labels + struct.pack("!HH", 1, 1)


def _dns_message(*, response: bool, positive: bool, name: str) -> bytes:
    transaction = 0x4A31
    question = _dns_question(name)
    if not response:
        return struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0) + question
    rcode = 0 if positive else 3
    answer_count = int(positive)
    message = struct.pack("!HHHHHH", transaction, 0x8500 | rcode,
                          1, answer_count, 0, 0) + question
    if positive:
        message += (b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, RECORD_TTL, 4)
                    + ipaddress.IPv4Address(RECORD_IP).packed)
    return message


def _frame(*, response: bool, dns: bytes, bad_udp_checksum: bool = False,
           client_port: int = 49152) -> bytes:
    client_mac = bytes.fromhex("020000000002")
    server_mac = bytes.fromhex("020000000053")
    source_mac, destination_mac = ((server_mac, client_mac) if response
                                   else (client_mac, server_mac))
    source_ip = ipaddress.IPv4Address("192.0.2.53" if response else "192.0.2.10").packed
    destination_ip = ipaddress.IPv4Address("192.0.2.10" if response else "192.0.2.53").packed
    source_port, destination_port = ((53, client_port) if response else (client_port, 53))
    udp_length = 8 + len(dns)
    udp_checksum = 1 if bad_udp_checksum else 0
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, udp_checksum) + dns
    ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + udp_length,
                            0x1234, 0x4000, 64, 17, 0, source_ip, destination_ip)
    ip_header = (ip_header[:10] + struct.pack("!H", _checksum(ip_header))
                 + ip_header[12:])
    frame = destination_mac + source_mac + b"\x08\x00" + ip_header + udp
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xFFFFFFFF)


def _pcap(*, positive: bool, name: str = RECORD_NAME,
          bad_udp_checksum: bool = False, client_port: int = 49152) -> bytes:
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    messages = (
        (0, _frame(response=False, dns=_dns_message(response=False, positive=positive, name=name),
                   client_port=client_port)),
        (1, _frame(response=True, dns=_dns_message(response=True, positive=positive, name=name),
                    bad_udp_checksum=bad_udp_checksum, client_port=client_port)),
    )
    result = bytearray(header)
    for seconds, frame in messages:
        result.extend(struct.pack("<IIII", seconds, 0, len(frame), len(frame)))
        result.extend(frame)
    return bytes(result)


class PcapDnsTests(unittest.TestCase):
    def _verify(self, *, positive: bool, name: str = RECORD_NAME,
                bad_udp_checksum: bool = False, client_port: int = 49152) -> dict:
        document = dns_document(positive=positive)
        if not positive:
            document["facts"][-1]["data"]["queryName"] = name
        raw = _pcap(positive=positive, name=name, bad_udp_checksum=bad_udp_checksum,
                    client_port=client_port)
        relative = "results/sim-ethernet-0123456789abcdef0123.pcap"
        interface, = (ref["targetId"] for ref in document["facts"][-1]["references"]
                      if ref["role"] == "interface")
        manifest = {
            "pcapCaptureRequested": True,
            "pcapCaptures": [{"sourcePortId": interface, "relativePath": relative}],
            "rawFilesSha256": {relative: hashlib.sha256(raw).hexdigest()},
        }
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / relative
            path.parent.mkdir(parents=True)
            path.write_bytes(raw)
            return verify_dns_capture(root, manifest, document)

    def test_positive_a_answer_is_replayed_from_hash_pinned_raw_capture(self):
        result = self._verify(positive=True)
        self.assertEqual((result["qname"], result["rcode"], result["answerCount"]),
                         (RECORD_NAME, 0, 1))
        self.assertEqual((result["answerAddress"], result["ttl"]), (RECORD_IP, RECORD_TTL))
        self.assertLess(result["request"]["index"], result["response"]["index"])

    def test_nxdomain_is_replayed_and_must_match_query_name(self):
        result = self._verify(positive=False, name="missing.example.test")
        self.assertEqual((result["qname"], result["rcode"], result["answerCount"]),
                         ("missing.example.test", 3, 0))
        self.assertIsNone(result["answerAddress"])
        with self.assertRaisesRegex(ValueError, "RCODE"):
            self._verify(positive=False, name=RECORD_NAME)

    def test_nonzero_invalid_udp_checksum_fails_capture_replay(self):
        with self.assertRaisesRegex(ValueError, "UDP checksum"):
            self._verify(positive=True, bad_udp_checksum=True)

    def test_client_and_server_may_use_same_port_on_different_hosts(self):
        result = self._verify(positive=True, client_port=53)
        self.assertEqual(result["request"]["sourcePort"], 53)
        self.assertEqual(result["response"]["destinationPort"], 53)


if __name__ == "__main__":
    unittest.main()
