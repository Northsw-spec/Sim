"""Byte-level regressions for the shared native IPv4/UDP PCAP parser."""
from __future__ import annotations

import struct
import unittest

from sim.pcap_udp import parse_ethernet_ipv4_udp_pcap


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[index] << 8) | data[index + 1]
                for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _capture(*, corrupt_ipv4: bool = False, corrupt_udp: bool = False,
             fragmented: bool = False) -> bytes:
    source_ip = bytes((10, 40, 0, 2))
    target_ip = bytes((198, 51, 100, 2))
    payload = b"bounded-test-payload"
    udp = bytearray(struct.pack("!HHHH", 49152, 1234, 8 + len(payload), 0) + payload)
    pseudo = source_ip + target_ip + b"\x00\x11" + struct.pack("!H", len(udp))
    struct.pack_into("!H", udp, 6, _checksum(pseudo + udp) or 0xFFFF)
    if corrupt_udp:
        udp[-1] ^= 0x01
    header = bytearray(20)
    header[0] = 0x45
    struct.pack_into("!H", header, 2, len(header) + len(udp))
    struct.pack_into("!H", header, 4, 17)
    struct.pack_into("!H", header, 6, 0x2000 if fragmented else 0)
    header[8], header[9] = 64, 17
    header[12:16], header[16:20] = source_ip, target_ip
    struct.pack_into("!H", header, 10, _checksum(header))
    if corrupt_ipv4:
        header[8] ^= 0x01
    frame = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + header + udp
    global_header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    record = struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame
    return global_header + record


class PcapUdpTests(unittest.TestCase):
    def test_decodes_only_complete_ipv4_udp_and_exposes_checked_payload(self):
        packets = parse_ethernet_ipv4_udp_pcap(_capture(), required_port=1234)
        self.assertEqual(len(packets), 1)
        self.assertEqual(packets[0]["sourceIPv4"], "10.40.0.2")
        self.assertEqual(packets[0]["destinationIPv4"], "198.51.100.2")
        self.assertEqual(packets[0]["destinationPort"], 1234)
        self.assertEqual(packets[0]["payload"], b"bounded-test-payload")
        self.assertIs(packets[0]["udpChecksumValid"], True)
        self.assertIs(packets[0]["ipv4HeaderChecksumValid"], True)

    def test_invalid_ipv4_or_udp_checksum_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "IPv4 header checksum"):
            parse_ethernet_ipv4_udp_pcap(_capture(corrupt_ipv4=True))
        with self.assertRaisesRegex(ValueError, "UDP checksum"):
            parse_ethernet_ipv4_udp_pcap(_capture(corrupt_udp=True), required_port=1234)
        with self.assertRaisesRegex(ValueError, "UDP checksum"):
            parse_ethernet_ipv4_udp_pcap(_capture(corrupt_udp=True), required_port=53)

    def test_fragmented_datagrams_are_not_reassembled_or_claimed(self):
        self.assertEqual(parse_ethernet_ipv4_udp_pcap(_capture(fragmented=True)), [])

    def test_pinned_inet_mode_requires_original_fcs(self):
        with self.assertRaisesRegex(ValueError, "FCS"):
            parse_ethernet_ipv4_udp_pcap(
                _capture(), required_port=1234,
                require_pinned_inet47_original_fcs=True,
            )

    def test_port_filter_is_exact(self):
        self.assertEqual(parse_ethernet_ipv4_udp_pcap(_capture(), required_port=53), [])


if __name__ == "__main__":
    unittest.main()
