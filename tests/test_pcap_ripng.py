"""Independent RFC 2080 wire parsing from native-style Ethernet PCAP bytes."""
from __future__ import annotations

import ipaddress
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.pcap_ripng import inspect_ripng_capture, verify_ripng_captures
from tools.typed_v3_ripng_fixture import ripng_direct_pair_document


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum((data[index] << 8) | data[index + 1]
                for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ripng_frame(*, source: str = "fe80::1", destination: str = "ff02::9",
                source_port: int = 521, destination_port: int = 521,
                hop_limit: int = 255, command: int = 2,
                entries: tuple[tuple[str, int, int, int], ...] = (),
                bad_checksum: bool = False) -> bytes:
    source_ip = ipaddress.IPv6Address(source)
    destination_ip = ipaddress.IPv6Address(destination)
    payload = struct.pack("!BBH", command, 1, 0)
    for address, tag, prefix_length, metric in entries:
        payload += ipaddress.IPv6Address(address).packed
        payload += struct.pack("!HBB", tag, prefix_length, metric)
    udp_length = 8 + len(payload)
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, 0) + payload
    pseudo = source_ip.packed + destination_ip.packed + struct.pack("!I3xB", udp_length, 17)
    checksum = _checksum(pseudo + udp)
    if checksum == 0:
        checksum = 0xFFFF
    if bad_checksum:
        checksum ^= 0x0001
    udp = struct.pack("!HHHH", source_port, destination_port, udp_length, checksum) + payload
    ipv6 = struct.pack("!IHBB", 6 << 28, len(udp), 17, hop_limit)
    ipv6 += source_ip.packed + destination_ip.packed + udp
    eth_destination = (bytes.fromhex("333300000009") if destination == "ff02::9"
                       else bytes.fromhex("020000000002"))
    ethernet = eth_destination + bytes.fromhex("020000000001") + b"\x86\xdd" + ipv6
    fcs = struct.pack("<I", zlib.crc32(ethernet) & 0xFFFFFFFF)
    return ethernet + fcs


def capture(frame: bytes) -> bytes:
    global_header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    record = struct.pack("<IIII", 10, 250, len(frame), len(frame)) + frame
    return global_header + record


class RipNgCaptureTests(unittest.TestCase):
    def test_replay_requires_hash_bound_advertisements_of_authored_prefixes(self):
        ports = ("if-router-a-eth1", "if-router-b-eth0")
        paths = ("results/sim-ethernet-" + "a" * 20 + ".pcap",
                 "results/sim-ethernet-" + "b" * 20 + ".pcap")
        frames = (
            capture(ripng_frame(source="fe80::a", entries=(("2001:db8:1::", 0, 64, 1),))),
            capture(ripng_frame(source="fe80::b", entries=(("2001:db8:2::", 0, 64, 1),))),
        )
        manifest = {"pcapCaptureRequested": True, "pcapCaptures": [
            {"sourcePortId": port, "relativePath": path} for port, path in zip(ports, paths)
        ], "rawFilesSha256": {path: hashlib.sha256(frame).hexdigest()
                              for path, frame in zip(paths, frames)}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "results").mkdir()
            for path, frame in zip(paths, frames):
                (root / path).write_bytes(frame)
            report = verify_ripng_captures(root, manifest, ripng_direct_pair_document(),
                                           expect_exchange=True)
            self.assertEqual(report["advertisedHostPrefixes"],
                             ["2001:db8:1::/64", "2001:db8:2::/64"])
            manifest["rawFilesSha256"][paths[0]] = "0" * 64
            with self.assertRaisesRegex(ValueError, "hash-bound"):
                verify_ripng_captures(root, manifest, ripng_direct_pair_document(),
                                      expect_exchange=True)

    def test_replay_rejects_unrelated_or_disabled_prefixes(self):
        ports = ("if-router-a-eth1", "if-router-b-eth0")
        paths = ("results/sim-ethernet-" + "a" * 20 + ".pcap",
                 "results/sim-ethernet-" + "b" * 20 + ".pcap")
        frames = [capture(ripng_frame(source=source, entries=(("2001:db8:99::", 0, 64, 1),)))
                  for source in ("fe80::a", "fe80::b")]
        manifest = {"pcapCaptureRequested": True, "pcapCaptures": [
            {"sourcePortId": port, "relativePath": path} for port, path in zip(ports, paths)
        ], "rawFilesSha256": {path: hashlib.sha256(frame).hexdigest()
                              for path, frame in zip(paths, frames)}}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "results").mkdir()
            for path, frame in zip(paths, frames):
                (root / path).write_bytes(frame)
            with self.assertRaisesRegex(ValueError, "authored host-facing prefix"):
                verify_ripng_captures(root, manifest, ripng_direct_pair_document(),
                                      expect_exchange=True)
            for path in paths:
                frame = capture(ripng_frame(source="fe80::b", entries=(("2001:db8:2::", 0, 64, 1),)))
                (root / path).write_bytes(frame)
                manifest["rawFilesSha256"][path] = hashlib.sha256(frame).hexdigest()
            negative = ripng_direct_pair_document(disable_peer_interfaces=True)
            verify_ripng_captures(root, manifest, negative, expect_exchange=False)
            frame = capture(ripng_frame(source="fe80::b", entries=(("2001:db8:1::", 0, 64, 1),)))
            (root / paths[0]).write_bytes(frame)
            manifest["rawFilesSha256"][paths[0]] = hashlib.sha256(frame).hexdigest()
            with self.assertRaisesRegex(ValueError, "unexpected host prefixes"):
                verify_ripng_captures(root, manifest, negative, expect_exchange=False)

    def test_request_response_and_prefix_entries_are_decoded(self):
        raw = capture(ripng_frame(entries=(("2001:db8:20::", 0, 64, 2),)))
        messages = inspect_ripng_capture(raw)
        self.assertEqual(len(messages), 1)
        self.assertEqual(messages[0]["version"], 1)
        self.assertEqual(messages[0]["command"], "response")
        self.assertEqual(messages[0]["entries"][0]["address"], "2001:db8:20::")
        self.assertEqual(messages[0]["hopLimit"], 255)

    def test_next_hop_rte_and_query_ports_are_supported(self):
        next_hop = capture(ripng_frame(entries=(("fe80::2", 0, 0, 255),)))
        self.assertEqual(inspect_ripng_capture(next_hop)[0]["entries"][0]["type"], "next-hop")
        request = capture(ripng_frame(command=1, source_port=41000,
                                      entries=(("::", 0, 0, 16),)))
        self.assertEqual(inspect_ripng_capture(request)[0]["command"], "request")
        response = capture(ripng_frame(destination="fe80::2", destination_port=41000,
                                       hop_limit=64, entries=(("2001:db8:20::", 0, 64, 2),)))
        self.assertEqual(inspect_ripng_capture(response)[0]["destinationPort"], 41000)

    def test_bad_multicast_hop_limit_checksum_and_route_metric_fail(self):
        with self.assertRaisesRegex(ValueError, "hop limit 255"):
            inspect_ripng_capture(capture(ripng_frame(hop_limit=254)))
        with self.assertRaisesRegex(ValueError, "UDP checksum"):
            inspect_ripng_capture(capture(ripng_frame(bad_checksum=True)))
        with self.assertRaisesRegex(ValueError, "metric"):
            inspect_ripng_capture(capture(ripng_frame(entries=(("2001:db8:20::", 0, 64, 17),))))


if __name__ == "__main__":
    unittest.main()
