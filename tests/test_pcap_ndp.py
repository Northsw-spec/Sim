"""Small synthetic parser checks. These are not native network evidence."""
import hashlib
import ipaddress
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from sim.pcap_ndp import inspect_ndp_capture, verify_ipv6_observations, verify_ipv6_routing
from tools.typed_v3_ipv6_fixture import ipv6_document, ipv6_routed_document


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    total = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def frame(kind, src, dst, smac, dmac, body, hop):
    source, dest = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
    payload = bytes([kind, 0, 0, 0]) + body
    pseudo = source + dest + struct.pack("!I3xB", len(payload), 58)
    payload = payload[:2] + struct.pack("!H", checksum(pseudo + payload)) + payload[4:]
    raw = bytes.fromhex(dmac + smac + "86dd") + struct.pack("!IHBB", 6 << 28, len(payload), 58, hop)
    raw += source + dest + payload
    return raw + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)


def capture(frames):
    raw = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for index, packet in enumerate(frames):
        raw += struct.pack("<IIII", index + 1, 0, len(packet), len(packet)) + packet
    return raw


class NdpCaptureTests(unittest.TestCase):
    def packets(self):
        a, b = "2001:db8:1::1", "2001:db8:1::2"
        ma, mb = "020000000001", "020000000002"
        target = ipaddress.IPv6Address(b).packed
        return [
            frame(135, a, "ff02::1:ff00:2", ma, "3333ff000002", b"\0" * 4 + target + b"\x01\x01" + bytes.fromhex(ma), 255),
            frame(136, b, a, mb, "ffffffffffff", b"\x60\0\0\0" + target + b"\x02\x01" + bytes.fromhex(mb), 255),
            frame(128, a, b, ma, mb, b"\0\1\0\2payload", 64),
            frame(129, b, a, mb, ma, b"\0\1\0\2payload", 64),
        ]

    def test_ordered_native_format_and_hash_binding(self):
        raw = capture(self.packets())
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            (root / "results" / "test.pcap").write_bytes(raw)
            manifest = {"pcapCaptureRequested": True,
                        "pcapCaptures": [{"sourcePortId": "if-host-a-eth0",
                                          "relativePath": "results/test.pcap"}],
                        "rawFilesSha256": {"results/test.pcap": hashlib.sha256(raw).hexdigest()}}
            evidence = verify_ipv6_observations(root, manifest, ipv6_document(), True)
            self.assertEqual(evidence["echoReply"]["type"], 129)
            manifest["rawFilesSha256"]["results/test.pcap"] = "0" * 64
            with self.assertRaises(ValueError):
                verify_ipv6_observations(root, manifest, ipv6_document(), True)

    def test_inet_chunk_checksum_is_distinguished_from_pseudoheader(self):
        packet = self.packets()[0]
        raw = bytearray(packet[:-4])
        payload = bytearray(raw[54:])
        payload[2:4] = b"\0\0"
        payload[2:4] = struct.pack("!H", checksum(bytes(payload)))
        raw[54:] = payload
        packet = bytes(raw) + struct.pack("<I", zlib.crc32(raw) & 0xffffffff)
        events = inspect_ndp_capture(capture([packet]))
        self.assertEqual(events[0]["checksumBasis"], "INET_4_7_ICMP_BYTES_ONLY")

    def test_routing_requires_the_same_packet_with_decremented_hop_limit(self):
        a, b = "2001:db8:1::1", "2001:db8:2::1"
        body = b"\0\1\0\2payload"
        first = capture([frame(128, a, b, "020000000001", "020000000002", body, 30),
                         frame(129, b, a, "020000000002", "020000000001", body, 29)])
        forwarded = capture([frame(128, a, b, "020000000003", "020000000004", body, 29)])
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "results").mkdir()
            hashes = {}
            for name, raw in (("source", first), ("router", forwarded)):
                path = "results/" + name + ".pcap"
                (root / path).write_bytes(raw)
                hashes[path] = hashlib.sha256(raw).hexdigest()
            manifest = {"pcapCaptures": [
                {"sourcePortId": "if-host-a-eth0", "relativePath": "results/source.pcap"},
                {"sourcePortId": "if-router-r-eth1", "relativePath": "results/router.pcap"}],
                "rawFilesSha256": hashes}
            observed = verify_ipv6_routing(root, manifest, ipv6_routed_document(), True)
            self.assertEqual(observed["routerForwardedRequest"]["hopLimit"], 29)
            with self.assertRaises(ValueError):
                verify_ipv6_routing(root, manifest, ipv6_routed_document(), False)

    def test_invalid_fcs_is_rejected(self):
        raw = bytearray(capture(self.packets()))
        raw[-1] ^= 1
        with self.assertRaises(ValueError):
            inspect_ndp_capture(bytes(raw))
