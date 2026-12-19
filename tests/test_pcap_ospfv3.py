"""Synthetic OSPFv3 header parser checks, separate from native proof."""
import ipaddress
import struct
import unittest
import zlib

from sim.pcap_ospfv3 import _find_echo_path, _select_ospfv3_hello, inspect_ospfv3_capture


def _frame(*, router_id="10.0.0.1", area_id="0.0.0.0", neighbors=(), hop_limit=1,
           packet_type=1, packet_body=None):
    neighbor_data = b"".join(ipaddress.IPv4Address(item).packed for item in neighbors)
    body = packet_body if packet_body is not None else (
        b"\0\0\0\1" + b"\x01\0\0\0" + struct.pack("!HHII", 10, 40, 0, 0)
        + neighbor_data)
    packet_size = 16 + len(body)
    header = (bytes((3, packet_type)) + struct.pack("!H", packet_size)
              + ipaddress.IPv4Address(router_id).packed
              + ipaddress.IPv4Address(area_id).packed + b"\0\0\0\0")
    ospf = header + body
    source = ipaddress.IPv6Address("fe80::1").packed
    destination = ipaddress.IPv6Address("ff02::5").packed
    pseudo = source + destination + struct.pack("!I3xB", len(ospf), 89)
    checksum_data = pseudo + ospf
    if len(checksum_data) % 2:
        checksum_data += b"\0"
    total = sum(value[0] for value in struct.iter_unpack("!H", checksum_data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    checksum = (~total) & 0xFFFF
    ospf = ospf[:12] + struct.pack("!H", checksum) + ospf[14:]
    ipv6 = struct.pack("!IHBB", 6 << 28, len(ospf), 89, hop_limit) + source + destination
    ethernet = bytes.fromhex("33330000000502000000000186dd") + ipv6 + ospf
    return ethernet + struct.pack("<I", zlib.crc32(ethernet) & 0xFFFFFFFF)


def _capture(frame):
    return (struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 1, 0, len(frame), len(frame)) + frame)


class OspfV3CaptureTests(unittest.TestCase):
    def test_selects_neighbor_from_repeated_consistent_hellos(self):
        policy = {"helloIntervalSeconds": 1, "deadIntervalSeconds": 4,
                  "routerPriority": 1}
        events = [
            {"type": 1, "routerId": "10.0.0.1", "areaId": "0.0.0.0",
             "neighbors": [], **policy},
            {"type": 1, "routerId": "10.0.0.1", "areaId": "0.0.0.0",
             "neighbors": ["10.0.0.2"], **policy},
            {"type": 1, "routerId": "10.0.0.1", "areaId": "0.0.0.0",
             "neighbors": ["10.0.0.2"], **policy},
        ]
        selected = _select_ospfv3_hello(
            events, "10.0.0.1", "10.0.0.2", "0.0.0.0", policy, True,
        )
        self.assertIs(selected, events[1])

        conflicting = {**events[2], "deadIntervalSeconds": 40}
        with self.assertRaisesRegex(ValueError, "typed interface facts"):
            _select_ospfv3_hello(
                events[:2] + [conflicting], "10.0.0.1", "10.0.0.2",
                "0.0.0.0", policy, True,
            )

    def test_rejects_repeated_neighborless_hellos_in_negative_control(self):
        policy = {"helloIntervalSeconds": 1, "deadIntervalSeconds": 4,
                  "routerPriority": 1}
        events = [
            {"type": 1, "routerId": "10.0.0.1", "areaId": "0.0.0.0",
             "neighbors": [], **policy},
            {"type": 1, "routerId": "10.0.0.1", "areaId": "0.0.0.0",
             "neighbors": [], **policy},
        ]
        selected = _select_ospfv3_hello(
            events, "10.0.0.1", "10.0.0.2", "0.0.0.0", policy, False,
        )
        self.assertIs(selected, events[0])
    def test_echo_replay_requires_packet_path_timestamps_in_forward_order(self):
        identity = {"identifier": 7, "sequence": 3, "payloadSha256": "a" * 64}

        def packet(packet_type, second, hop_limit, reverse=False):
            source, destination = "2001:db8:1::1", "2001:db8:2::1"
            if reverse:
                source, destination = destination, source
            return {"type": packet_type, "seconds": second, "fraction": 0,
                    "hopLimit": hop_limit, "source": source,
                    "destination": destination, **identity}

        request = packet(128, 1, 64)
        forward_a = packet(128, 2, 63)
        forward_b = packet(128, 3, 62)
        delivery = packet(128, 4, 62)
        reply_origin = packet(129, 5, 64, reverse=True)
        return_b = packet(129, 6, 63, reverse=True)
        return_a = packet(129, 7, 63, reverse=True)
        source_reply = packet(129, 8, 62, reverse=True)

        path = _find_echo_path(
            request, [source_reply], [forward_a, return_a], [forward_b],
            [delivery, reply_origin], [return_b],
        )
        self.assertIsNotNone(path)
        self.assertIs(path["routerBForward"], forward_b)

        impossible_forward = {**forward_b, "seconds": 1}
        self.assertIsNone(_find_echo_path(
            request, [source_reply], [forward_a, return_a], [impossible_forward],
            [delivery, reply_origin], [return_b],
        ))

    def test_decodes_version_area_router_and_hello_neighbors(self):
        event, = inspect_ospfv3_capture(_capture(_frame(neighbors=("10.0.0.2",))))
        self.assertEqual(event["type"], 1)
        self.assertEqual(event["routerId"], "10.0.0.1")
        self.assertEqual(event["areaId"], "0.0.0.0")
        self.assertEqual(event["helloIntervalSeconds"], 10)
        self.assertEqual(event["deadIntervalSeconds"], 40)
        self.assertEqual(event["neighbors"], ["10.0.0.2"])

    def test_accepts_valid_lsu_and_checks_odd_length_checksum_padding(self):
        lsa = bytearray(21)
        lsa[18:20] = (21).to_bytes(2, "big")
        raw = _capture(_frame(packet_type=4, packet_body=b"\0\0\0\1" + lsa))
        event, = inspect_ospfv3_capture(raw)
        self.assertEqual(event["type"], 4)

    def test_rejects_empty_or_malformed_lsu_with_valid_packet_checksum(self):
        short_lsa = bytearray(20)
        short_lsa[18:20] = (19).to_bytes(2, "big")
        for body, message in ((b"\0\0\0\0", "must contain bounded LSAs"),
                              (b"\0\0\0\1" + short_lsa, "invalid OSPFv3 LSA length")):
            with self.subTest(message=message):
                raw = _capture(_frame(packet_type=4, packet_body=body))
                with self.assertRaisesRegex(ValueError, message):
                    inspect_ospfv3_capture(raw)

    def test_rejects_non_link_local_or_forwarded_ospfv3_packets(self):
        with self.assertRaisesRegex(ValueError, "link-local source"):
            inspect_ospfv3_capture(_capture(_frame(hop_limit=64)))

    def test_rejects_invalid_original_fcs(self):
        raw = bytearray(_capture(_frame()))
        raw[-1] ^= 1
        with self.assertRaisesRegex(ValueError, "FCS"):
            inspect_ospfv3_capture(bytes(raw))

    def test_rejects_invalid_ospfv3_checksum_even_when_fcs_is_valid(self):
        raw = bytearray(_capture(_frame()))
        raw[-5] ^= 1
        raw[-4:] = struct.pack("<I", zlib.crc32(raw[40:-4]) & 0xFFFFFFFF)
        with self.assertRaisesRegex(ValueError, "pseudo-header checksum"):
            inspect_ospfv3_capture(bytes(raw))


if __name__ == "__main__":
    unittest.main()
