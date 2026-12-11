"""Adversarial DHCP-over-Ethernet PCAP parser tests; synthetic bytes are not native evidence."""
from __future__ import annotations

import ipaddress
import struct
import unittest

from sim.pcap_dhcp import inspect_ethernet_dhcp_pcap, verify_dhcp_pcap_control


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(stage: int, *, xid=0xA1B2C3D4, vlan=False,
           offered="0.0.0.0", requested="192.0.2.100",
           bad_ipv4=False, bad_udp=False,
           no_end=False, wrong_magic=False, extra=b"",
           mac=b"\x02\xaa\xbb\xcc\xdd\xee",
           with_server_id=True, ciaddr="0.0.0.0",
           dst_ip="255.255.255.255", src_ip=None) -> bytes:
    op = 1 if stage in (1, 3) else 2
    if type(mac) is not bytes or len(mac) != 6:
        raise ValueError("DHCP test frame requires six-byte client MAC")
    bootp = bytearray(236)
    bootp[:4] = bytes([op, 1, 6, 0])
    bootp[4:8] = xid.to_bytes(4, "big")
    bootp[12:16] = ipaddress.IPv4Address(ciaddr).packed
    bootp[16:20] = ipaddress.IPv4Address(offered).packed
    bootp[28:34] = mac
    opts = b"\x35\x01" + bytes([stage])
    if stage in (2, 3, 5) and with_server_id:
        opts += b"\x36\x04" + ipaddress.IPv4Address("192.0.2.1").packed
    if stage == 3 and requested is not None:
        opts += b"\x32\x04" + ipaddress.IPv4Address(requested).packed
    if stage in (2, 5):
        opts += b"\x01\x04" + ipaddress.IPv4Address("255.255.255.0").packed
        opts += b"\x33\x04" + (30).to_bytes(4, "big")
    opts += extra
    if not no_end:
        opts += b"\xff"
    magic = b"\x10\x82\x53\x63" if wrong_magic else b"\x63\x82\x53\x63"
    payload = bytes(bootp) + magic + opts
    if src_ip is not None and type(src_ip) is not str:
        raise ValueError("synthetic IPv4 source must be a string")
    src = ipaddress.IPv4Address(
        src_ip if src_ip is not None
        else ("0.0.0.0" if op == 1 else "192.0.2.1")).packed
    dst = ipaddress.IPv4Address(dst_ip).packed
    length = 8 + len(payload)
    sport, dport = (68, 67) if op == 1 else (67, 68)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    pseudo = src + dst + b"\x00\x11" + struct.pack("!H", length)
    udp_ck = checksum(pseudo + udp) or 65535
    if bad_udp:
        udp_ck ^= 0x1234
    udp = udp[:6] + struct.pack("!H", udp_ck) + udp[8:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, 42,
                     0, 64, 17, 0, src, dst)
    ip_ck = checksum(ip)
    if bad_ipv4:
        ip_ck ^= 0x1111
    ip = ip[:10] + struct.pack("!H", ip_ck) + ip[12:]
    return (b"\xff" * 6 + mac +
            (b"\x81\x00\x00\x64" if vlan else b"") + b"\x08\x00" + ip + udp)


def pcap(*frames: bytes, truncated=False) -> bytes:
    head = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    records = b"".join(
        struct.pack("<IIII", 0, 100 + i * 100, len(f),
                    len(f) + (10 if truncated and i == 0 else 0)) + f
        for i, f in enumerate(frames))
    return head + records


def positive() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(
        packet(1), packet(2, offered="192.0.2.100"),
        packet(3, xid=0xA1B2C3D5),
        packet(5, xid=0xA1B2C3D5, offered="192.0.2.100")))


def negative() -> dict:
    return inspect_ethernet_dhcp_pcap(pcap(packet(1), packet(1)))


class NativeDhcpPcapByteTests(unittest.TestCase):
    def test_exact_dora_bytes_options_and_negative_control(self):
        pos, neg = positive(), negative()
        self.assertEqual(pos["dhcpFrames"], 4)
        self.assertEqual([x["messageType"] for x in pos["observations"]],
                         ["discover", "offer", "request", "ack"])
        self.assertEqual(pos["observations"][3]["leaseSeconds"], 30)
        self.assertEqual(pos["observations"][2]["requestedIPv4"], "192.0.2.100")
        self.assertEqual(pos["observations"][0]["udpChecksumStatus"], "VALID")
        report = verify_dhcp_pcap_control(pos, neg)
        self.assertEqual(report["status"], "NATIVE_DHCP_BYTE_DECODED_WITH_RFC2131_XID_DIVERGENCE")
        self.assertEqual(report["discoverOfferXid"], 0xA1B2C3D4)
        self.assertEqual(report["requestAckXid"], 0xA1B2C3D5)
        self.assertFalse(report["rfc2131DiscoverToRequestXidContinuous"])
        self.assertFalse(report["rfc2131DoraConformant"])
        self.assertEqual(report["negativeDiscoverFrames"], 2)
        self.assertFalse(report["v3DhcpEngineBindingAuthorized"])

    def test_vlan_header_does_not_destroy_udp_decode(self):
        parsed = inspect_ethernet_dhcp_pcap(pcap(packet(1, vlan=True)))
        self.assertEqual(parsed["observations"][0]["vlanIds"], [100])

    def test_wrong_ipv4_or_udp_checksum_fails(self):
        for frame in (packet(1, bad_ipv4=True), packet(1, bad_udp=True)):
            with self.subTest(frame=frame[-12:]), self.assertRaisesRegex(ValueError, "checksum"):
                inspect_ethernet_dhcp_pcap(pcap(frame))

    def test_wrong_cookie_or_missing_end_fails(self):
        for frame in (packet(1, wrong_magic=True), packet(1, no_end=True)):
            with self.subTest(frame=frame[-12:]), self.assertRaises(ValueError):
                inspect_ethernet_dhcp_pcap(pcap(frame))

    def test_duplicate_options_and_truncated_option_bodies_fail(self):
        for extra in (b"\x35\x01\x05", b"\x36\x05\x01"):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                inspect_ethernet_dhcp_pcap(pcap(packet(1, extra=extra)))

    def test_rfc_2131_continuous_xid_is_not_falsely_native_pinned_compliance(self):
        # A standards-correct one-xid DORA has NOT been demonstrated by
        # the pinned INET 4.7.0 client: it regenerates xid in sendRequest().
        original = positive()
        standards_correct = {**original, "observations": [
            dict(item) for item in original["observations"]]}
        standards_correct["observations"][2]["xid"] = 0xA1B2C3D4
        standards_correct["observations"][3]["xid"] = 0xA1B2C3D4
        with self.assertRaisesRegex(ValueError, "xid exchange pairing"):
            verify_dhcp_pcap_control(standards_correct, negative())

    def test_research_corrected_initial_exchange_requires_one_xid(self):
        original = positive()
        fixed = {**original, "observations": [
            dict(item) for item in original["observations"]]}
        for index in (2, 3):
            fixed["observations"][index]["xid"] = 0xA1B2C3D4
        native = verify_dhcp_pcap_control(
            fixed, negative(), corrected_research_client=True)
        self.assertEqual(native["status"], "NATIVE_DHCP_INITIAL_DORA_XID_CONTINUITY_VERIFIED")
        self.assertTrue(native["rfc2131InitialExchangeXidConformant"])
        self.assertTrue(native["rfc2131DiscoverToRequestXidContinuous"])
        self.assertFalse(native["rfc2131FullComplianceProven"])
        self.assertFalse(native["rfc2131DoraConformant"])
        self.assertFalse(native["v3DhcpEngineBindingAuthorized"])
        with self.assertRaisesRegex(ValueError, "xid exchange pairing"):
            verify_dhcp_pcap_control(fixed, negative())
        with self.assertRaisesRegex(ValueError, "xid exchange pairing"):
            verify_dhcp_pcap_control(
                positive(), negative(), corrected_research_client=True)

    def test_research_variant_must_be_boolean(self):
        with self.assertRaisesRegex(ValueError, "explicit bool"):
            verify_dhcp_pcap_control(
                positive(), negative(), corrected_research_client="yes")

    def test_research_variant_request_and_ack_still_same_xid(self):
        original = positive()
        fixed = {**original, "observations": [
            dict(item) for item in original["observations"]]}
        fixed["observations"][2]["xid"] = 0xA1B2C3D4
        fixed["observations"][3]["xid"] = 0xA1B2C3D4
        fixed["observations"][3]["xid"] ^= 0x10
        with self.assertRaisesRegex(ValueError, "xid exchange pairing"):
            verify_dhcp_pcap_control(
                fixed, negative(), corrected_research_client=True)

    def test_pinned_xid_must_pair_discover_offer_and_request_ack(self):
        for index in (1, 2, 3):
            mismatched = {**positive(), "observations": [
                dict(item) for item in positive()["observations"]]}
            mismatched["observations"][index]["xid"] ^= 0x100
            with self.subTest(stage=index), self.assertRaisesRegex(
                    ValueError, "xid exchange pairing"):
                verify_dhcp_pcap_control(mismatched, negative())

    def test_bad_xid_or_offered_ip_is_not_validated_as_dora(self):
        for replacement in ("xid", "yiaddr"):
            bad = {**positive(), "observations": [
                dict(x) for x in positive()["observations"]]}
            if replacement == "xid":
                bad["observations"][3]["xid"] = 100
            else:
                bad["observations"][1]["yiaddr"] = "192.0.2.105"
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                verify_dhcp_pcap_control(bad, negative())

    def test_unavailable_server_must_not_speak_offer_ack(self):
        with self.assertRaisesRegex(ValueError, "no-server"):
            verify_dhcp_pcap_control(positive(), positive())

    def test_truncated_record_disqualifies_complete_native_byte_proof(self):
        damaged = inspect_ethernet_dhcp_pcap(pcap(
            packet(1), packet(2, offered="192.0.2.100"), packet(3),
            packet(5, offered="192.0.2.100"), truncated=True))
        self.assertFalse(damaged["captureComplete"])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            verify_dhcp_pcap_control(damaged, negative())

    def test_header_corruption_and_wrong_link_type_rejected(self):
        original = pcap(packet(1))
        for raw in (b"", b"random" * 7, original[:-4],
                    original[:20] + b"\x02\x00\x00\x00" + original[24:]):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                inspect_ethernet_dhcp_pcap(raw)

    def test_extra_packet_disqualifies_exact_dora(self):
        good = positive()
        bad = {**good, "observations": [
            *good["observations"], good["observations"][0]],
            "dhcpFrames": 5}
        with self.assertRaisesRegex(ValueError, "exact DORA"):
            verify_dhcp_pcap_control(bad, negative())


if __name__ == "__main__":
    unittest.main()
