"""Real user-facing DHCP PCAP inspection function; adversarial source tests.

Synthetic packets validate user code and do NOT count as native simulator
proof. A future native regression should call the same parser on original
engine bytes and retain their SHA provenance separately.
"""
from __future__ import annotations

import base64
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from sim.dhcp_capture_analysis import (
    analyze_dhcp_pcap, decode_dhcp_pcap_upload,
)
from test_pcap_dhcp import pcap, packet

ROOT = Path(__file__).resolve().parents[1]
A = bytes.fromhex("02aabbccddee")
B = bytes.fromhex("021122334455")
IP = "192.0.2.100"


def dora(mac: bytes, *, ip: str = IP, xid: int = 0x12344321,
         wrong_request_xid: bool = False):
    second_xid = xid + 1 if wrong_request_xid else xid
    return (
        packet(1, mac=mac, xid=xid),
        packet(2, mac=mac, xid=xid, offered=ip),
        packet(3, mac=mac, xid=second_xid, requested=ip),
        packet(5, mac=mac, xid=second_xid, offered=ip),
    )


def upload(raw: bytes, *, pool: dict | None = None):
    payload = {"pcapBase64": base64.b64encode(raw).decode("ascii")}
    if pool is not None:
        payload["expectedPool"] = pool
    return payload


class WorkingDhcpCaptureAnalysisTests(unittest.TestCase):
    def test_user_upload_reports_real_decoded_lease_and_no_engine_claim(self):
        raw = pcap(*dora(A))
        data, pool = decode_dhcp_pcap_upload(upload(raw))
        result = analyze_dhcp_pcap(data, expected_pool=pool)
        self.assertEqual(result["status"], "DHCP_PCAP_DECODED")
        self.assertEqual(result["observedDhcpFrames"], 4)
        self.assertEqual(result["clients"][0]["clientMac"], "02:aa:bb:cc:dd:ee")
        self.assertEqual(result["clients"][0]["lastAckAddress"], IP)
        self.assertEqual(result["observedLeases"][0]["leaseSeconds"], 30)
        self.assertEqual(result["issues"], [])
        self.assertFalse(result["productDhcpBindingAuthorized"])
        self.assertFalse(result["actualClientInterfaceAssignmentVerified"])
        self.assertIn("WIRE_OBSERVATION_ONLY", result["claim"])

    def test_two_different_clients_ack_same_ip_before_expiration(self):
        raw = pcap(*dora(A), *dora(B))
        result = analyze_dhcp_pcap(raw)
        self.assertEqual(len(result["clients"]), 2)
        collisions = [item for item in result["issues"]
                      if item["code"] == "OVERLAPPING_ACKED_IPV4"]
        self.assertEqual(len(collisions), 1)
        self.assertEqual(collisions[0]["severity"], "critical")
        self.assertEqual(collisions[0]["address"], IP)
        self.assertEqual(len(result["observedLeases"]), 2)

    def test_dhcp_selection_xid_discontinuity_detected(self):
        result = analyze_dhcp_pcap(pcap(*dora(A, wrong_request_xid=True)))
        self.assertEqual(
            [x["code"] for x in result["issues"]],
            ["DISCOVER_REQUEST_XID_DISCONTINUITY"],
        )

    def test_explicit_pool_range_detects_out_of_pool_offer_and_ack(self):
        raw = pcap(*dora(A, ip="192.0.2.200"))
        data, pool = decode_dhcp_pcap_upload(upload(
            raw, pool={"start": "192.0.2.100", "end": "192.0.2.199"}))
        result = analyze_dhcp_pcap(data, expected_pool=pool)
        self.assertEqual(
            [x["code"] for x in result["issues"]],
            ["OFFER_OUTSIDE_DECLARED_POOL", "ACK_OUTSIDE_DECLARED_POOL"],
        )

    def test_renewal_and_rebinding_classification_from_real_wire_fields(self):
        renew = packet(3, mac=A, xid=0x100, ciaddr=IP, requested=None,
                       with_server_id=False, src_ip=IP, dst_ip="192.0.2.1")
        rebind = packet(3, mac=A, xid=0x101, ciaddr=IP, requested=None,
                        with_server_id=False, src_ip=IP, dst_ip="255.255.255.255")
        result = analyze_dhcp_pcap(pcap(*dora(A), renew, rebind))
        self.assertEqual(result["events"][-2]["requestPhase"], "RENEWAL_UNICAST")
        self.assertEqual(result["events"][-1]["requestPhase"], "REBINDING_BROADCAST")

    def test_repeated_ack_for_same_mac_is_not_lease_collision(self):
        raw = pcap(*dora(A), packet(5, mac=A, offered=IP))
        result = analyze_dhcp_pcap(raw)
        self.assertNotIn("OVERLAPPING_ACKED_IPV4",
                         [x["code"] for x in result["issues"]])

    def test_no_dhcp_in_valid_ethernet_pcap_does_not_invent_addresses(self):
        raw = pcap()
        result = analyze_dhcp_pcap(raw)
        self.assertEqual(result["observedDhcpFrames"], 0)
        self.assertEqual(result["clients"], [])
        self.assertEqual(result["observedLeases"], [])
        self.assertEqual(result["issues"], [])

    def test_rejects_bad_base64_and_excess_input_early(self):
        for encoded in ("@@@=", "a" * (((8 * 1024 * 1024 + 2)//3)*4 + 4), "", "!!!!"):
            with self.subTest(length=len(encoded)), self.assertRaises(ValueError):
                decode_dhcp_pcap_upload({"pcapBase64": encoded})

    def test_rejects_paths_parser_claims_extra_upload_properties(self):
        for payload in (
            {"pcapBase64": "AAAA", "filePath": "/etc/passwd"},
            {"pcapBase64": "AAAA", "engineVerified": True},
            {"pcapBase64": "AAAA", "cachedObservations": []},
        ):
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, "accepts"):
                decode_dhcp_pcap_upload(payload)

    def test_rejects_malformed_or_reversed_pool(self):
        raw = pcap(*dora(A))
        for pool in (
            {"start": "192.0.2.200", "end": "192.0.2.100"},
            {"start": "192.0.2.0", "end": "invalid"},
            {"start": "0.0.0.0", "end": "192.0.2.100"},
            {"start": "192.0.2.100"},
            {"start": "192.0.2.100", "end": "192.0.2.200", "note": "inject"},
        ):
            with self.subTest(pool=pool), self.assertRaises(ValueError):
                decode_dhcp_pcap_upload(upload(raw, pool=pool))

    def test_corrupted_ipv4_or_udp_checksum_never_produces_a_report(self):
        for frame in (packet(1, mac=A, bad_ipv4=True),
                      packet(1, mac=A, bad_udp=True)):
            with self.subTest(frame=frame[-16:]), self.assertRaisesRegex(ValueError, "checksum"):
                analyze_dhcp_pcap(pcap(frame))

    def test_truncated_pcap_is_rejected(self):
        raw = pcap(*dora(A), truncated=True)
        with self.assertRaises(ValueError):
            analyze_dhcp_pcap(raw)

    def test_executable_cli_returns_inspection_and_rejects_unpaired_pool(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "dhcp.pcap"
            path.write_bytes(pcap(*dora(A)))
            args = [sys.executable, str(ROOT / "tools/analyze_dhcp_pcap.py"),
                    str(path), "--pool-start", "192.0.2.100",
                    "--pool-end", "192.0.2.199"]
            result = subprocess.run(args, cwd=ROOT, capture_output=True,
                                    text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            actual = json.loads(result.stdout)
            self.assertEqual(actual["clients"][0]["lastAckAddress"], IP)
            self.assertEqual(actual["captureBytes"], path.stat().st_size)
            bad = subprocess.run(args[:-2], cwd=ROOT, capture_output=True,
                                 text=True, timeout=15)
            self.assertNotEqual(bad.returncode, 0)


if __name__ == "__main__":
    unittest.main()
