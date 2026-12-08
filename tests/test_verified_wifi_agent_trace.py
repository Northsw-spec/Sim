"""Adversarial tests for native INET station-agent E/T/V proof parser.

These are parser contracts only. Actual Wi-Fi command samples are separately
required from the pinned INET binary on the exact Git SHA in GitHub Actions.
"""
from __future__ import annotations

import unittest

from sim.verified_wifi_agent_trace import verify_wifi_agent_trace

MODULE = "SimNetwork_123456789abc.hostA.wlan[0].agent"
HEADER = (
    "version 3\n"
    f"vector 87 {MODULE} sentRequest:vector ETV\n"
    f"vector 88 {MODULE} acceptConfirm:vector ETV\n"
    f"vector 89 {MODULE} dropConfirm:vector ETV\n"
)


def native_vector(*, mismatched: bool = False) -> bytes:
    if mismatched:
        rows = ("87 4 0.10 1\n87 10 0.20 1\n"
                "87 16 0.30 1\n87 22 0.40 1\n"
                "89 10 0.20 1\n89 16 0.30 1\n89 22 0.40 1\n")
    else:
        rows = ("87 4 0.10 1\n87 10 0.20 2\n87 16 0.30 4\n"
                "88 5 0.11 1\n88 11 0.21 2\n88 17 0.31 4\n")
    return (HEADER + rows).encode("utf-8")


class VerifiedWifiAgentTraceTests(unittest.TestCase):
    def test_exact_native_agent_scan_auth_associate_and_negative_scanning(self):
        for mismatch in (False, True):
            with self.subTest(mismatch=mismatch):
                proof = verify_wifi_agent_trace(
                    native_vector(mismatched=mismatch),
                    engine_module=MODULE, ssid_mismatch=mismatch)
                self.assertEqual(proof["claim"], "RAW_INET_STATION_AGENT_COMMAND_SEQUENCE_ONLY")
                self.assertEqual(proof["engineModule"], MODULE)
                self.assertEqual(proof["stationAssociatedByNativeAgent"], not mismatch)
                self.assertFalse(proof["managementFrameBytesVerified"])
                self.assertFalse(proof["managementPacketPathVerified"])
                self.assertFalse(proof["wpaAuthenticationVerified"])
                if mismatch:
                    self.assertEqual([x["code"] for x in proof["requests"]], [1]*4)
                    self.assertEqual(proof["accepted"], [])
                    self.assertEqual([x["code"] for x in proof["rejected"]], [1]*3)
                else:
                    self.assertEqual([x["code"] for x in proof["requests"]], [1, 2, 4])
                    self.assertEqual([x["code"] for x in proof["accepted"]], [1, 2, 4])
                    self.assertEqual(proof["rejected"], [])

    def test_wrong_module_missing_confirm_and_misleading_code_fail(self):
        baseline = native_vector()
        for case in ("module", "missing-confirm", "auth-not-requested",
                     "wrong-confirm", "unexpected-drop", "late-association",
                     "confirms-first"):
            with self.subTest(case=case):
                broken = baseline
                if case == "module":
                    module = MODULE.replace("hostA", "otherHost")
                else:
                    module = MODULE
                if case == "missing-confirm":
                    broken = broken.replace(b"88 17 0.31 4\n", b"")
                elif case == "auth-not-requested":
                    broken = broken.replace(b"87 10 0.20 2", b"87 10 0.20 4")
                elif case == "wrong-confirm":
                    broken = broken.replace(b"88 11 0.21 2", b"88 11 0.21 1")
                elif case == "unexpected-drop":
                    broken += b"89 18 0.35 4\n"
                elif case == "late-association":
                    broken = broken.replace(b"88 17 0.31 4", b"88 17 5.31 4")
                elif case == "confirms-first":
                    broken = broken.replace(b"88 5 0.11 1", b"88 3 0.05 1")
                with self.assertRaises(ValueError):
                    verify_wifi_agent_trace(
                        broken, engine_module=module, ssid_mismatch=False)

    def test_wrong_ssid_does_not_accept_association_or_fake_scan_retries(self):
        baseline = native_vector(mismatched=True)
        for replacement in (
            baseline.replace(b"87 16 0.30 1", b"87 16 0.30 4"),
            baseline.replace(b"87 16 0.30 1\n", b""),
            baseline.replace(b"89 22 0.40 1\n", b""),
            baseline + b"88 27 0.45 4\n",
            baseline.replace(b"89 16 0.30 1", b"89 16 0.30 2"),
        ):
            with self.subTest(replacement=replacement[-45:]):
                with self.assertRaises(ValueError):
                    verify_wifi_agent_trace(
                        replacement, engine_module=MODULE, ssid_mismatch=True)

    def test_duplicate_vectors_nonmonotonic_events_and_wrong_fields_fail(self):
        raw = native_vector()
        invalid = (
            raw + f"vector 87 {MODULE} sentRequest:vector ETV\n".encode(),
            raw.replace(b"87 10 0.20 2", b"87 4 0.20 2"),
            raw.replace(b"87 10 0.20 2", b"87 10 nan 2"),
            raw.replace(b"87 10 0.20 2", b"87 10 -0.20 2"),
            raw.replace(b"87 10 0.20 2", b"87 10 0.20 2 3"),
            raw.replace(b"vector 89 ", b"vector 88 "),
            raw.replace(b"vector 88 ", b"vector 88 ").replace(
                b"acceptConfirm:vector ETV", b"acceptConfirm:vector TV"),
            raw + b"9999 42 5.000 3\n",
            raw.replace(b"87 10 0.20 2", b"87 10 0.20 3"),
            b"\xff" + raw,
        )
        for candidate in invalid:
            with self.subTest(fingerprint=candidate[-80:]):
                with self.assertRaises(ValueError):
                    verify_wifi_agent_trace(
                        candidate, engine_module=MODULE, ssid_mismatch=False)


if __name__ == "__main__":
    unittest.main()
