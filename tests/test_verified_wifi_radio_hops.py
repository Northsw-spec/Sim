"""Adversarial source-only tests for *kernel* 802.11 TX->receiver dispatch.

Synthetic eventlog fixtures exercise the verifier's contracts; only
the separate pinned INET binary run can satisfy the runtime proof gate.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.verified_wifi_radio_hops import verify_native_wifi_radio_hops
from tools.run_v3_mixed_integration import _verified_case

NETWORK = "SimNetwork_nativeproof"
STA = "hostA"
AP = "accessPoint"


def fake_native_radio_log(*, wrong_ssid: bool = False) -> bytes:
    lines = [
        "SB ov 1540 ev 2 rid fake-source-test-only",
        "E # 0 t 0 m 1 ce -1 msg -1",
        f"MC id 1 c omnetpp::cModule n {NETWORK} t sim.generated.{NETWORK} cm 1",
        f"MC id 2 c inet::NodeBase pid 1 n {STA} t inet.node.inet.WirelessHost cm 1",
        f"MC id 3 c omnetpp::cModule pid 1 n {AP} t inet.node.wireless.AccessPoint cm 1",
        "MC id 4 c inet::NetworkInterface pid 2 n wlan[0] t inet.linklayer.ieee80211.Ieee80211Interface",
        "MC id 5 c inet::physicallayer::Ieee80211Radio pid 4 n radio t inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211Radio",
        "MC id 6 c inet::NetworkInterface pid 3 n wlan[0] t inet.linklayer.ieee80211.Ieee80211Interface",
        "MC id 7 c inet::physicallayer::Ieee80211Radio pid 6 n radio t inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211Radio",
        "GC m 2 g 10 n radioIn i 0 o 0",
        "GC m 3 g 20 n radioIn i 0 o 0",
        "GC m 4 g 11 n radioIn o 0",
        "GC m 5 g 12 n radioIn o 0",
        "GC m 6 g 21 n radioIn o 0",
        "GC m 7 g 22 n radioIn o 0",
    ]
    names = (["ProbeReq"] * 4 if wrong_ssid
             else ["Auth", "Auth-OK", "Assoc", "AssocResp-OK"])
    for seq, name in enumerate(names):
        station_send = (wrong_ssid or seq % 2 == 0)
        source_radio = 5 if station_send else 7
        remote_radio = 7 if station_send else 5
        remote_node = 3 if station_send else 2
        remote_wlan = 6 if station_send else 4
        node_gate = 20 if station_send else 10
        wlan_gate = 21 if station_send else 11
        radio_gate = 22 if station_send else 12
        send_event = seq * 2 + 1
        receive_event = seq * 2 + 2
        at = f"0.{seq+1}00010"
        st = f"0.{seq+1}"
        msg = str(100 + seq)
        lines.extend([
            f"E # {send_event} t {st} m {source_radio} ce 0 msg 0",
            (f"BS id {msg} tid {msg} c inet::physicallayer::WirelessSignal "
             f"n {name} l 408 m {source_radio} pe {send_event}"),
            f"SD sm {source_radio} dm {remote_node} dg {node_gate} pd 0.000010",
            f"SH sm {remote_node} sg {node_gate}",
            f"SH sm {remote_wlan} sg {wlan_gate}",
            (f"ES id {msg} tid {msg} c inet::physicallayer::WirelessSignal "
             f"n {name} sm {source_radio} am {remote_radio} ag {radio_gate} "
             f"st {st} at {at} pe {send_event}"),
            f"E # {receive_event} t {at} m {remote_radio} ce {send_event} msg {msg}",
        ])
    lines.append("SE e 0 c 0 m done")
    return ("\n".join(lines)+"\n").encode()


def verify(raw: bytes, bad: bool = False) -> dict:
    return verify_native_wifi_radio_hops(
        raw, network_name=NETWORK, station_name=STA,
        access_point_name=AP, ssid_mismatch=bad)


class NativeWifiRadioHopsTests(unittest.TestCase):
    def test_exact_native_message_id_receiver_event_and_direction(self):
        for bad in (False, True):
            with self.subTest(wrong_ssid=bad):
                result = verify(fake_native_radio_log(wrong_ssid=bad), bad)
                # The real integration harness persists full JSON. A Decimal
                # leak used to pass the radio proof but fail the report write.
                self.assertEqual(json.loads(json.dumps(result)), result)
                self.assertEqual(result["wirelessSignalSends"], 4)
                self.assertEqual(result["receiverModuleEventArrivals"], 4)
                self.assertTrue(result["kernelRadioDispatchVerified"])
                self.assertFalse(result["macFrameDecodingVerified"])
                self.assertFalse(result["airPropagationInPhysicalWorldVerified"])
                self.assertFalse(result["wpaAuthenticationVerified"])
                self.assertEqual(len(result["managementCausalChain"]), 0 if bad else 4)
                self.assertEqual(result["ssidMismatch"], bad)
                if bad:
                    self.assertEqual(result["signalNameCounts"], {"ProbeReq": 4})
                else:
                    self.assertEqual(result["managementCausalChain"][0]["messageName"],
                                     "Auth")
                    self.assertEqual(result["managementCausalChain"][-1]["messageName"],
                                     "AssocResp-OK")

    def test_rejects_spoofed_receiver_wrong_path_wrong_gate_and_missing_event(self):
        source = fake_native_radio_log()
        replacements = (
            (b"E # 2 t 0.100010 m 7 ce 1 msg 100",
             b"E # 2 t 0.100010 m 5 ce 1 msg 100"),  # own-radio spoof
            (b"E # 2 t 0.100010 m 7 ce 1 msg 100",
             b"E # 2 t 0.100010 m 7 ce 0 msg 100"),
            (b"E # 2 t 0.100010 m 7 ce 1 msg 100",
             b"E # 2 t 0.100011 m 7 ce 1 msg 100"),
            (b"SD sm 5 dm 3 dg 20", b"SD sm 5 dm 2 dg 20"),
            (b"SH sm 6 sg 21", b"SH sm 3 sg 20"),
            (b"am 7 ag 22", b"am 5 ag 22"),
            (b"pid 6 n radio", b"pid 4 n radio"),
            (b"pid 3 n wlan[0]", b"pid 2 n wlan[0]"),
            (b"n Auth l 408", b"n FakeAuth l 408"),
            (b"SE e 0 c 0 m done", b""),
        )
        for before, after in replacements:
            with self.subTest(before=before):
                self.assertIn(before, source)
                with self.assertRaises(ValueError):
                    verify(source.replace(before, after, 1))

    def test_negative_scan_control_cannot_contain_association_or_authentication(self):
        negative = fake_native_radio_log(wrong_ssid=True)
        for before, after in (
            (b"n ProbeReq l 408", b"n Auth l 408"),
            (b"n ProbeReq l 408", b"n Assoc l 408"),
        ):
            # Both original BS and original ES names must agree; the
            # mutated native trace is rejected regardless of fake identity.
            with self.subTest(kind=after):
                with self.assertRaises(ValueError):
                    verify(negative.replace(before,after),True)
        with self.assertRaises(ValueError):
            verify(negative.replace(b"SD sm 5 dm 3 dg 20",
                                    b"SD sm 5 dm 3 dg 0"),True)

    def test_engine_harness_rejects_disabling_or_omitting_cable_policy(self):
        # The default remains positive verified cable-hops for all
        # preexisting integration callers. Negative radio-only fixtures
        # may demand zero wired crossings, never a generic bypass.
        for record_eventlog, cable_policy in (
            (False, "require-absent"),
            (True, "skip"),
            (True, "optional"),
        ):
            with self.subTest(policy=cable_policy):
                with self.assertRaises(ValueError):
                    _verified_case(
                        "must-never-start", {}, {}, output=Path("/nonexistent"),
                        engine_root=Path("/nonexistent"),
                        inventory_path=Path("/nonexistent"),
                        timeout=1, record_eventlog=record_eventlog,
                        eventlog_cable_policy=cable_policy,
                    )

    def test_rejects_missing_stale_or_unbounded_native_log(self):
        positive=fake_native_radio_log()
        with self.assertRaises(ValueError):
            verify(b"x" * (16 * 1024 * 1024 + 1))
        with self.assertRaises(ValueError):
            verify(b"\xff" + positive)
        with self.assertRaises(ValueError):
            verify(positive.replace(b"SB ov",b"MB ov",1))
        with self.assertRaises(ValueError):
            verify(positive.replace(b"0.200010",b"0.099",1))
        with self.assertRaises(ValueError):
            verify(positive.replace(b"E # 3",b"E # 2",1))
        with self.assertRaises(ValueError):
            verify(positive.replace(b"GC m 3 g 20", b"GC m 3 g 21",1))
        with self.assertRaises(ValueError):
            verify(positive.replace(b"n wlan[0]",b"n wlan[3]",1))
        with self.assertRaises(ValueError):
            verify(positive, bad=True)
        with self.assertRaises(ValueError):
            verify(fake_native_radio_log(wrong_ssid=True),bad=False)


if __name__ == "__main__":
    unittest.main()
