"""Static adversarial tests of bounded *byte-level* IEEE 802.11 PCAP decode."""
from __future__ import annotations

import struct
import unittest
import hashlib
import tempfile
from pathlib import Path

from sim.pcap_wifi import inspect_ieee80211_pcap, verify_native_wifi_captures
from sim.pcap import verify_pcap_capture_set

STA = bytes.fromhex("021122334455")
AP = bytes.fromhex("02aabbccddee")
BCAST = bytes.fromhex("ffffffffffff")


def make_frame(subtype: int, receiver: bytes = AP, transmitter: bytes = STA,
               bssid: bytes = AP, payload: bytes = b"\x00" * 10) -> bytes:
    fc = subtype << 4  # IEEE 802.11 management type, protocol version 0
    return (struct.pack("<HH", fc, 0) + receiver + transmitter + bssid
            + struct.pack("<H", 0x10) + payload)


def make_pcap(*frames: bytes, linktype: int = 105, endian: str = "<") -> bytes:
    result = struct.pack(endian + "IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)
    for i, frame in enumerate(frames):
        result += struct.pack(endian + "IIII", i+1, 1500, len(frame), len(frame)) + frame
    return result


class NativeWifiPcapTests(unittest.TestCase):
    def test_decodes_real_rfc_80211_header_byte_offsets_with_bounded_records(self):
        raw = make_pcap(make_frame(4, BCAST), make_frame(11),
                        make_frame(0), make_frame(1, STA, AP))
        result = inspect_ieee80211_pcap(raw)
        self.assertEqual(result["claim"], "NATIVE_INET_IEEE80211_MANAGEMENT_HEADER_BYTES_ONLY")
        self.assertEqual(result["pcapLinkType"], 105)
        self.assertEqual(result["packetCount"], 4)
        self.assertEqual(result["subtypeCounts"], {
            "probe-request": 1, "authentication": 1,
            "association-request": 1, "association-response": 1})
        frame = result["sampleFrames"][2]
        self.assertEqual(frame["transmitterMAC"], "02:11:22:33:44:55")
        self.assertEqual(frame["receiverMAC"], "02:aa:bb:cc:dd:ee")
        self.assertEqual(frame["bssidMAC"], "02:aa:bb:cc:dd:ee")
        self.assertEqual(frame["sequenceNumber"], 1)
        self.assertEqual(frame["rawFrameHex"], make_frame(0).hex())
        self.assertTrue(frame["fullFrameRecorded"])
        self.assertFalse(result["captureDirectionVerified"])
        self.assertFalse(result["airDeliveryVerified"])
        self.assertFalse(result["wpaAuthenticationVerified"])

    def test_rejects_non_wifi_linktype_wrong_global_header_and_truncations(self):
        valid = make_pcap(make_frame(0))
        for candidate in (
            make_pcap(make_frame(0), linktype=1),
            valid[:23], valid[:-1], valid + b"\x00",
            valid.replace(b"\xd4\xc3\xb2\xa1", b"\x12\x34\x56\x78", 1),
            make_pcap(make_frame(0)[:12]),
            make_pcap(),
            valid[:24] + struct.pack("<IIII", 1, 1000000, 34, 34) + make_frame(0),
            valid[:24] + struct.pack("<IIII", 1, 10, 10, 9) + make_frame(0),
            valid[:24] + struct.pack("<IIII", 1, 10, 100000, 100000) + make_frame(0),
            valid[:24] + struct.pack("<IIII", 1, 10, 24, 24) + b"\xff"*24,
        ):
            with self.subTest(candidate_size=len(candidate)):
                with self.assertRaises(ValueError):
                    inspect_ieee80211_pcap(candidate)

    def test_big_endian_pcap_and_broadcast_mac_are_decoded_exactly(self):
        result=inspect_ieee80211_pcap(make_pcap(make_frame(8, BCAST, AP),endian=">"))
        self.assertEqual(result["subtypeCounts"], {"beacon": 1})
        self.assertEqual(result["sampleFrames"][0]["receiverMAC"],"ff:ff:ff:ff:ff:ff")
        self.assertEqual(result["sampleFrames"][0]["transmitterMAC"],"02:aa:bb:cc:dd:ee")

    def test_non_management_data_frame_does_not_count_as_association(self):
        # 802.11 data type 2: bits [3:2] = 2 => frame control 0x0008.
        frame=bytearray(make_frame(0))
        frame[:2]=b"\x08\x00"
        with self.assertRaisesRegex(ValueError,"no native IEEE"):
            inspect_ieee80211_pcap(make_pcap(bytes(frame)))


    def test_runner_owned_source_bound_wifi_captures_replay_exact_bytes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            results=root/"results"
            results.mkdir()
            paths = [
                "results/sim-wifi-" + "0"*20 + ".pcap",
                "results/sim-wifi-" + "1"*20 + ".pcap",
            ]
            captures = [
                {"sourceModuleId": owner, "interfaceIndex": 0,
                 "engineInterfaceModule": "SimNetwork_proof."+name+".wlan[0]",
                 "relativePath": path}
                for owner,name,path in zip(
                    ("host-a","access-point"),("hostA","accessPoint"),paths)
            ]
            original = make_pcap(make_frame(4,BCAST),make_frame(0))
            hashes={}
            for path in paths:
                (root/path).write_bytes(original)
                hashes[path]=hashlib.sha256(original).hexdigest()
            verified=verify_native_wifi_captures(root,captures,hashes)
            self.assertEqual(len(verified),2)
            self.assertEqual(verified[0]["observations"]["subtypeCounts"][
                "association-request"],1)
            self.assertEqual(
                verify_pcap_capture_set(
                    root, [], hashes, allowed_wifi_paths=tuple(paths)), [])
            for invalid in (
                ("results/extra.pcap",),
                (paths[0], paths[0]),
                ("results/sim-wifi-"+"z"*20+".pcap",),
            ):
                with self.subTest(extra=invalid):
                    with self.assertRaises(ValueError):
                        verify_pcap_capture_set(
                            root, [], hashes, allowed_wifi_paths=invalid)
            (root/paths[1]).write_bytes(original + b"\x00")
            with self.assertRaises(ValueError):
                verify_native_wifi_captures(root,captures,hashes)
            (root/paths[1]).write_bytes(original)
            hashes[paths[1]]="f"*64
            with self.assertRaises(ValueError):
                verify_native_wifi_captures(root,captures,hashes)



if __name__ == "__main__":
    unittest.main()
