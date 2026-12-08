"""Adversarial DLT105 802.11 LLC/SNAP RFC826 raw-octet decoder tests."""
from __future__ import annotations

import ipaddress
import json
import struct
import unittest
import zlib

from sim.verified_wifi_arp_pcap import (
    inspect_ieee80211_arp_bytes, compare_native_wifi_arp_captures,
    summarize_native_wifi_capture_provenance,
    verify_arp_cross_medium_temporal_order,
)

STA=bytes.fromhex("0aaa00000001")
AP=bytes.fromhex("0aaa00000002")
WIRED=bytes.fromhex("0aaa00000004")
BCAST=bytes.fromhex("ffffffffffff")
LLC=bytes.fromhex("aaaa030000000806")


def with_fcs(body: bytes) -> bytes:
    return body + zlib.crc32(body).to_bytes(4, "little")


def arp_packet(*, reply: bool=False) -> bytes:
    a,b = (("10.0.0.2","10.0.0.1") if reply
           else ("10.0.0.1","10.0.0.2"))
    # Independent wired host's RFC826 sender is NOT the AP's own MAC.
    # INET 4.7 downlink still records AP in 802.11 Address3.
    mac_a,mac_b = ((WIRED,STA) if reply else (STA,b"\x00"*6))
    return (struct.pack("!HHBBH",1,0x0800,6,4,2 if reply else 1)
            + mac_a + ipaddress.IPv4Address(a).packed
            + mac_b + ipaddress.IPv4Address(b).packed)


def frame_arp(*, reply=False, to_ds=False, from_ds=False) -> bytes:
    flags=(0x0100 if to_ds else 0)|(0x0200 if from_ds else 0)
    ctrl=0x0008|flags
    header=struct.pack("<HH",ctrl,0)
    if to_ds and from_ds:
        # WDS: addr1=RA, addr2=TA, addr3=DA, addr4=SA; no BSSID.
        addresses=(AP,STA,BCAST,STA)
    elif to_ds:
        # Station -> AP: addr1=BSSID, addr2=SA, addr3=DA.
        addresses=(AP,STA,BCAST)
    elif from_ds:
        # AP -> station: addr1=DA, addr2=BSSID, addr3=SA.
        addresses=(STA,AP,AP if reply else STA)
    else:
        addresses=(STA if reply else BCAST,
                   AP if reply else STA,AP)
    # Sequence Control precedes address4 in a WDS four-address header.
    header += b"".join(addresses[:3])
    header += b"\x10\x00"
    if len(addresses)==4:
        header += addresses[3]
    return with_fcs(header + LLC + arp_packet(reply=reply))


def qos_frame(original: bytes, *, qos_control: int = 0,
              ht_control: bool = False, body: bytes | None = None) -> bytes:
    """Rebuild a 3-/4-address native frame with real QoS bytes and CRC32."""
    frame = original[:-4]
    ctrl = int.from_bytes(frame[:2], "little")
    if (ctrl >> 4) & 0xF:
        raise ValueError("synthetic QoS test source must be plain Data")
    ctrl |= 0x0080  # Data subtype=8, QoS Data
    if ht_control:
        ctrl |= 0x8000  # Order / HT Control present on QoS Data
    extra_address = 6 if ctrl & 0x0300 == 0x0300 else 0
    offset = 24 + extra_address
    payload = frame[offset:] if body is None else body
    raw = (ctrl.to_bytes(2, "little") + frame[2:offset]
           + struct.pack("<H", qos_control)
           + (b"\x00" * 4 if ht_control else b"")
           + payload)
    return with_fcs(raw)


def pcap(*frames: bytes, linktype=105, start_seconds=5) -> bytes:
    result=struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,linktype)
    for i,frame in enumerate(frames):
        result+=struct.pack("<IIII",i+start_seconds,10,len(frame),len(frame))+frame
    return result


class VerifiedWifiArpPcapTests(unittest.TestCase):
    def test_exact_native_dlt105_arp_request_and_reply_bytes(self):
        raw=pcap(frame_arp(to_ds=True),frame_arp(reply=True,from_ds=True))
        parsed=inspect_ieee80211_arp_bytes(raw)
        self.assertEqual(json.loads(json.dumps(parsed)),parsed)
        self.assertEqual(parsed["originalArpDataFrames"],2)
        self.assertTrue(parsed["original80211FrameFcsVerified"])
        self.assertTrue(parsed["original80211RecordTimeOrderVerified"])
        self.assertEqual(parsed["nativeFcsValidatedFrameCount"],2)
        self.assertEqual(parsed["arpOpcodeCounts"],{"request":1,"reply":1})
        request,reply=parsed["arpObservations"]
        self.assertEqual(request["sourceIpv4"],"10.0.0.1")
        self.assertEqual(request["targetIpv4"],"10.0.0.2")
        self.assertEqual(reply["sourceIpv4"],"10.0.0.2")
        self.assertEqual(reply["targetIpv4"],"10.0.0.1")
        self.assertEqual(request["rawSnapHeaderHex"],LLC.hex())
        self.assertEqual(request["rawArpHex"],arp_packet().hex())
        self.assertEqual(request["toDistributionSystem"],True)
        self.assertEqual(reply["fromDistributionSystem"],True)
        compared=compare_native_wifi_arp_captures(
            {"host-a":parsed,"access-point":parsed},wrong_ssid=False)
        self.assertEqual(compared["perCaptureArpFrameCounts"],
                         {"host-a":2,"access-point":2})
        self.assertEqual(len(compared["headerCandidates"]),1)
        self.assertTrue(compared["allSourceBound80211FrameFcsVerified"])
        self.assertTrue(compared["allSourceBound80211RecordTimeOrderVerified"])
        real=compared["headerCandidates"][0]
        self.assertEqual(real["observedAp80211Address3"],
                         ":".join(f"{p:02x}" for p in AP))
        self.assertEqual(real["observedOriginalArpSenderMac"],
                         ":".join(f"{p:02x}" for p in WIRED))
        self.assertTrue(real["inet47ApAddress3UsesApMac"])
        self.assertFalse(real["ethernetOriginMacPreservedIn80211Address3"])
        self.assertTrue(real["arpPayloadOriginMacPreserved"])
        self.assertFalse(compared["transparent80211SourceMacFidelityVerified"])
        self.assertTrue(compared["pinnedInet47ApAddress3RewritingObserved"])
        self.assertFalse(compared["arpRequestReplyCausallyPaired"])
        self.assertFalse(compared["wirelessPacketPathVerified"])

    def test_80211_address_roles_follow_distribution_system_bits(self):
        raw=pcap(frame_arp(to_ds=True), frame_arp(reply=True,from_ds=True),
                 frame_arp(), frame_arp(to_ds=True,from_ds=True))
        frames=inspect_ieee80211_arp_bytes(raw)["arpObservations"]
        uplink,downlink,ibss,wds=frames
        def mac(value):
            return ":".join(f"{part:02x}" for part in value)
        self.assertEqual(uplink["receiverMac80211"],mac(AP))
        self.assertEqual(uplink["transmitterMac80211"],mac(STA))
        self.assertEqual(uplink["sourceMac80211"],mac(STA))
        self.assertEqual(uplink["destinationMac80211"],mac(BCAST))
        # addr3 is a broadcast destination here, not the BSSID.
        self.assertEqual(uplink["bssidMac80211"],mac(AP))
        self.assertEqual(downlink["sourceMac80211"],mac(AP))
        self.assertEqual(downlink["destinationMac80211"],mac(STA))
        self.assertEqual(downlink["bssidMac80211"],mac(AP))
        self.assertEqual(ibss["bssidMac80211"],mac(AP))
        self.assertEqual(ibss["destinationMac80211"],mac(BCAST))
        self.assertIsNone(wds["bssidMac80211"])
        self.assertEqual(wds["sourceMac80211"],mac(STA))
        self.assertEqual(wds["destinationMac80211"],mac(BCAST))

    def test_pinned_inet47_ap_rewrites_address3_but_preserves_original_arp_payload(self):
        # The real AP source C++ assigns fromDS Address3=mib->address
        # unconditionally, unlike transparent original source forwarding.
        raw=pcap(frame_arp(to_ds=True),frame_arp(reply=True,from_ds=True))
        parsed=inspect_ieee80211_arp_bytes(raw)
        req,rep=parsed["arpObservations"]
        self.assertEqual(req["sourceMac80211"],req["arpSourceMac"])
        self.assertEqual(rep["sourceMac80211"],rep["bssidMac80211"])
        self.assertNotEqual(rep["sourceMac80211"],rep["arpSourceMac"])
        self.assertEqual(rep["arpSourceMac"],
                         ":".join(f"{p:02x}" for p in WIRED))
        proof=compare_native_wifi_arp_captures(
            {"host-a":parsed,"access-point":parsed},wrong_ssid=False)
        self.assertFalse(proof["transparent80211SourceMacFidelityVerified"])

        # A purported AP identity with unconnected Address3 must not pass.
        fake=bytearray(frame_arp(reply=True,from_ds=True))
        fake[16:22]=bytes.fromhex("0aaa000000ff")
        invalid=inspect_ieee80211_arp_bytes(
            pcap(frame_arp(to_ds=True),with_fcs(bytes(fake[:-4]))))
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a":invalid,"access-point":invalid},wrong_ssid=False)

        # A hypothetical transparent IEEE 802.11 bridge can preserve
        # original source; but that is NOT the observed pinned INET 4.7
        # behavior and must not be used as evidence for this exact model.
        transparent=bytearray(frame_arp(reply=True,from_ds=True))
        transparent[16:22]=WIRED
        not_current=inspect_ieee80211_arp_bytes(
            pcap(frame_arp(to_ds=True),with_fcs(bytes(transparent[:-4]))))
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a":not_current,"access-point":not_current},wrong_ssid=False)

    def test_capture_sha_provenance_does_not_double_count_identical_pcap(self):
        same = summarize_native_wifi_capture_provenance({
            "host-a": "a" * 64, "access-point": "a" * 64,
        })
        self.assertEqual(same["distinctRawByteStreams"], 1)
        self.assertTrue(same["sourceBoundCapturesByteIdentical"])
        self.assertFalse(same["independent80211ReceiverObservationVerified"])
        self.assertFalse(same["radioPacketIdentityJoinedToCaptures"])
        distinct = summarize_native_wifi_capture_provenance({
            "host-a": "a" * 64, "access-point": "b" * 64,
        })
        self.assertEqual(distinct["distinctRawByteStreams"], 2)
        self.assertFalse(distinct["sourceBoundCapturesByteIdentical"])
        # Two different byte streams still do not establish receiver-side
        # packet identity or independent PHY reception.
        self.assertFalse(distinct["independent80211ReceiverObservationVerified"])
        for invalid in (
            {}, {"host-a": "a" * 64},
            {"host-a": "A" * 64, "access-point": "a" * 64},
            {"host-a": "a" * 64, "access-point": "z" * 64},
            {"host-a": "a" * 63, "access-point": "a" * 64},
            {"host-a": "a" * 64, "access-point": "a" * 64, "rogue": "a" * 64},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                summarize_native_wifi_capture_provenance(invalid)

    def test_reversed_timestamps_do_not_make_an_arp_request_reply_exchange(self):
        reversed_capture = inspect_ieee80211_arp_bytes(
            pcap(frame_arp(reply=True, from_ds=True), frame_arp(to_ds=True)))
        self.assertEqual(reversed_capture["originalArpDataFrames"], 2)
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a": reversed_capture, "access-point": reversed_capture},
                wrong_ssid=False)

    def test_no_arp_data_on_negative_ssid_does_not_fake_protocol_proof(self):
        beacon=bytes.fromhex("80000000")+BCAST+AP+AP+b"\x00\x00"+b"\x00"*10
        parsed=inspect_ieee80211_arp_bytes(pcap(with_fcs(beacon)))
        self.assertEqual(parsed["originalArpDataFrames"],0)
        verified=compare_native_wifi_arp_captures(
            {"host-a":parsed,"access-point":parsed},wrong_ssid=True)
        self.assertEqual(verified["headerCandidates"],[])
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a":inspect_ieee80211_arp_bytes(pcap(frame_arp())),
                 "access-point":parsed},wrong_ssid=True)

    def test_all_native_wlan_records_must_be_monotonic_not_only_arp_pair(self):
        # The request/reply times can remain 5 -> 7 seconds while a
        # non-ARP management frame between them has an impossible
        # earlier timestamp. All FCS are real and valid; the change
        # is *only* to an original PCAP record timestamp.
        beacon = with_fcs(bytes.fromhex("80000000") + BCAST + AP + AP
                          + b"\x00\x00" + b"\x00" * 10)
        request, reply = frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)
        good = pcap(request, beacon, reply)
        observed = inspect_ieee80211_arp_bytes(good)
        self.assertEqual(observed["originalArpDataFrames"], 2)
        self.assertTrue(observed["original80211RecordTimeOrderVerified"])
        second_header = 24 + 16 + len(request)
        altered = bytearray(good)
        struct.pack_into("<II", altered, second_header, 4, 10)
        # Native bytes and all original 802.11 FCSs are unchanged.
        self.assertEqual(altered[second_header+16:],
                         good[second_header+16:])
        with self.assertRaisesRegex(ValueError, "nonmonotonic original INET Wi-Fi"):
            inspect_ieee80211_arp_bytes(bytes(altered))
        # Equal simTime on two consecutive events is permitted.
        struct.pack_into("<II", altered, second_header, 5, 10)
        self.assertTrue(inspect_ieee80211_arp_bytes(
            bytes(altered))["original80211RecordTimeOrderVerified"])

    def test_wrong_ssid_management_recorder_timestamp_regression_fails_closed(self):
        beacon = with_fcs(bytes.fromhex("80000000") + BCAST + AP + AP
                          + b"\x00\x00" + b"\x00" * 10)
        good = pcap(beacon, beacon)
        checked = inspect_ieee80211_arp_bytes(good)
        self.assertEqual(checked["originalArpDataFrames"], 0)
        self.assertTrue(checked["original80211RecordTimeOrderVerified"])
        second_header = 24 + 16 + len(beacon)
        changed = bytearray(good)
        struct.pack_into("<II", changed, second_header, 3, 10)
        with self.assertRaisesRegex(ValueError, "nonmonotonic original INET Wi-Fi"):
            inspect_ieee80211_arp_bytes(bytes(changed))
        import copy
        for wrong_ssid in (False, True):
            with self.subTest(wrong_ssid=wrong_ssid):
                data = checked if wrong_ssid else inspect_ieee80211_arp_bytes(
                    pcap(frame_arp(to_ds=True),
                         frame_arp(reply=True, from_ds=True)))
                second_owner = copy.deepcopy(data)
                second_owner["original80211RecordTimeOrderVerified"] = False
                with self.assertRaisesRegex(ValueError, "record time order"):
                    compare_native_wifi_arp_captures(
                        {"host-a": data, "access-point": second_owner},
                        wrong_ssid=wrong_ssid)

    def test_real_native_80211_frame_fcs_and_negative_management_control(self):
        import copy
        req, rep = frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)
        for frame in (req, rep):
            self.assertEqual(int.from_bytes(frame[-4:], "little"),
                             zlib.crc32(frame[:-4]))
        valid = inspect_ieee80211_arp_bytes(pcap(req, rep))
        self.assertEqual(valid["nativeFcsValidatedFrameCount"], 2)
        self.assertTrue(valid["original80211FrameFcsVerified"])
        for entry in ("host-a", "access-point"):
            broken = copy.deepcopy(valid)
            broken["original80211FrameFcsVerified"] = False
            captures = {"host-a": valid, "access-point": valid}
            captures[entry] = broken
            with self.assertRaisesRegex(ValueError, "verified original frame FCS"):
                compare_native_wifi_arp_captures(captures, wrong_ssid=False)

        # A negative SSID's management frames also have to pass native
        # FCS validation. Corrupting a non-ARP header must not become
        # a spurious 'zero ARP' observation.
        beacon = bytes.fromhex("80000000") + BCAST + AP + AP + b"\x00\x00" + b"\x00" * 10
        valid_beacon = with_fcs(beacon)
        negative = inspect_ieee80211_arp_bytes(pcap(valid_beacon))
        self.assertEqual(negative["originalArpDataFrames"], 0)
        self.assertTrue(negative["original80211FrameFcsVerified"])
        changed = bytearray(valid_beacon)
        changed[10] ^= 0x01
        with self.assertRaisesRegex(ValueError, "FCS CRC32"):
            inspect_ieee80211_arp_bytes(pcap(bytes(changed)))

    def test_mutated_original_80211_octets_or_fcs_cannot_pass_as_arp(self):
        original = frame_arp(to_ds=True)
        for label, offset in (
            ("80211 sender address", 10),
            ("LLC SNAP protocol byte", 30),
            ("RFC826 sender MAC", 24 + 8 + 8),
            ("RFC826 sender IPv4", 24 + 8 + 14),
            ("trailing original FCS", len(original) - 1),
        ):
            with self.subTest(label=label):
                changed = bytearray(original)
                changed[offset] ^= 0x01
                with self.assertRaisesRegex(ValueError, "FCS CRC32"):
                    inspect_ieee80211_arp_bytes(pcap(bytes(changed)))
        # A complete correctly CRC-protected packet cannot be
        # represented by a snaplen-truncated capture.
        raw = bytearray(pcap(original))
        struct.pack_into("<I", raw, 24 + 12, len(original) + 1)
        with self.assertRaisesRegex(ValueError, "truncated"):
            inspect_ieee80211_arp_bytes(bytes(raw))

    def test_nonaggregate_qos_data_and_four_address_ht_control_are_decoded(self):
        # A valid QoS Data MPDU with A-MSDU Present = 0 does contain
        # a flat LLC/SNAP MSDU. Its two-byte QoS Control must be
        # accounted for; four-address frames shift that field by six.
        frames = (
            qos_frame(frame_arp(to_ds=True), qos_control=0x0004),
            qos_frame(frame_arp(reply=True, from_ds=True),
                      qos_control=0x0003, ht_control=True),
            qos_frame(frame_arp(to_ds=True, from_ds=True),
                      qos_control=0x0011),
        )
        parsed = inspect_ieee80211_arp_bytes(pcap(*frames))
        self.assertEqual(parsed["originalArpDataFrames"], 3)
        self.assertEqual(parsed["nativeFcsValidatedFrameCount"], 3)
        self.assertEqual(parsed["arpOpcodeCounts"], {"request": 2, "reply": 1})
        self.assertEqual([x["rawArpHex"] for x in parsed["arpObservations"]],
                         [arp_packet().hex(), arp_packet(reply=True).hex(),
                          arp_packet().hex()])
        self.assertIsNone(parsed["arpObservations"][2]["bssidMac80211"])

    def test_crc_valid_qos_amsdu_must_not_look_like_flat_arp(self):
        # Even if the body contains an ARP-looking raw LLC/SNAP header,
        # QoS Control bit 7 means the payload is A-MSDU, NOT a flat MSDU.
        # The older parser misclassified this as valid original ARP.
        original = frame_arp(to_ds=True)
        for label, frame in (
            ("fake flat ARP", qos_frame(original, qos_control=0x0080)),
            ("four-address with HT Control",
             qos_frame(frame_arp(to_ds=True, from_ds=True),
                       qos_control=0x0080, ht_control=True)),
        ):
            with self.subTest(label=label):
                self.assertEqual(int.from_bytes(frame[-4:], "little"),
                                 zlib.crc32(frame[:-4]))
                with self.assertRaisesRegex(ValueError, "A-MSDU aggregate"):
                    inspect_ieee80211_arp_bytes(pcap(frame))

    def test_real_amsdu_subframe_must_not_be_misreported_as_zero_arp(self):
        # A-MSDU begins with 6-byte destination, 6-byte source and
        # 2-byte network-order MSDU length BEFORE its nested LLC/SNAP.
        # Without a subframe decoder it must never be treated as an
        # absence-of-ARP observation by the negative-SSID proof.
        msdu = LLC + arp_packet()
        aggregate_subframe = BCAST + STA + struct.pack("!H", len(msdu)) + msdu
        aggregate = qos_frame(frame_arp(to_ds=True), qos_control=0x0080,
                              body=aggregate_subframe)
        self.assertEqual(int.from_bytes(aggregate[-4:], "little"),
                         zlib.crc32(aggregate[:-4]))
        for frames in ((aggregate,),
                       (frame_arp(to_ds=True), aggregate,
                        frame_arp(reply=True, from_ds=True))):
            with self.subTest(frame_count=len(frames)), self.assertRaisesRegex(
                    ValueError, "A-MSDU aggregate"):
                inspect_ieee80211_arp_bytes(pcap(*frames))

    def test_opaque_or_fragmented_data_without_snap_fails_closed(self):
        # Valid CRC32 cannot make protected data plaintext-decodable;
        # nor can a noninitial fragment with its SNAP header elsewhere
        # be counted as zero ARP in the negative-SSID proof.
        original = frame_arp(to_ds=True)[:-4]
        for label, ctrl_bit, fragment in (
            ("protected opaque data", 0x4000, 0),
            ("first fragment with more fragments", 0x0400, 0),
            ("noninitial fragment", 0, 2),
        ):
            with self.subTest(label=label):
                raw = bytearray(original)
                ctrl = int.from_bytes(raw[:2], "little") | ctrl_bit
                raw[:2] = ctrl.to_bytes(2, "little")
                raw[22] = (raw[22] & 0xF0) | fragment
                raw[24:32] = b"\x17" * 8  # NO recognizable SNAP
                frame = with_fcs(bytes(raw))
                self.assertEqual(int.from_bytes(frame[-4:], "little"),
                                 zlib.crc32(frame[:-4]))
                with self.assertRaisesRegex(ValueError,
                                             "protected/fragmented"):
                    inspect_ieee80211_arp_bytes(pcap(frame))

    def test_protected_fragmented_and_null_data_headers_do_not_forge_plaintext_arp(self):
        req = frame_arp(to_ds=True)
        for label, ctrl_bit, fragment in (
            ("more fragments", 0x0400, 0),
            ("protected data", 0x4000, 0),
            ("non-initial fragment", 0, 1),
            ("null data subtype", 0x0040, 0),
        ):
            with self.subTest(label=label):
                raw = bytearray(req[:-4])
                raw[0:2] = (int.from_bytes(raw[:2], "little") | ctrl_bit).to_bytes(2, "little")
                if fragment:
                    raw[22] = (raw[22] & 0xF0) | fragment
                # Deliberately VALID FCS: the rejection must come from
                # 802.11 semantic guards, not CRC mismatch.
                self.assertEqual(
                    int.from_bytes(with_fcs(bytes(raw))[-4:], "little"),
                    zlib.crc32(bytes(raw)))
                with self.assertRaisesRegex(ValueError, "protected/fragmented/null-data"):
                    inspect_ieee80211_arp_bytes(pcap(with_fcs(bytes(raw))))

    def test_corrupted_80211_header_snap_arp_and_truncated_record_fail(self):
        req=frame_arp(to_ds=True)
        good=pcap(req)
        for changed in (
            pcap(req,linktype=1),
            good[:22],
            good[:-1],
            good+b"\x00",
            pcap(req[:12]),
            pcap(req[:32]),
            good.replace(LLC, bytes.fromhex("aaaa030000000806")[:-1]+b"\x05",1)
                .replace(b"\x08\x06",b"\x08\x06",1),
            good.replace(b"\xd4\xc3\xb2\xa1",b"\x02\x00\x02\x00",1),
            pcap(req[:24]+LLC+b"\x00"*28),
            good[:24]+struct.pack("<IIII",5,1000000,len(req),len(req))+req,
        ):
            with self.subTest(length=len(changed)):
                if changed == good: continue
                try:
                    parsed=inspect_ieee80211_arp_bytes(changed)
                except ValueError:
                    pass
                else:
                    # A different valid EtherType is not an ARP packet;
                    # that's okay only if no ARP claim was emitted.
                    self.assertEqual(parsed["originalArpDataFrames"],0)

    def test_unrelated_mac_modes_and_bssid_mismatch_do_not_pass_as_ap_bridge(self):
        rogue=bytes.fromhex("0aaa000000ff")
        good_req=frame_arp(to_ds=True)
        good_reply=frame_arp(reply=True,from_ds=True)
        bad_bssid=bytearray(good_reply)
        bad_bssid[10:16]=rogue  # FromDS transmitter/BSSID, not source.
        bad_station=bytearray(good_req)
        bad_station[10:16]=rogue  # ToDS source differs from RFC826 sender.
        for req,reply in (
            (frame_arp(),good_reply),  # non-DS cannot be station->AP
            (good_req,frame_arp(reply=True,to_ds=True)),  # reply not AP->STA
            (good_req,with_fcs(bytes(bad_bssid[:-4]))),
            (with_fcs(bytes(bad_station[:-4])),good_reply),
        ):
            with self.subTest(req=req[:24].hex(),reply=reply[:24].hex()):
                parsed=inspect_ieee80211_arp_bytes(pcap(req,reply))
                self.assertEqual(parsed["originalArpDataFrames"],2)
                with self.assertRaises(ValueError):
                    compare_native_wifi_arp_captures(
                        {"host-a":parsed,"access-point":parsed},wrong_ssid=False)

    def test_reversed_reply_target_mac_and_wrong_module_fails_closed(self):
        req=frame_arp(to_ds=True)
        reply=bytearray(frame_arp(reply=True,from_ds=True))
        # ARP target hardware MAC offset 24-byte MAC header + 8 LLC +
        # 18 bytes into RFC826 payload.
        reply[24+8+18:24+8+24]=BCAST
        source=inspect_ieee80211_arp_bytes(
            pcap(req,with_fcs(bytes(reply[:-4]))))
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a":source,"access-point":source},wrong_ssid=False)
        with self.assertRaises(ValueError):
            compare_native_wifi_arp_captures(
                {"host-a":source,"wrong-ap":source},wrong_ssid=False)




class NativeCrossMediumArpTimelineTests(unittest.TestCase):
    EXPECTED_PORTS = {"ap-eth0": "access-point", "host-b-eth0": "host-b"}

    def fixtures(self):
        native = pcap(frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True))
        wifi_a = inspect_ieee80211_arp_bytes(native)
        wifi_ap = inspect_ieee80211_arp_bytes(native)
        proof = compare_native_wifi_arp_captures(
            {"host-a": wifi_a, "access-point": wifi_ap}, wrong_ssid=False)
        request, reply = (
            proof["headerCandidates"][0]["request"],
            proof["headerCandidates"][0]["reply"])

        def row(wlan, opcode, time, digest):
            return {
                "opcode": opcode, "rawArpHex": wlan["rawArpHex"],
                "senderMac": wlan["arpSourceMac"],
                "targetMac": wlan["arpTargetMac"],
                "senderIPv4": wlan["sourceIpv4"],
                "targetIPv4": wlan["targetIpv4"],
                "ethernetSourceMac": wlan["arpSourceMac"],
                "ethernetDestinationMac":
                    ":".join(f"{p:02x}" for p in BCAST)
                    if opcode == "request" else request["arpSourceMac"],
                "capturedBytes": 64, "originalBytes": 64,
                "vlanIds": [], "vlanTagTypes": [],
                "timeSeconds": time, "frameSha256": digest,
            }

        captures = [
            {
                "capture": {"sourcePortId": port, "sourceModuleId": owner},
                "emptyRecorderOutput": False,
                "truncatedForDisplay": False,
                "truncatedPacketRecords": 0,
                "arpFrames": 2,
                "observations": [
                    row(request, "request", "5.000100", "a" * 64),
                    row(reply, "reply", "5.000200", "b" * 64),
                ],
            }
            for port, owner in self.EXPECTED_PORTS.items()
        ]
        return proof, captures

    def checked(self, proof, captures):
        return verify_arp_cross_medium_temporal_order(
            proof, captures, expected_ports=self.EXPECTED_PORTS)

    def test_exact_native_payloads_and_order_on_both_declared_ports(self):
        proof, captures = self.fixtures()
        result = self.checked(proof, captures)
        self.assertTrue(result["crossMediumBytePayloadAgreementVerified"])
        self.assertTrue(result["crossMediumPcapTemporalOrderingVerified"])
        self.assertTrue(result["ethernetCableEndFrameBytesAgree"])
        self.assertTrue(result["nativeInfrastructureArpL2BroadcastAndUnicastEnvelopeVerified"])
        self.assertTrue(result["nativeInfrastructureEthernetArpUntaggedVerified"])
        self.assertTrue(result["bothSourceBoundWlanRecorderTimelinesVerified"])
        self.assertEqual(result["wifiRequestTimeSecondsByOwner"],
                         {"host-a": "5.000010", "access-point": "5.000010"})
        self.assertEqual(result["wifiReplyTimeSecondsByOwner"],
                         {"host-a": "6.000010", "access-point": "6.000010"})
        self.assertEqual(result["ethernetRequestTimeSecondsByPort"],
                         {"ap-eth0": "5.000100", "host-b-eth0": "5.000100"})
        for key in ("crossMediumPacketIdentityVerified",
                    "causalRadioToEthernetFrameJoinVerified",
                    "physicalCableDeliveryVerified",
                    "independent80211ReceiverObservationVerified"):
            self.assertFalse(result[key])

    def test_two_individually_plausible_but_different_wlan_recorders_fail(self):
        source = inspect_ieee80211_arp_bytes(
            pcap(frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)))
        rogue_sta = bytes.fromhex("0aaa000000ff")
        other = inspect_ieee80211_arp_bytes(pcap(
            with_fcs(frame_arp(to_ds=True)[:-4].replace(STA, rogue_sta)),
            with_fcs(frame_arp(reply=True, from_ds=True)[:-4].replace(STA, rogue_sta)),
        ))
        self.assertEqual(other["originalArpDataFrames"], 2)
        # Both independently contain legitimate req/reply candidates;
        # differing RFC826 octets cannot be treated as common evidence.
        compare_native_wifi_arp_captures(
            {"host-a": other, "access-point": other}, wrong_ssid=False)
        with self.assertRaisesRegex(ValueError, "common RFC826 payload pair"):
            compare_native_wifi_arp_captures(
                {"host-a": source, "access-point": other}, wrong_ssid=False)

    def test_common_candidate_excludes_earlier_unshared_wifi_transaction(self):
        # The host-side recorder can contain an extra, valid earlier
        # ARP exchange that the AP recorder lacks. Selecting a[0]
        # rather than the uniquely COMMON pair would silently report
        # the wrong original RFC826 sender MAC.
        rogue = bytes.fromhex("0aaa000000ff")
        req0 = bytearray(frame_arp(to_ds=True)[:-4])
        rep0 = bytearray(frame_arp(reply=True, from_ds=True)[:-4])
        req0[24+8+24:24+8+28] = ipaddress.IPv4Address("10.0.0.9").packed
        rep0[24+8+14:24+8+18] = ipaddress.IPv4Address("10.0.0.9").packed
        rep0[24+8+8:24+8+14] = rogue
        req, rep = frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)
        host = inspect_ieee80211_arp_bytes(pcap(
            with_fcs(bytes(req0)), with_fcs(bytes(rep0)), req, rep))
        ap = inspect_ieee80211_arp_bytes(pcap(req, rep))
        proof = compare_native_wifi_arp_captures(
            {"host-a": host, "access-point": ap}, wrong_ssid=False)
        common = proof["headerCandidates"][0]
        self.assertEqual(common["observedOriginalArpSenderMac"],
                         ":".join(f"{p:02x}" for p in WIRED))
        self.assertEqual(common["request"]["timeSeconds"], "7.000010")
        self.assertEqual(common["reply"]["timeSeconds"], "8.000010")
        bound = common["sourceBoundWlanHeaderCandidatesByOwner"]
        self.assertEqual(bound["host-a"]["request"]["timeSeconds"], "7.000010")
        self.assertEqual(bound["access-point"]["request"]["timeSeconds"], "5.000010")
        self.assertEqual(bound["access-point"]["reply"]["timeSeconds"], "6.000010")

    def test_duplicate_common_request_in_only_second_recorder_fails_closed(self):
        req, rep = frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)
        host = inspect_ieee80211_arp_bytes(pcap(req, rep))
        ap = inspect_ieee80211_arp_bytes(pcap(req, req, rep))
        # Two AP request observations can both be paired with the same
        # reply. The earlier implementation found one common host pair,
        # treated AP's two alternatives as 'any', and accepted it.
        with self.assertRaisesRegex(ValueError, "ambiguous repeated common"):
            compare_native_wifi_arp_captures(
                {"host-a": host, "access-point": ap}, wrong_ssid=False)

    def test_second_wifi_recorder_outside_ethernet_window_fails_closed(self):
        baseline, captures = self.fixtures()
        req, rep = frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)
        host = inspect_ieee80211_arp_bytes(pcap(req, rep))
        ap = inspect_ieee80211_arp_bytes(pcap(req, rep, start_seconds=8))
        shifted = compare_native_wifi_arp_captures(
            {"host-a": host, "access-point": ap}, wrong_ssid=False)
        self.assertEqual(shifted["headerCandidates"][0]["request"]["timeSeconds"],
                         baseline["headerCandidates"][0]["request"]["timeSeconds"])
        # Correct ARP bytes from both source-bound recorders are not
        # sufficient if the AP observes that request AFTER Ethernet.
        with self.assertRaisesRegex(ValueError, "timestamps are out of order"):
            self.checked(shifted, captures)
        ap_early = inspect_ieee80211_arp_bytes(pcap(
            req, rep, start_seconds=4))
        shifted_early = compare_native_wifi_arp_captures(
            {"host-a": host, "access-point": ap_early}, wrong_ssid=False)
        with self.assertRaisesRegex(ValueError, "timestamps are out of order"):
            self.checked(shifted_early, captures)

    def test_original_80211_request_unicast_destination_cannot_pose_as_broadcast_arp(self):
        req = bytearray(frame_arp(to_ds=True)[:-4])
        # ToDS Address3 is the final destination; the receiver Address1
        # is the unicast AP. Give ARP request a unicast Address3 while
        # leaving the RFC826 bytes untouched. Its native FCS is VALID.
        req[16:22] = STA
        modified_req = with_fcs(bytes(req))
        self.assertEqual(int.from_bytes(modified_req[-4:], "little"),
                         zlib.crc32(modified_req[:-4]))
        parsed = inspect_ieee80211_arp_bytes(pcap(
            modified_req, frame_arp(reply=True, from_ds=True)))
        self.assertEqual(parsed["originalArpDataFrames"], 2)
        self.assertEqual(parsed["arpObservations"][0]["rawArpHex"],
                         arp_packet().hex())
        self.assertEqual(parsed["arpObservations"][0]["destinationMac80211"],
                         ":".join(f"{p:02x}" for p in STA))
        with self.assertRaisesRegex(ValueError, "lack reversed ARP"):
            compare_native_wifi_arp_captures(
                {"host-a": parsed, "access-point": parsed},
                wrong_ssid=False)

    def test_ethernet_l2_unicast_broadcast_and_vlan_spoofing_fail_even_if_both_ports_match(self):
        import copy
        baseline, valid = self.fixtures()
        cases = [
            ("request made unicast", 0, "ethernetDestinationMac",
             ":".join(f"{p:02x}" for p in STA)),
            ("reply made broadcast", 1, "ethernetDestinationMac",
             ":".join(f"{p:02x}" for p in BCAST)),
            ("request incorrectly VLAN tagged", 0, "vlanIds", [100]),
            ("reply incorrectly VLAN tagged", 1, "vlanTagTypes", [0x8100]),
            ("ARP request source differs from payload", 0, "ethernetSourceMac",
             ":".join(f"{p:02x}" for p in WIRED)),
        ]
        for label, frame_idx, field, value in cases:
            with self.subTest(label=label):
                captures = copy.deepcopy(valid)
                for capture in captures:
                    capture["observations"][frame_idx][field] = value
                    # Simulate one matching new whole-frame digest at BOTH
                    # cable endpoints. Matching SHA cannot override an
                    # invalid L2 envelope in this fixture.
                    capture["observations"][frame_idx]["frameSha256"] = "c"*64
                with self.assertRaisesRegex(ValueError,
                                             "missing or ambiguous identical"):
                    self.checked(baseline, captures)

    def test_selected_wifi_candidate_l2_envelope_mutation_fails_at_cross_medium_boundary(self):
        import copy
        baseline, captures = self.fixtures()
        for opcode,field,value in (
            ("request", "destinationMac80211", ":".join(f"{p:02x}" for p in STA)),
            ("reply", "destinationMac80211", ":".join(f"{p:02x}" for p in BCAST)),
        ):
            with self.subTest(opcode=opcode,field=field):
                proof = copy.deepcopy(baseline)
                item = proof["headerCandidates"][0]
                item[opcode][field] = value
                item["sourceBoundWlanHeaderCandidatesByOwner"]["host-a"][opcode][field] = value
                item["sourceBoundWlanHeaderCandidatesByOwner"]["access-point"][opcode][field] = value
                with self.assertRaisesRegex(ValueError, "L2 envelope mismatch"):
                    self.checked(proof, captures)

    def test_second_wifi_source_owner_timestamp_and_header_mutations(self):
        import copy
        baseline, captures = self.fixtures()
        changes = [
            ("AP request after wired request", "request", "timeSeconds",
             "5.000300", "timestamps are out of order"),
            ("AP reply before wired reply", "reply", "timeSeconds",
             "5.000150", "timestamps are out of order"),
            ("AP corrupted time", "request", "timeSeconds",
             "NaN", "invalid PCAP timestamp"),
            ("AP different original bytes", "reply", "rawArpHex",
             "00"*28, "mismatched original ARP header bytes"),
            ("AP different original BSSID", "reply", "bssidMac80211",
             "ff:ff:ff:ff:ff:ff", "mismatched original ARP header bytes"),
        ]
        for label, opcode, field, value, error in changes:
            with self.subTest(label=label):
                proof = copy.deepcopy(baseline)
                owned = proof["headerCandidates"][0][
                    "sourceBoundWlanHeaderCandidatesByOwner"]
                owned["access-point"][opcode][field] = value
                with self.assertRaisesRegex(ValueError,error):
                    self.checked(proof, captures)
        proof = copy.deepcopy(baseline)
        del proof["headerCandidates"][0][
            "sourceBoundWlanHeaderCandidatesByOwner"]["access-point"]
        with self.assertRaisesRegex(ValueError,"both source-bound"):
            self.checked(proof, captures)

    def test_ethernet_byte_timing_and_identity_mutations_fail_closed(self):
        import copy
        baseline, valid = self.fixtures()
        mutations = [
            ("request before WLAN", 0, 0, "timeSeconds", "4.999999"),
            ("reply after WLAN", 1, 1, "timeSeconds", "7.000000"),
            ("wired reply before request", 1, 0, "timeSeconds", "5.000300"),
            ("nonnumeric timestamp", 0, 1, "timeSeconds", "NaN"),
            ("nanosecond-like exponent", 0, 0, "timeSeconds", "5e0"),
            ("different raw RFC826 payload", 0, 0, "rawArpHex", "00" * 28),
            ("different raw frame digest", 0, 1, "frameSha256", "c" * 64),
            ("wrong sender MAC", 0, 1, "senderMac", "ff:ff:ff:ff:ff:ff"),
            ("wrong ethernet destination", 0, 1, "ethernetDestinationMac",
             "ff:ff:ff:ff:ff:ff"),
        ]
        for label, port_idx, row_idx, key, value in mutations:
            with self.subTest(label=label):
                captures = copy.deepcopy(valid)
                captures[port_idx]["observations"][row_idx][key] = value
                with self.assertRaises(ValueError):
                    self.checked(baseline, captures)
        for label, change in (
            ("wrong interface owner", lambda c: c[0]["capture"].update(
                sourceModuleId="unexpected")),
            ("unknown interface", lambda c: c[0]["capture"].update(
                sourcePortId="wrong")),
            ("truncated recorder", lambda c: c[0].update(
                truncatedForDisplay=True)),
            ("empty recorder", lambda c: c[0].update(
                emptyRecorderOutput=True)),
            ("hidden ARP sample", lambda c: c[0].update(
                arpFrames=3)),
            ("partial packet", lambda c: c[0].update(
                truncatedPacketRecords=1)),
            ("repeated original request", lambda c: (
                c[0]["observations"].append(c[0]["observations"][0].copy()),
                c[0].update(arpFrames=3))),
        ):
            with self.subTest(label=label):
                captures = copy.deepcopy(valid)
                change(captures)
                with self.assertRaises(ValueError):
                    self.checked(baseline, captures)

    def test_negative_control_cannot_claim_positive_cross_medium_timeline(self):
        proof, captures = self.fixtures()
        proof["wrongSsid"] = True
        with self.assertRaises(ValueError):
            self.checked(proof, captures)
        proof, captures = self.fixtures()
        proof["headerCandidates"][0]["commonOriginalArpPayloadsAcrossCaptureOwnersVerified"] = False
        with self.assertRaisesRegex(ValueError, "unverified common"):
            self.checked(proof, captures)


if __name__=="__main__":
    unittest.main()
