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


def pcap(*frames: bytes, linktype=105) -> bytes:
    result=struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,linktype)
    for i,frame in enumerate(frames):
        result+=struct.pack("<IIII",i+5,10,len(frame),len(frame))+frame
    return result


class VerifiedWifiArpPcapTests(unittest.TestCase):
    def test_exact_native_dlt105_arp_request_and_reply_bytes(self):
        raw=pcap(frame_arp(to_ds=True),frame_arp(reply=True,from_ds=True))
        parsed=inspect_ieee80211_arp_bytes(raw)
        self.assertEqual(json.loads(json.dumps(parsed)),parsed)
        self.assertEqual(parsed["originalArpDataFrames"],2)
        self.assertTrue(parsed["original80211FrameFcsVerified"])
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
        wifi = inspect_ieee80211_arp_bytes(
            pcap(frame_arp(to_ds=True), frame_arp(reply=True, from_ds=True)))
        proof = compare_native_wifi_arp_captures(
            {"host-a": wifi, "access-point": wifi}, wrong_ssid=False)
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
