"""Native RFC 826 candidate matching must never claim an ARP session."""
from __future__ import annotations
import ipaddress
import struct
import unittest

from sim.pcap import inspect_ethernet_pcap
from sim.pcap_arp import unique_arp_header_candidates


def frame(*, reply=False, vlan=False, sender="192.0.2.1",
          target="192.0.2.2", mac_b="020000000002"):
    a=bytes.fromhex("020000000001")
    b=bytes.fromhex(mac_b)
    eth=(a if reply else b"\xff"*6)+(b if reply else a)
    tag=(b"\x81\x00\x00\x64" if vlan else b"")+b"\x08\x06"
    arp=(struct.pack("!HHBBH",1,0x0800,6,4,2 if reply else 1)
         +(b if reply else a)
         +ipaddress.IPv4Address(target if reply else sender).packed
         +(a if reply else b"\x00"*6)
         +ipaddress.IPv4Address(sender if reply else target).packed)
    return eth+tag+arp+b"\x00"*18


def pcap(*frames):
    header=b"\xd4\xc3\xb2\xa1"+struct.pack("<HHIIII",2,4,0,0,65535,1)
    return header+b"".join(struct.pack("<IIII",10+i,i*50,len(f),len(f))+f
                           for i,f in enumerate(frames))


def check(*frames):
    return unique_arp_header_candidates(inspect_ethernet_pcap(pcap(*frames)))


class ArpHeaderCandidatesTests(unittest.TestCase):
    def test_native_request_and_reply_make_one_noncausal_candidate(self):
        result=check(frame(),frame(reply=True))
        self.assertEqual(result["uniqueHeaderCandidates"],1)
        self.assertTrue(result["comparisonComplete"])
        pair=result["observations"][0]
        self.assertEqual((pair["sourceIPv4"],pair["targetIPv4"]),
                         ("192.0.2.1","192.0.2.2"))
        self.assertEqual((pair["sourceMac"],pair["targetMac"]),
                         ("02:00:00:00:00:01","02:00:00:00:00:02"))
        self.assertNotEqual(pair["requestFrameSha256"],pair["replyFrameSha256"])
        for name in ("arpSessionVerified","requestReplyPaired",
                     "neighborMappingVerified","packetPathVerified","rttVerified"):
            self.assertFalse(result[name])

    def test_duplicates_vlan_wrong_mac_reversed_time_are_not_unique(self):
        request,reply=frame(),frame(reply=True)
        wrong_target_mac=bytearray(reply)
        wrong_target_mac[14+18] ^= 0x01
        for frames in ((request,request,reply),(request,reply,reply),
                       (frame(vlan=True),reply),(request,bytes(wrong_target_mac)),
                       (reply,request)):
            with self.subTest(count=len(frames)):
                self.assertEqual(check(*frames)["uniqueHeaderCandidates"],0)

    def test_arp_header_candidates_distinguish_8021q_from_8021ad(self):
        request=frame(vlan=True)
        reply=frame(reply=True,vlan=True)
        self.assertEqual(check(request,reply)["uniqueHeaderCandidates"],1)
        other_tpid=bytearray(reply)
        other_tpid[12:14]=b"\x88\xa8"
        self.assertEqual(check(request,bytes(other_tpid))
                         ["uniqueHeaderCandidates"],0)
        other_vid=bytearray(reply)
        other_vid[14:16]=b"\x00\xc8"
        self.assertEqual(check(request,bytes(other_vid))
                         ["uniqueHeaderCandidates"],0)
        same_vid_priority=bytearray(reply)
        same_vid_priority[14]|=0x20
        self.assertEqual(check(request,bytes(same_vid_priority))
                         ["uniqueHeaderCandidates"],1)

    def test_multicast_sender_mac_cannot_establish_normal_arp_candidate(self):
        req=bytearray(frame())
        # Both Ethernet source and ARP sender set to a multicast MAC:
        # otherwise the comparison would fail for the wrong reason.
        req[6] |= 1
        req[14+8] |= 1
        response=bytearray(frame(reply=True))
        response[0] |= 1  # Ethernet destination is the spoofed source.
        response[14+18] |= 1  # ARP target hardware MAC matches it.
        self.assertEqual(check(bytes(req),bytes(response))["uniqueHeaderCandidates"],0)

    def test_rfc5227_probe_and_announcement_not_normal_address_resolution(self):
        self.assertEqual(check(frame(sender="0.0.0.0"),frame(reply=True))
                         ["uniqueHeaderCandidates"],0)
        self.assertEqual(check(frame(sender="192.0.2.2",target="192.0.2.2"),
                               frame(reply=True))["uniqueHeaderCandidates"],0)

    def test_missing_or_inconsistent_arp_completeness_metadata_fails_closed(self):
        observed=inspect_ethernet_pcap(pcap(frame(),frame(reply=True)))
        self.assertEqual(unique_arp_header_candidates(observed)["uniqueHeaderCandidates"],1)
        for key,value in (("truncatedPacketRecords",None),
                          ("truncatedPacketRecords",-1),
                          ("arpFrames",3),
                          ("truncatedForDisplay",None)):
            with self.subTest(key=key,value=value):
                changed=dict(observed)
                if value is None:
                    changed.pop(key)
                else:
                    changed[key]=value
                candidate=unique_arp_header_candidates(changed)
                self.assertFalse(candidate["comparisonComplete"])
                self.assertEqual(candidate["uniqueHeaderCandidates"],0)

    def test_late_hidden_duplicate_and_truncated_record_fail_closed(self):
        req,reply=frame(),frame(reply=True)
        obs=inspect_ethernet_pcap(pcap(req,reply,*([frame(vlan=True)]*498),req))
        self.assertTrue(obs["truncatedForDisplay"])
        result=unique_arp_header_candidates(obs)
        self.assertEqual(result["uniqueHeaderCandidates"],0)
        self.assertFalse(result["comparisonComplete"])
        partial=struct.pack("<IIII",14,0,14,60)+b"\xff"*14
        obs=inspect_ethernet_pcap(pcap(req,reply)+partial)
        self.assertEqual(obs["truncatedPacketRecords"],1)
        self.assertFalse(unique_arp_header_candidates(obs)["comparisonComplete"])


if __name__=="__main__":
    unittest.main()
