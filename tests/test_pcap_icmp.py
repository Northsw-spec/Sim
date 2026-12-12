"""RFC 791/792 packet-byte tests for real-PCAP ICMP observation only."""
from __future__ import annotations

import ipaddress
import struct
import unittest

from sim.pcap_icmp import inspect_ethernet_ipv4_icmp_pcap, unique_echo_header_candidates


def _checksum(data: bytes) -> int:
    if len(data)%2:
        data+=b"\x00"
    total=sum((data[n]<<8)|data[n+1] for n in range(0,len(data),2))
    while total>>16:
        total=(total&65535)+(total>>16)
    return (~total)&65535


def _frame(*, reply=False, ident=17, seq=4, vlan=False, fragmented=False):
    a=ipaddress.IPv4Address("192.0.2.1").packed
    b=ipaddress.IPv4Address("192.0.2.2").packed
    src,dst=(b,a) if reply else (a,b)
    payload=b"source-verified-data"
    icmp=struct.pack("!BBHHH",0 if reply else 8,0,0,ident,seq)+payload
    icmp=icmp[:2]+struct.pack("!H",_checksum(icmp))+icmp[4:]
    iph=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(icmp),5,
                    0x2000 if fragmented else 0,32,1,0,src,dst)
    iph=iph[:10]+struct.pack("!H",_checksum(iph))+iph[12:]
    mac=bytes.fromhex("020000000002020000000001")
    tag=b"\x81\x00\x00\x64" if vlan else b""
    return mac+tag+b"\x08\x00"+iph+icmp


def _pcap(*frames):
    header=bytes.fromhex("d4c3b2a1")+struct.pack("<HHIIII",2,4,0,0,65535,1)
    records=b"".join(struct.pack("<IIII",10+i,i*100,len(f),len(f))+f
                     for i,f in enumerate(frames))
    return header+records


class NativeIcmpEchoPcapTests(unittest.TestCase):
    def test_checksum_valid_request_reply_header_candidates_are_not_rtt(self):
        raw=_pcap(_frame(seq=11),_frame(reply=True,seq=11))
        obs=inspect_ethernet_ipv4_icmp_pcap(raw)
        self.assertEqual(obs["claim"],
                         "ENGINE_CAPTURED_CHECKSUM_VALID_IPV4_ICMP_ECHO_BYTES_ONLY")
        self.assertEqual((obs["echoRequests"],obs["echoReplies"]),(1,1))
        self.assertEqual([x["opcode"] for x in obs["observations"]],
                         ["request","reply"])
        self.assertEqual([x["icmpSequence"] for x in obs["observations"]],[11,11])
        self.assertEqual([x["icmpIdentifier"] for x in obs["observations"]],[17,17])
        self.assertEqual([x["ttlObservedAtCapture"] for x in obs["observations"]],[32,32])
        self.assertTrue(all(x["ipv4HeaderChecksumValid"] and x["icmpChecksumValid"]
                            for x in obs["observations"]))
        self.assertFalse(obs["packetPathVerified"])
        self.assertFalse(obs["rttVerified"])
        candidate=unique_echo_header_candidates(obs)
        self.assertEqual(candidate["uniqueHeaderCandidates"],1)
        self.assertEqual(candidate["observations"][0]["sequence"],11)
        self.assertFalse(candidate["causalRequestReplyVerified"])
        self.assertFalse(candidate["rttVerified"])
        self.assertFalse(candidate["packetIdentityVerified"])

    def test_native_vlan_and_differing_payload_or_identifiers_cannot_match(self):
        a=_frame(vlan=True,seq=8)
        b=_frame(vlan=True,reply=True,seq=9)
        result=inspect_ethernet_ipv4_icmp_pcap(_pcap(a,b))
        self.assertEqual(result["observations"][0]["vlanIds"],[100])
        self.assertEqual(unique_echo_header_candidates(result)["uniqueHeaderCandidates"],0)

    def test_header_candidates_never_pair_distinct_vlan_contexts(self):
        # The previous key used IPs, identifier, sequence and payload only.
        # It incorrectly paired matching Echo headers across distinct VLANs.
        request=_frame(seq=23,vlan=True)
        reply=_frame(seq=23,reply=True,vlan=True)
        self.assertEqual(unique_echo_header_candidates(
            inspect_ethernet_ipv4_icmp_pcap(_pcap(request,reply)))
            ["uniqueHeaderCandidates"],1)
        untagged=_frame(seq=23,reply=True)
        other_vid=bytearray(reply)
        other_vid[14:16]=b"\x00\xc8"  # VID 200, same checksum-valid IP
        other_tpid=bytearray(reply)
        other_tpid[12:14]=b"\x88\xa8"  # 802.1ad vs 802.1Q
        for incompatible in (untagged,bytes(other_vid),bytes(other_tpid)):
            with self.subTest(vlan=incompatible[12:18]):
                obs=inspect_ethernet_ipv4_icmp_pcap(_pcap(request,incompatible))
                self.assertEqual(unique_echo_header_candidates(obs)
                                 ["uniqueHeaderCandidates"],0)

    def test_distinct_vlan_flows_with_reused_echo_id_and_seq_are_independent(self):
        request=_frame(seq=25,vlan=True)
        reply=_frame(seq=25,reply=True,vlan=True)
        def vid200(frame: bytes) -> bytes:
            changed=bytearray(frame)
            changed[14:16]=b"\x00\xc8"
            return bytes(changed)
        observed=inspect_ethernet_ipv4_icmp_pcap(
            _pcap(request,reply,vid200(request),vid200(reply)))
        result=unique_echo_header_candidates(observed)
        self.assertTrue(result["comparisonComplete"])
        self.assertEqual(result["uniqueHeaderCandidates"],2)
        self.assertEqual([x["vlanIds"] for x in result["observations"]],
                         [[100],[200]])
        self.assertEqual([x["vlanTagTypes"] for x in result["observations"]],
                         [[0x8100],[0x8100]])
        self.assertFalse(result["causalRequestReplyVerified"])

    def test_vlan_priority_bits_do_not_change_vlan_identity(self):
        request=_frame(seq=31,vlan=True)
        reply=bytearray(_frame(seq=31,reply=True,vlan=True))
        reply[14]|=0x20  # PCP=1, same VID=100 and same 802.1Q TPID
        result=unique_echo_header_candidates(
            inspect_ethernet_ipv4_icmp_pcap(_pcap(request,bytes(reply))))
        self.assertEqual(result["uniqueHeaderCandidates"],1)

    def test_corrupted_ipv4_or_icmp_checksums_fail_closed(self):
        good=_frame()
        damaged_ip=bytearray(good)
        damaged_ip[14+10] ^= 0x01
        damaged_icmp=bytearray(good)
        damaged_icmp[-1] ^= 0x01
        for frame in (bytes(damaged_ip),bytes(damaged_icmp)):
            with self.subTest(frame=frame[-12:]),self.assertRaisesRegex(ValueError,"checksum"):
                inspect_ethernet_ipv4_icmp_pcap(_pcap(frame))

    def test_ipv4_reserved_flag_is_rejected_even_with_recomputed_checksum(self):
        # RFC 791: highest-order flag bit MUST be zero. The test deliberately
        # recomputes the IPv4 checksum to avoid relying on checksum rejection.
        frame=bytearray(_frame(seq=3))
        ip_start=14
        frame[ip_start+6] |= 0x80
        frame[ip_start+10:ip_start+12]=b"\x00\x00"
        frame[ip_start+10:ip_start+12]=struct.pack(
            "!H",_checksum(bytes(frame[ip_start:ip_start+20])))
        with self.assertRaisesRegex(ValueError,"reserved fragmentation flag"):
            inspect_ethernet_ipv4_icmp_pcap(_pcap(bytes(frame)))

    def test_fragmented_or_incomplete_captures_do_not_forge_complete_icmp(self):
        fragmented=inspect_ethernet_ipv4_icmp_pcap(_pcap(_frame(fragmented=True)))
        self.assertEqual(fragmented["observations"],[])
        frame=_frame()
        pcap=_pcap(frame)
        # PCAP can indicate the original packet was longer than its captured
        # prefix even if a full ICMP header is present. Never pair that prefix.
        packet=struct.pack("<IIII",10,0,len(frame),len(frame)+15)
        shortened=pcap[:24]+packet+frame
        result=inspect_ethernet_ipv4_icmp_pcap(shortened)
        self.assertEqual(result["truncatedPacketRecords"],1)
        self.assertEqual(result["echoRequests"],0)
        self.assertEqual(unique_echo_header_candidates(result)["uniqueHeaderCandidates"],0)

    def test_truncated_unrelated_packet_refuses_apparently_unique_echo_pair(self):
        # Both Echo frames are visible and intact. A third, unrelated-looking
        # Ethernet prefix was snaplen-clipped and could conceal a duplicate.
        request,reply=_frame(seq=19),_frame(reply=True,seq=19)
        prefix=bytes.fromhex("ffffffffffff0200000000010806")
        raw=(_pcap(request,reply)+
             struct.pack("<IIII",20,0,len(prefix),60)+prefix)
        parsed=inspect_ethernet_ipv4_icmp_pcap(raw)
        self.assertFalse(parsed["truncatedForDisplay"])
        self.assertEqual(parsed["truncatedPacketRecords"],1)
        self.assertEqual((parsed["echoRequests"],parsed["echoReplies"]),(1,1))
        result=unique_echo_header_candidates(parsed)
        self.assertFalse(result["comparisonComplete"])
        self.assertEqual(result["uniqueHeaderCandidates"],0)

    def test_missing_or_inconsistent_echo_completeness_metadata_fails_closed(self):
        parsed=inspect_ethernet_ipv4_icmp_pcap(
            _pcap(_frame(seq=5),_frame(reply=True,seq=5)))
        self.assertEqual(unique_echo_header_candidates(parsed)["uniqueHeaderCandidates"],1)
        for key,value in (("truncatedPacketRecords",None),
                          ("truncatedPacketRecords",-1),
                          ("echoRequests",2),
                          ("echoReplies",None),
                          ("truncatedForDisplay",None)):
            with self.subTest(key=key,value=value):
                changed=dict(parsed)
                if value is None:
                    changed.pop(key)
                else:
                    changed[key]=value
                candidate=unique_echo_header_candidates(changed)
                self.assertFalse(candidate["comparisonComplete"])
                self.assertEqual(candidate["uniqueHeaderCandidates"],0)

    def test_repeated_identical_echo_request_is_not_a_unique_header_candidate(self):
        result=inspect_ethernet_ipv4_icmp_pcap(
            _pcap(_frame(seq=3),_frame(seq=3),_frame(reply=True,seq=3)))
        self.assertEqual(result["echoRequests"],2)
        self.assertEqual(result["echoReplies"],1)
        self.assertEqual(unique_echo_header_candidates(result)["uniqueHeaderCandidates"],0)

    def test_hidden_duplicate_after_display_limit_cannot_be_called_unique(self):
        # 500 visible Echo frames contain one apparent request/reply pair;
        # frame 501 repeats the request and invalidates whole-capture
        # uniqueness. Never infer a unique header from the visible prefix.
        from sim.pcap_icmp import MAX_VISIBLE_ECHO_FRAMES
        record=_pcap(_frame(seq=7),_frame(reply=True,seq=7),
                     *(_frame(seq=100+i) for i in range(MAX_VISIBLE_ECHO_FRAMES-2)),
                     _frame(seq=7))
        parsed=inspect_ethernet_ipv4_icmp_pcap(record)
        self.assertEqual(len(parsed["observations"]),MAX_VISIBLE_ECHO_FRAMES)
        self.assertTrue(parsed["truncatedForDisplay"])
        result=unique_echo_header_candidates(parsed)
        self.assertFalse(result["comparisonComplete"])
        self.assertEqual(result["uniqueHeaderCandidates"],0)
        self.assertEqual(result["observations"],[])

    def test_unsupported_classic_pcap_and_malformed_ipv4_are_rejected(self):
        for raw in (b"",b"\x0a\x0d\x0d\x0a",_pcap(_frame())[:-2]):
            with self.subTest(raw=raw[:12]),self.assertRaises(ValueError):
                inspect_ethernet_ipv4_icmp_pcap(raw)
        with self.assertRaises(TypeError):
            inspect_ethernet_ipv4_icmp_pcap("not bytes")




class CableIcmpEchoByteObservationTests(unittest.TestCase):
    def _capture(self, port: str, *frames: bytes) -> dict:
        return {
            "capture": {
                "sourcePortId": port, "sourceModuleId": "node-" + port,
                "engineInterfaceModule": "net.node_" + port + ".eth[0]",
                "relativePath": "results/sim-ethernet-" + port * 20 + ".pcap",
            },
            "icmpEcho": inspect_ethernet_ipv4_icmp_pcap(_pcap(*frames)),
        }

    def _document(self) -> dict:
        return {"schemaVersion": 3, "relations": [
            {"id": "cable-a-b", "kind": "network.physical-link",
             "sourceId": "a", "targetId": "b"},
            {"id": "cable-b-c", "kind": "network.physical-link",
             "sourceId": "b", "targetId": "c"},
        ]}

    def test_exact_native_echo_request_and_reply_bytes_on_declared_cable(self):
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        request=_frame(seq=11)
        reply=_frame(reply=True,seq=11)
        left=self._capture("a",request,reply)
        right=self._capture("b",request,reply)
        observed=compare_declared_cable_icmp_echo_capture_bytes(
            [left,right],self._document())
        self.assertEqual(observed["declaredCablesCompared"],1)
        self.assertEqual(observed["rawFrameByteMatches"],2)
        self.assertEqual({x["opcode"] for x in observed["observations"]},
                         {"request","reply"})
        self.assertEqual({x["relationId"] for x in observed["observations"]},
                         {"cable-a-b"})
        self.assertTrue(observed["comparisonComplete"])
        for flag in ("packetIdentityVerified","packetPathVerified",
                     "cableDeliveryVerified","icmpRequestReplyPaired","rttVerified"):
            self.assertFalse(observed[flag])

    def test_multiple_declared_cables_compare_independently_not_as_route(self):
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        request=_frame(seq=77)
        captures=[self._capture(port,request) for port in ("a","b","c")]
        result=compare_declared_cable_icmp_echo_capture_bytes(
            captures,self._document())
        self.assertEqual(result["declaredCablesCompared"],2)
        self.assertEqual(result["rawFrameByteMatches"],2)
        self.assertEqual({x["relationId"] for x in result["observations"]},
                         {"cable-a-b","cable-b-c"})
        self.assertFalse(result["packetPathVerified"])

    def test_duplicates_vlan_differences_and_missing_ports_refuse_match(self):
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        request=_frame(seq=21)
        left=self._capture("a",request,request)
        right=self._capture("b",request)
        self.assertEqual(compare_declared_cable_icmp_echo_capture_bytes(
            [left,right],self._document())["rawFrameByteMatches"],0)
        left=self._capture("a",_frame(seq=21,vlan=True))
        self.assertEqual(compare_declared_cable_icmp_echo_capture_bytes(
            [left,right],self._document())["rawFrameByteMatches"],0)
        self.assertEqual(compare_declared_cable_icmp_echo_capture_bytes(
            [self._capture("a",request),self._capture("c",request)],
            self._document())["declaredCablesCompared"],0)
        with self.assertRaisesRegex(ValueError,"duplicate or missing source port"):
            compare_declared_cable_icmp_echo_capture_bytes(
                [right,right],self._document())

    def test_incomplete_capture_skips_only_its_declared_cable(self):
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        document={"schemaVersion":3,"relations":[
            {"id":"ab","kind":"network.physical-link",
             "sourceId":"a","targetId":"b"},
            {"id":"cd","kind":"network.physical-link",
             "sourceId":"c","targetId":"d"},
        ]}
        frame=_frame(seq=13)
        many=self._capture("a",frame,*([_frame(seq=27)]*499),frame)
        self.assertTrue(many["icmpEcho"]["truncatedForDisplay"])
        captures=[
            many,self._capture("b",frame),
            self._capture("c",_frame(seq=45)),
            self._capture("d",_frame(seq=45)),
        ]
        observed=compare_declared_cable_icmp_echo_capture_bytes(captures,document)
        self.assertEqual(observed["declaredCablesCompared"],2)
        self.assertEqual(observed["incompleteCables"],1)
        self.assertFalse(observed["comparisonComplete"])
        self.assertTrue(observed["truncatedForDisplay"])
        self.assertEqual(observed["rawFrameByteMatches"],1)
        self.assertEqual(observed["observations"][0]["relationId"],"cd")
        self.assertFalse(observed["packetPathVerified"])

    def test_hidden_late_duplicate_and_truncated_packet_fail_closed(self):
        from sim.pcap_icmp import compare_declared_cable_icmp_echo_capture_bytes
        request=_frame(seq=1)
        other=_frame(seq=2)
        right=self._capture("b",request)
        left=self._capture("a",request,*([other]*499),request)
        self.assertEqual(left["icmpEcho"]["echoRequests"],501)
        self.assertTrue(left["icmpEcho"]["truncatedForDisplay"])
        result=compare_declared_cable_icmp_echo_capture_bytes(
            [left,right],self._document())
        self.assertEqual(result["rawFrameByteMatches"],0)
        self.assertFalse(result["comparisonComplete"])
        # A truncated prefix might contain an identical request; it must
        # not help establish uniqueness for a different visible frame.
        clipped=self._capture("a",request)
        clipped["icmpEcho"]["truncatedPacketRecords"]=1
        result=compare_declared_cable_icmp_echo_capture_bytes(
            [clipped,right],self._document())
        self.assertEqual(result["rawFrameByteMatches"],0)
        self.assertFalse(result["comparisonComplete"])


if __name__=="__main__":
    unittest.main()
