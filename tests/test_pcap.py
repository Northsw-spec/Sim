"""Adversarial classic PCAP/ARP extraction contracts (never mocked packets)."""
from __future__ import annotations

import ipaddress
import struct
import unittest
import zlib

from sim.pcap import inspect_ethernet_pcap, MAX_CAPTURE_BYTES


def _arp(opcode=1, vlan=False):
    sender=bytes.fromhex("020000000001")
    target=bytes.fromhex("000000000000")
    eth=bytes.fromhex("ffffffffffff")+sender
    header=(b"\x81\x00\x00\x64\x08\x06" if vlan else b"\x08\x06")
    payload=struct.pack("!HHBBH",1,0x0800,6,4,opcode)
    payload+=sender+ipaddress.IPv4Address("192.0.2.1").packed
    payload+=target+ipaddress.IPv4Address("192.0.2.2").packed
    return eth+header+payload+b"\x00"*18


def _with_native_fcs(frame: bytes) -> bytes:
    return frame + zlib.crc32(frame).to_bytes(4, "little")


def _pcap(frame: bytes, *, endian="<", nanos=False, linktype=1, incl=None, orig=None):
    magic=(b"\x4d\x3c\xb2\xa1" if nanos else b"\xd4\xc3\xb2\xa1") if endian=="<" else (
        b"\xa1\xb2\x3c\x4d" if nanos else b"\xa1\xb2\xc3\xd4")
    header=magic+struct.pack(endian+"HHIIII",2,4,0,0,65535,linktype)
    packet=struct.pack(endian+"IIII",14,125,(len(frame) if incl is None else incl),
                        (len(frame) if orig is None else orig))
    return header+packet+frame



class ExactPcapProbeSourceTests(unittest.TestCase):
    def test_exact_v3_interface_not_just_host_name(self):
        from sim.pcap import select_exact_pcap_probe_source
        captures=[
            {"capture":{"sourceModuleId":"host-a","sourcePortId":"if-host-a-eth0"},"arpFrames":1},
            {"capture":{"sourceModuleId":"host-a","sourcePortId":"if-host-a-eth1"},"arpFrames":5},
            {"capture":{"sourceModuleId":"host-b","sourcePortId":"if-host-b-eth0"},"arpFrames":2},
        ]
        first=select_exact_pcap_probe_source(captures,"host-a","if-host-a-eth0")
        second=select_exact_pcap_probe_source(captures,"host-a","if-host-a-eth1")
        self.assertEqual(first["arpFrames"],1)
        self.assertEqual(second["arpFrames"],5)
        for node,port in (("host-a","missing"),("host-b","if-host-a-eth0"),
                          ("host-a",None),(None,"if-host-a-eth0")):
            with self.subTest(node=node,port=port),self.assertRaises(ValueError):
                select_exact_pcap_probe_source(captures,node,port)
        with self.assertRaisesRegex(ValueError,"not one uniquely"):
            select_exact_pcap_probe_source([captures[0],captures[0]],"host-a",
                                           "if-host-a-eth0")

class PcapEvidenceTests(unittest.TestCase):
    def test_exact_ethernet_arp_request_and_vlan_and_nanosecond(self):
        for nanos,endian,vlan in ((False,"<",False),(True,">",True)):
            with self.subTest(nanos=nanos,endian=endian,vlan=vlan):
                result=inspect_ethernet_pcap(_pcap(_arp(vlan=vlan),endian=endian,nanos=nanos))
                self.assertEqual(result["arpFrames"],1)
                self.assertEqual(result["packetRecords"],1)
                self.assertEqual(result["observations"][0]["opcode"],"request")
                self.assertEqual(result["observations"][0]["senderIPv4"],"192.0.2.1")
                self.assertEqual(result["observations"][0]["targetIPv4"],"192.0.2.2")
                self.assertEqual(result["observations"][0]["senderMac"],"02:00:00:00:00:01")
                self.assertEqual(result["observations"][0]["rawArpHex"],
                                 _arp(vlan=vlan)[18 if vlan else 14:][:28].hex())
                self.assertEqual(result["observations"][0]["vlanIds"],[100] if vlan else [])
                self.assertFalse(result["requestReplyPaired"])
                self.assertFalse(result["packetPathVerified"])

    def test_request_and_reply_are_distinct_unpaired_captured_frames(self):
        first=_pcap(_arp())
        second=struct.pack("<IIII",15,250,len(_arp(2)),len(_arp(2)))+_arp(2)
        result=inspect_ethernet_pcap(first+second)
        self.assertEqual(result["arpFrames"],2)
        self.assertEqual([x["opcode"] for x in result["observations"]],["request","reply"])
        self.assertFalse(result["deliveredAtDestinationVerified"])
        self.assertFalse(result["neighborMappingVerified"])

    def test_rejects_malformed_and_unsupported_native_pcap(self):
        good=_pcap(_arp())
        for data in (
            b"", b"\x0a\x0d\x0d\x0a"+good[4:],good[:10],
            _pcap(_arp(),linktype=101),
            good[:-8],
            _pcap(_arp(),incl=len(_arp())+1),
            _pcap(_arp(),orig=4),
            good[:24]+struct.pack("<IIII",14,1_000_000,10,10)+b"a"*10,
            _pcap(_arp(3)),
            _pcap(_arp()[:20]),
        ):
            with self.subTest(data=data[:30]),self.assertRaises(ValueError):
                inspect_ethernet_pcap(data)
        with self.assertRaisesRegex(ValueError,"exceeds"):
            inspect_ethernet_pcap(b"x"*(MAX_CAPTURE_BYTES+1))
        with self.assertRaises(TypeError):
            inspect_ethernet_pcap("not raw bytes")

    def test_pinned_inet47_original_ethernet_fcs_on_every_packet(self):
        # The real native DLT1 recorder stores original Ethernet bytes
        # including a little-endian 4-byte CRC32 FCS. This opt-in gate
        # must cover non-ARP frames too, not only the two RFC826 frames.
        arp=_with_native_fcs(_arp())
        ipv4=_with_native_fcs(bytes.fromhex("aabbccddeeff0200000000010800")
                               + b"\x45" + b"\x00"*40)
        for endian,nanos in (("<",False),(">",True)):
            with self.subTest(endian=endian,nanos=nanos):
                data=_pcap(arp,endian=endian,nanos=nanos)
                fractional=222
                record=struct.pack(
                    endian+"IIII",15,fractional,len(ipv4),len(ipv4))+ipv4
                original=data+record
                ordinary=inspect_ethernet_pcap(original)
                self.assertNotIn("nativeEthernetFcsVerified",ordinary)
                strict=inspect_ethernet_pcap(
                    original,require_pinned_inet47_original_fcs=True)
                self.assertTrue(strict["nativeEthernetFcsVerified"])
                self.assertTrue(strict["nativeEthernetRecordTimeOrderVerified"])
                self.assertTrue(strict["pinnedInet47OriginalFcsCrc32IntegrityOnly"])
                self.assertEqual(strict["nativeEthernetFcsValidatedFrames"],2)
                self.assertEqual(strict["nativeEthernetFcsValidatedArpFrames"],1)
                self.assertFalse(strict["ethernetPacketInstanceCausalityVerified"])
                for key,value in ordinary.items():
                    self.assertEqual(strict[key],value)

    def test_pinned_inet_ethernet_checks_all_original_record_timestamps(self):
        # A non-ARP Ethernet frame timestamp can be earlier than an
        # otherwise valid original RFC826 ARP frame. The generic DLT1
        # decoder is intentionally permissive: timestamp sorting is
        # NOT universal in captured/merged PCAPs. The pinned,
        # sequential engine recorder must fail closed instead.
        arp = _with_native_fcs(_arp())
        other = _with_native_fcs(
            bytes.fromhex("aabbccddeeff0200000000010800")
            + b"\x45" + b"\x00" * 40)
        for endian,nanos in (("<",False),(">",True)):
            with self.subTest(endian=endian,nanos=nanos):
                header = _pcap(arp,endian=endian,nanos=nanos)
                record = struct.pack(endian+"IIII",15,0,len(other),len(other))+other
                ordered = header + record
                valid = inspect_ethernet_pcap(
                    ordered,require_pinned_inet47_original_fcs=True)
                self.assertTrue(valid["nativeEthernetRecordTimeOrderVerified"])
                self.assertEqual(valid["nativeEthernetFcsValidatedFrames"], 2)
                second_header = len(header)
                altered = bytearray(ordered)
                struct.pack_into(endian+"II",altered,second_header,13,0)
                # The invalid ordering is invisible if only the ARP
                # observations (or only per-frame CRC32) are examined.
                ordinary = inspect_ethernet_pcap(bytes(altered))
                self.assertEqual(ordinary["arpFrames"],1)
                self.assertNotIn("nativeEthernetRecordTimeOrderVerified",ordinary)
                with self.assertRaisesRegex(ValueError,
                                             "nonmonotonic pinned native Ethernet"):
                    inspect_ethernet_pcap(
                        bytes(altered),
                        require_pinned_inet47_original_fcs=True)
                # The recorder may write multiple packets with equal
                # simulation timestamps; equality is not a regression.
                struct.pack_into(endian+"II",altered,second_header,14,125)
                equal = inspect_ethernet_pcap(
                    bytes(altered),
                    require_pinned_inet47_original_fcs=True)
                self.assertTrue(equal["nativeEthernetRecordTimeOrderVerified"])

    def test_pinned_original_ethernet_crc32_tampering_is_rejected(self):
        arp=_with_native_fcs(_arp())
        ipv4=_with_native_fcs(bytes.fromhex("aabbccddeeff0200000000010800")
                               + b"\x45" + b"\x00"*40)
        raw=_pcap(arp)+struct.pack("<IIII",15,0,len(ipv4),len(ipv4))+ipv4
        # A SHA may be recomputed over altered evidence. Native FCS
        # independently detects uncorrelated corruption in either frame.
        for label,offset in (
            ("ethernet source MAC",40+6),
            ("ARP opcode",40+14+6),
            ("ARP sender IPv4",40+14+14),
            ("ARP frame FCS",40+len(arp)-1),
            ("non-ARP IPv4 payload",40+len(arp)+16+14),
            ("non-ARP frame FCS",len(raw)-1),
        ):
            with self.subTest(label=label):
                altered=bytearray(raw)
                altered[offset]^=1
                with self.assertRaisesRegex(ValueError,"FCS CRC32 mismatch"):
                    inspect_ethernet_pcap(
                        bytes(altered),
                        require_pinned_inet47_original_fcs=True)

    def test_native_fcs_requirement_refuses_truncated_missing_or_empty_frames(self):
        frame=_with_native_fcs(_arp())
        original=_pcap(frame)
        self.assertEqual(inspect_ethernet_pcap(original)["arpFrames"],1)
        for label,changed in (
            ("missing actual FCS",_pcap(frame[:-4])),
            ("captured shorter than original",_pcap(frame[:-1],orig=len(frame))),
            ("full empty global header",original[:24]),
            ("short Ethernet frame",_pcap(bytes.fromhex(
                "aabbccddeeff0200000000010800"))),
        ):
            with self.subTest(label=label),self.assertRaises(ValueError):
                inspect_ethernet_pcap(
                    changed,require_pinned_inet47_original_fcs=True)
        for invalid in ("true",None,0,1):
            with self.subTest(invalid=invalid),self.assertRaisesRegex(
                    ValueError,"option must be a bool"):
                inspect_ethernet_pcap(
                    original,require_pinned_inet47_original_fcs=invalid)

    def test_non_arp_ethernet_packets_not_fabricated_as_arp(self):
        ipv4=(bytes.fromhex("aabbccddeeff0200000000010800")+b"\x45"+b"\x00"*40)
        result=inspect_ethernet_pcap(_pcap(ipv4))
        self.assertEqual(result["packetRecords"],1)
        self.assertEqual(result["arpFrames"],0)
        self.assertEqual(result["observations"],[])


if __name__=="__main__":
    unittest.main()


class ScopedPcapCompilerTests(unittest.TestCase):
    def test_pcap_opt_in_only_exact_version_bound_ethernet_ports(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from tools.typed_v3_fault_fixture import direct_link_document
        inv=json.loads((Path(__file__).resolve().parents[1]/
                        "capabilities/inet-4.7.0.json").read_text())
        doc=direct_link_document(broken=False)
        normal=compile_document(doc,inv)
        self.assertEqual(normal.pcap_captures,())
        self.assertNotIn(".recordPcap = true",normal.ini_source)
        capture=compile_document(doc,inv,record_pcap=True,record_eventlog=True)
        self.assertEqual(capture.ned_source,normal.ned_source)
        self.assertEqual(len(capture.pcap_captures),2)
        self.assertEqual({x["sourceModuleId"] for x in capture.pcap_captures},
                         {"host-a","host-b"})
        self.assertEqual({x["interfaceIndex"] for x in capture.pcap_captures},{0})
        self.assertEqual({x["sourcePortId"] for x in capture.pcap_captures},
                         {"if-host-a-eth0","if-host-b-eth0"})
        self.assertEqual(len({x["relativePath"] for x in capture.pcap_captures}),2)
        for target in capture.pcap_captures:
            node=capture.module_names[target["sourceModuleId"]]
            self.assertIn(f"*.{node}.eth[0].recordPcap = true",capture.ini_source)
            self.assertEqual(
                capture.ini_source.count(f'*.{node}.fcsMode = "computed"'), 1)
            self.assertNotIn(
                f'*.{node}.eth[0].fcsMode = "computed"', capture.ini_source)
            self.assertNotIn(
                f'*.{node}.ethernet.fcsMode = "computed"', capture.ini_source)
            self.assertIn("results/sim-ethernet-",target["relativePath"])
            self.assertTrue(target["relativePath"].endswith(".pcap"))
        self.assertEqual(capture.ini_source,
                         compile_document(doc,inv,record_pcap=True,record_eventlog=True).ini_source)
        with self.assertRaises(ValueError):
            compile_document(doc,inv,record_pcap="true")


class NativeCaptureProvenanceTests(unittest.TestCase):
    def test_exact_capture_file_set_hash_and_interface_identity(self):
        import hashlib
        import tempfile
        from pathlib import Path
        from sim.pcap import verify_pcap_capture_set
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            results=root/"results"
            results.mkdir()
            name="results/sim-ethernet-"+"a"*20+".pcap"
            file=root/name
            raw=_pcap(_arp())
            file.write_bytes(raw)
            capture={"sourceModuleId":"host-a","interfaceIndex":0,
                     "engineInterfaceModule":"SimNetwork_example.host_a.eth[0]",
                     "relativePath":name}
            digest=hashlib.sha256(raw).hexdigest()
            observations=verify_pcap_capture_set(root,[capture],{name:digest})
            self.assertEqual(observations[0]["rawSha256"],digest)
            self.assertEqual(observations[0]["capture"],capture)
            self.assertEqual(observations[0]["arpFrames"],1)
            self.assertFalse(observations[0]["packetPathVerified"])
            with self.assertRaisesRegex(ValueError,"differ from archived engine evidence"):
                verify_pcap_capture_set(root,[capture],{name:"0"*64})
            file.write_bytes(raw+b"x")
            with self.assertRaises((ValueError,)):
                verify_pcap_capture_set(root,[capture],{name:digest})
            file.write_bytes(raw)
            (results/"unexpected.pcap").write_bytes(raw)
            with self.assertRaisesRegex(ValueError,"unexpected"):
                verify_pcap_capture_set(root,[capture],{name:digest})

    def test_missing_and_symlinked_capture_fail_closed(self):
        import hashlib
        import tempfile
        from pathlib import Path
        from sim.pcap import verify_pcap_capture_set
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            (root/"results").mkdir()
            name="results/sim-ethernet-"+"b"*20+".pcap"
            cap={"relativePath":name,"sourceModuleId":"node","interfaceIndex":0}
            data=_pcap(_arp())
            sha=hashlib.sha256(data).hexdigest()
            with self.assertRaisesRegex(ValueError,"missing"):
                verify_pcap_capture_set(root,[cap],{name:sha})
            external=root/"outside.pcap"
            external.write_bytes(data)
            (root/name).symlink_to(external)
            with self.assertRaises(OSError):
                verify_pcap_capture_set(root,[cap],{name:sha})


    def test_inet_47_zero_byte_recorder_output_is_not_a_valid_pcap_or_arp_absence_proof(self):
        import hashlib
        import tempfile
        from pathlib import Path
        from sim.pcap import (
            verify_pcap_capture_set, compare_declared_cable_arp_capture_bytes)
        empty_hash = hashlib.sha256(b"").hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "results").mkdir()
            captures = [
                {"sourceModuleId": owner, "sourcePortId": port,
                 "interfaceIndex": 0,
                 "engineInterfaceModule": "net." + owner + ".eth[0]",
                 "relativePath": "results/sim-ethernet-" + char * 20 + ".pcap"}
                for owner, port, char in (
                    ("access-point", "ap-eth0", "a"),
                    ("host-b", "host-b-eth0", "b"),
                )
            ]
            hashes = {}
            for capture in captures:
                name = capture["relativePath"]
                (root / name).write_bytes(b"")
                hashes[name] = empty_hash
            # Default never accepts a headerless file as a valid PCAP.
            with self.assertRaisesRegex(ValueError, "missing supported classic PCAP"):
                verify_pcap_capture_set(root, captures, hashes)
            with self.assertRaises(ValueError):
                verify_pcap_capture_set(
                    root, captures, hashes, permit_empty_recorder_output="true")
            observed = verify_pcap_capture_set(
                root, captures, hashes, permit_empty_recorder_output=True)
            self.assertEqual(len(observed), 2)
            for entry in observed:
                self.assertTrue(entry["emptyRecorderOutput"])
                self.assertEqual(entry["rawSha256"], empty_hash)
                self.assertIsNone(entry["packetRecords"])
                self.assertIsNone(entry["arpFrames"])
                self.assertEqual(entry["observations"], [])
                self.assertTrue(entry["truncatedForDisplay"])
                self.assertFalse(entry["packetPathVerified"])
                self.assertFalse(entry["deliveredAtDestinationVerified"])
                self.assertIn("NO_TRAFFIC_PROOF", entry["claim"])
            comparison = compare_declared_cable_arp_capture_bytes(
                observed, {"schemaVersion": 3, "relations": [
                    {"id": "ap-to-wired", "kind": "network.physical-link",
                     "sourceId": "ap-eth0", "targetId": "host-b-eth0"}]})
            self.assertFalse(comparison["comparisonComplete"])
            self.assertEqual(comparison["incompleteCables"], 1)
            self.assertEqual(comparison["rawByteMatches"], 0)
            # SHA, exact file set, parser and symlink rules still fail
            # closed even if an explicit negative-control opt-in exists.
            one = root / captures[0]["relativePath"]
            one.write_bytes(b"\x00")
            hashes[captures[0]["relativePath"]] = hashlib.sha256(b"\x00").hexdigest()
            with self.assertRaises(ValueError):
                verify_pcap_capture_set(
                    root, captures, hashes, permit_empty_recorder_output=True)
            one.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "differ from archived engine evidence"):
                verify_pcap_capture_set(
                    root, captures, hashes, permit_empty_recorder_output=True)
            hashes[captures[0]["relativePath"]] = empty_hash
            one.unlink()
            with self.assertRaisesRegex(ValueError, "missing"):
                verify_pcap_capture_set(
                    root, captures, hashes, permit_empty_recorder_output=True)
            one.symlink_to(root / captures[1]["relativePath"])
            with self.assertRaises(OSError):
                verify_pcap_capture_set(
                    root, captures, hashes, permit_empty_recorder_output=True)


class TwoPortFrameByteComparisonTests(unittest.TestCase):
    def _record(self, frame_bytes, module, label):
        from sim.pcap import inspect_ethernet_pcap
        result=inspect_ethernet_pcap(frame_bytes)
        return {
            "capture":{
                "engineInterfaceModule":module,
                "relativePath":"results/sim-ethernet-"+label*20+".pcap",
                "sourceModuleId":module,
                "interfaceIndex":0,
            },
            **result,
        }

    def test_exact_native_arp_bytes_can_be_seen_at_two_distinct_capture_points(self):
        from sim.pcap import compare_two_ethernet_arp_capture_points
        raw=_pcap(_arp())
        captured=[
            self._record(raw,"SimNetwork_a.nodeA.eth[0]","a"),
            self._record(raw,"SimNetwork_a.nodeB.eth[0]","b"),
        ]
        result=compare_two_ethernet_arp_capture_points(captured)
        self.assertEqual(result["rawByteMatches"],1)
        self.assertEqual(result["matches"][0]["opcode"],"request")
        self.assertEqual(result["matches"][0]["frameSha256"],
                         captured[0]["observations"][0]["frameSha256"])
        for flag in ("packetIdentityVerified","packetPathVerified",
                     "arpSessionVerified","requestReplyPaired"):
            self.assertFalse(result[flag])

    def test_unrelated_or_repeated_same_bytes_do_not_create_unique_match(self):
        from sim.pcap import compare_two_ethernet_arp_capture_points
        raw=_pcap(_arp())
        left=self._record(raw,"net.a.eth[0]","a")
        right=self._record(_pcap(_arp(2)),"net.b.eth[0]","b")
        self.assertEqual(compare_two_ethernet_arp_capture_points(
            [left,right])["rawByteMatches"],0)
        right=self._record(raw,"net.b.eth[0]","b")
        packet=raw[24:]
        left=self._record(raw+packet,"net.a.eth[0]","a")
        self.assertEqual(compare_two_ethernet_arp_capture_points(
            [left,right])["rawByteMatches"],0)
        left=self._record(raw,"net.a.eth[0]","a")
        right["capture"]["engineInterfaceModule"]="net.a.eth[0]"
        with self.assertRaisesRegex(ValueError,"not distinct"):
            compare_two_ethernet_arp_capture_points([left,right])
        with self.assertRaises(ValueError):
            left["observations"][0]["frameSha256"]="0"*63
            compare_two_ethernet_arp_capture_points([left,right])

    def test_hidden_duplicate_after_500_frames_cannot_fake_cross_port_uniqueness(self):
        from sim.pcap import (
            compare_two_ethernet_arp_capture_points, MAX_VISIBLE_ARP_FRAMES)
        one=_arp()
        # The first 500 captured left frames are all different; the 501st
        # repeats frame #1, whose duplicate is absent from the UI prefix.
        variants=[]
        for i in range(1, MAX_VISIBLE_ARP_FRAMES):
            frame=bytearray(one)
            frame[:2]=i.to_bytes(2,"big")
            variants.append(bytes(frame))
        left_bytes=_pcap(one)
        for i,frame in enumerate(variants,1):
            left_bytes+=struct.pack("<IIII",14+i,0,len(frame),len(frame))+frame
        left_bytes+=struct.pack("<IIII",1000,0,len(one),len(one))+one
        left=self._record(left_bytes,"net.a.eth[0]","a")
        right=self._record(_pcap(one),"net.b.eth[0]","b")
        self.assertEqual(left["arpFrames"],MAX_VISIBLE_ARP_FRAMES+1)
        self.assertTrue(left["truncatedForDisplay"])
        result=compare_two_ethernet_arp_capture_points([left,right])
        self.assertFalse(result["comparisonComplete"])
        self.assertEqual(result["rawByteMatches"],0)
        self.assertEqual(result["matches"],[])

    def test_partial_non_arp_record_refuses_unique_arp_byte_match(self):
        from sim.pcap import compare_two_ethernet_arp_capture_points
        complete=_arp()
        raw=_pcap(complete)
        # One non-ARP record with an incomplete captured prefix is not
        # evidence that its unseen original frame was different from ARP.
        # A visible, apparently unique ARP frame is not sufficient.
        truncated_non_arp=(
            struct.pack("<IIII",20,0,14,60)
            +bytes.fromhex("ffffffffffff0200000000010800"))
        left=self._record(raw+truncated_non_arp,"net.a.eth[0]","a")
        right=self._record(raw,"net.b.eth[0]","b")
        self.assertEqual(left["truncatedPacketRecords"],1)
        self.assertFalse(left["truncatedForDisplay"])
        result=compare_two_ethernet_arp_capture_points([left,right])
        self.assertFalse(result["comparisonComplete"])
        self.assertEqual(result["rawByteMatches"],0)
        self.assertEqual(result["matches"],[])

    def test_comparison_requires_exactly_two_capture_points(self):
        from sim.pcap import compare_two_ethernet_arp_capture_points
        self.assertEqual(compare_two_ethernet_arp_capture_points(
            [])["claim"],"NO_TWO_PORT_BYTE_COMPARISON")
        self.assertEqual(compare_two_ethernet_arp_capture_points(
            [{}])["matches"],[])


class TruncatedCaptureComparisonTests(unittest.TestCase):
    def test_partial_original_frame_cannot_claim_complete_same_byte_observation(self):
        from sim.pcap import inspect_ethernet_pcap, compare_two_ethernet_arp_capture_points
        complete=_arp()
        # The captured prefix still carries a valid 28-byte ARP header,
        # but the original frame was longer than the captured snapshot.
        partial=_pcap(complete[:42],orig=len(complete))
        entries=[]
        for name in ("left","right"):
            entries.append({
                "capture":{
                    "engineInterfaceModule":"net."+name+".eth[0]",
                    "relativePath":"results/sim-ethernet-"+("a" if name=="left" else "b")*20+".pcap",
                    "sourceModuleId":name,"interfaceIndex":0,
                },
                **inspect_ethernet_pcap(partial),
            })
        self.assertEqual(entries[0]["arpFrames"],1)
        self.assertEqual(compare_two_ethernet_arp_capture_points(entries)["rawByteMatches"],0)


class DeclaredCableFrameByteEvidenceTests(unittest.TestCase):
    def _capture(self, port, frame, suffix):
        from sim.pcap import inspect_ethernet_pcap
        return {
            "capture":{
                "sourceModuleId":"host-"+port,
                "sourcePortId":port,
                "interfaceIndex":0,
                "engineInterfaceModule":"net."+port+".eth[0]",
                "relativePath":"results/sim-ethernet-"+suffix*20+".pcap",
            }, **inspect_ethernet_pcap(_pcap(frame)),
        }

    def test_multiple_declared_cables_are_independent_byte_observations(self):
        from sim.pcap import compare_declared_cable_arp_capture_bytes
        document={
            "schemaVersion":3,
            "relations":[
                {"kind":"network.physical-link","id":"cable-a-b",
                 "sourceId":"a","targetId":"b"},
                {"kind":"network.physical-link","id":"cable-b-c",
                 "sourceId":"b","targetId":"c"},
                {"kind":"network.physical-link","id":"cable-c-d",
                 "sourceId":"c","targetId":"d"},
            ],
        }
        captures=[self._capture("a",_arp(),"a"),
                  self._capture("b",_arp(),"b"),
                  self._capture("c",_arp(),"c")]
        result=compare_declared_cable_arp_capture_bytes(captures,document)
        self.assertEqual(result["declaredCablesCompared"],2)
        self.assertEqual(result["rawByteMatches"],2)
        self.assertEqual({x["relationId"] for x in result["observations"]},
                         {"cable-a-b","cable-b-c"})
        for key in ("packetIdentityVerified","packetPathVerified",
                    "forwardingVerified","arpSessionVerified",
                    "cableDeliveryVerified"):
            self.assertFalse(result[key])
        self.assertFalse(result["truncatedForDisplay"])
        self.assertEqual(result["observations"][0]["sourcePortId"],"a")

    def test_incomplete_capture_skips_affected_cables_but_not_other_cables(self):
        from sim.pcap import compare_declared_cable_arp_capture_bytes
        document={"schemaVersion":3,"relations":[
            {"id":"ab","kind":"network.physical-link","sourceId":"a","targetId":"b"},
            {"id":"cd","kind":"network.physical-link","sourceId":"c","targetId":"d"},
        ]}
        captures=[self._capture(port,_arp(),port) for port in ("a","b","c","d")]
        captures[0]["truncatedForDisplay"]=True
        result=compare_declared_cable_arp_capture_bytes(captures,document)
        self.assertFalse(result["comparisonComplete"])
        self.assertEqual(result["incompleteCables"],1)
        self.assertEqual(result["declaredCablesCompared"],2)
        self.assertEqual(result["rawByteMatches"],1)
        self.assertEqual(result["observations"][0]["relationId"],"cd")
        self.assertFalse(result["packetPathVerified"])

    def test_truncated_non_arp_record_only_blocks_affected_arp_cable(self):
        from sim.pcap import (
            inspect_ethernet_pcap, compare_declared_cable_arp_capture_bytes)
        document={"schemaVersion":3,"relations":[
            {"id":"ab","kind":"network.physical-link",
             "sourceId":"a","targetId":"b"},
            {"id":"cd","kind":"network.physical-link",
             "sourceId":"c","targetId":"d"},
        ]}
        frame=_arp()
        raw=_pcap(frame)
        partial=struct.pack("<IIII",20,0,14,60)
        partial+=bytes.fromhex("ffffffffffff0200000000010800")
        a=self._capture("a",frame,"a")
        a.update(inspect_ethernet_pcap(raw+partial))
        self.assertFalse(a["truncatedForDisplay"])
        self.assertEqual(a["truncatedPacketRecords"],1)
        captures=[a,self._capture("b",frame,"b"),
                  self._capture("c",frame,"c"),self._capture("d",frame,"d")]
        result=compare_declared_cable_arp_capture_bytes(captures,document)
        self.assertEqual(result["declaredCablesCompared"],2)
        self.assertEqual(result["incompleteCables"],1)
        self.assertFalse(result["comparisonComplete"])
        self.assertTrue(result["truncatedForDisplay"])
        self.assertEqual(result["rawByteMatches"],1)
        self.assertEqual(result["observations"][0]["relationId"],"cd")
        self.assertFalse(result["packetPathVerified"])

    def test_self_link_and_duplicate_port_pair_cannot_duplicate_arp_byte_proof(self):
        from sim.pcap import compare_declared_cable_arp_capture_bytes
        a=self._capture("a",_arp(),"a")
        b=self._capture("b",_arp(),"b")
        self_link={"schemaVersion":3,"relations":[
            {"kind":"network.physical-link","id":"self",
             "sourceId":"a","targetId":"a"}]}
        with self.assertRaisesRegex(ValueError,"self-linked"):
            compare_declared_cable_arp_capture_bytes([a,b],self_link)
        repeated={"schemaVersion":3,"relations":[
            {"kind":"network.physical-link","id":"first",
             "sourceId":"a","targetId":"b"},
            {"kind":"network.physical-link","id":"second",
             "sourceId":"b","targetId":"a"}]}
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            compare_declared_cable_arp_capture_bytes([a,b],repeated)

    def test_missing_port_repeated_bytes_or_truncated_arp_does_not_invent_cable(self):
        from sim.pcap import compare_declared_cable_arp_capture_bytes
        doc={"schemaVersion":3,"relations":[{
            "kind":"network.physical-link","id":"link","sourceId":"a","targetId":"b"}]}
        a=self._capture("a",_arp(),"a")
        b=self._capture("b",_arp(2),"b")
        self.assertEqual(compare_declared_cable_arp_capture_bytes(
            [a,b],doc)["rawByteMatches"],0)
        b=self._capture("b",_arp(),"b")
        doubled=_pcap(_arp())
        # Duplicate the identical native record: same bytes do not uniquely
        # identify an on-wire packet instance or a specific send.
        duplicate=doubled+doubled[24:]
        from sim.pcap import inspect_ethernet_pcap
        a={**a,**inspect_ethernet_pcap(duplicate)}
        self.assertEqual(compare_declared_cable_arp_capture_bytes(
            [a,b],doc)["rawByteMatches"],0)
        a=self._capture("a",_arp(),"a")
        b["capture"]["sourcePortId"]="nonexistent"
        self.assertEqual(compare_declared_cable_arp_capture_bytes(
            [a,b],doc)["declaredCablesCompared"],0)
        with self.assertRaisesRegex(ValueError,"duplicate or missing"):
            compare_declared_cable_arp_capture_bytes([a,a],doc)



class SwitchedVlanCaptureSourceTests(unittest.TestCase):
    def test_six_explicit_native_ethernet_port_bindings_across_three_cables(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from tools.typed_v3_mixed_fixture import vlan_rstp_icmp_document
        inventory=json.loads((Path(__file__).resolve().parents[1]/
                              "capabilities/inet-4.7.0.json").read_text())
        doc=vlan_rstp_icmp_document(bad_tag=False)
        model=compile_document(doc,inventory,
                               record_eventlog=True,record_pcap=True)
        self.assertEqual(len(model.pcap_captures),6)
        self.assertEqual(len({x["sourcePortId"] for x in model.pcap_captures}),6)
        self.assertEqual(len({x["relativePath"] for x in model.pcap_captures}),6)
        self.assertEqual({x["sourceModuleId"] for x in model.pcap_captures},
                         {"host-a","host-b","switch-a","switch-b"})
        links=[r for r in doc["relations"] if r["kind"]=="network.physical-link"]
        self.assertEqual(len(links),3)
        ends={x for r in links for x in (r["sourceId"],r["targetId"])}
        self.assertEqual(ends,{x["sourcePortId"] for x in model.pcap_captures})
        self.assertEqual(model.ned_source,compile_document(doc,inventory).ned_source)
        self.assertTrue(all(
            "*.{}.".format(model.module_names[item["sourceModuleId"]])
            in model.ini_source for item in model.pcap_captures))


class RecorderOwnershipSecurityTests(unittest.TestCase):
    def test_untrusted_case_variants_cannot_inject_native_pcap_or_kernel_recording(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from sim.domain import DocumentError
        from tools.typed_v3_fault_fixture import direct_link_document
        inv=json.loads((Path(__file__).resolve().parents[1]/
                        "capabilities/inet-4.7.0.json").read_text())
        for forbidden in (
            "eth[0].recordPcap", "eth[0].ReCoRdPcAp",
            "eth[0].pcapRecorder[0].pcapFile",
            "eth[0].pcapRecorder[0].fileFormat",
            "eth[0].numPcapRecorders", "record-eventlog",
            "eventlog-file", "eventlog-max-size",
        ):
            with self.subTest(path=forbidden):
                doc=direct_link_document(broken=False)
                doc["inetOverrides"]["settings"].append({
                    "scope":"pattern","pattern":"**",
                    "path":forbidden,"value":True,
                })
                with self.assertRaisesRegex(DocumentError,"UNSAFE_INI_SETTING"):
                    compile_document(doc,inv)
    def test_array_index_wildcard_is_not_an_ini_setting_name(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from tools.typed_v3_mixed_fixture import vlan_rstp_icmp_document
        inv=json.loads((Path(__file__).resolve().parents[1]/
                        "capabilities/inet-4.7.0.json").read_text())
        model=compile_document(vlan_rstp_icmp_document(bad_tag=False),inv)
        self.assertIn("VlanPolicyLayer",model.ini_source)
        # A wildcard on an array index cannot shadow runner-owned key
        # names; the very same path with an explicit recorder key can.
        doc=vlan_rstp_icmp_document(bad_tag=False)
        doc["inetOverrides"]["settings"].append({
            "scope":"pattern","pattern":"**",
            "path":"eth[*].displayStringTextFormat", "value":"display",
        })
        model=compile_document(doc,inv)
        self.assertIn("**.eth[*].displayStringTextFormat = ",model.ini_source)

    def test_runner_owned_pcap_settings_cannot_hide_in_globbed_ini_segments(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from sim.domain import DocumentError
        from tools.typed_v3_fault_fixture import direct_link_document
        inv=json.loads((Path(__file__).resolve().parents[1]/
                        "capabilities/inet-4.7.0.json").read_text())
        forbidden=(
            ("**.*pcapRecorder","fileFormat"),
            ("**.*PCAPRECORDER","snaplen"),
            ("**","f*leFormat"),
            ("**","p*cketFilter"),
            ("**","snaplen"),
            ("**","*"),
            ("**","*.recordPcap"),
            ("**","pcapRecorder[0].*"),
            ("**","pcapRecorder[0].packetFilter"),
        )
        for pattern,path in forbidden:
            with self.subTest(pattern=pattern,path=path):
                document=direct_link_document(broken=False)
                document["inetOverrides"]["settings"].append({
                    "scope":"pattern","pattern":pattern,
                    "path":path,"value":True,
                })
                with self.assertRaisesRegex(DocumentError,"UNSAFE_INI_SETTING"):
                    compile_document(document,inv)

    def test_runner_owned_pcap_config_cannot_hide_inside_ini_pattern(self):
        import json
        from pathlib import Path
        from sim.compiler import compile_document
        from sim.domain import DocumentError
        from tools.typed_v3_fault_fixture import direct_link_document
        inv=json.loads((Path(__file__).resolve().parents[1]/
                        "capabilities/inet-4.7.0.json").read_text())
        # These are complete protected INI paths composed from an innocuous
        # path and a user-controlled pattern; test mixed-case variants too.
        for pattern,path in (
            ("**.pcapRecorder","fileFormat"),
            ("**.PCAPRECORDER","snaplen"),
            ("**.pcapRecorder","packetFilter"),
            ("**.eth.recordPcap","enabled"),
            ("**.eth.numPcapRecorders","value"),
        ):
            with self.subTest(pattern=pattern,path=path):
                doc=direct_link_document(broken=False)
                doc["inetOverrides"]["settings"].append({
                    "scope":"pattern","pattern":pattern,
                    "path":path,"value":True,
                })
                with self.assertRaisesRegex(DocumentError,"UNSAFE_INI_SETTING"):
                    compile_document(doc,inv)
        # A normal unrelated pattern remains usable; the guard is scoped to
        # runner-owned result options, not blanket censorship of overrides.
        doc=direct_link_document(broken=False)
        doc["inetOverrides"]["settings"].append({
            "scope":"pattern","pattern":"**","path":"displayStringTextFormat",
            "value":"display",
        })
        self.assertIn("**.displayStringTextFormat = ",compile_document(doc,inv).ini_source)

        # Opt-in PCAP is emitted by the compiler's own private flag, never
        # through a user-authored expert INI setting.
        doc=direct_link_document(broken=False)
        model=compile_document(doc,inv,record_eventlog=True,record_pcap=True)
        self.assertEqual(len(model.pcap_captures),2)
