"""Static adapter and synthetic packet checks; native evidence is collected in CI."""
import copy
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zlib

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.pcap_dhcpv6 import verify_dhcpv6_information
from tools.typed_v3_dhcpv6_fixture import dhcpv6_document
from tests.test_pcap_ndp import capture

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def option(code, value):
    return struct.pack("!HH", code, len(value)) + value


def udp_frame(src, dst, smac, dmac, sport, dport, body):
    udp = struct.pack("!HHHH", sport, dport, len(body) + 8, 0) + body
    frame = bytes.fromhex(dmac + smac + "86dd")
    frame += struct.pack("!IHBB", 6 << 28, len(udp), 17, 1)
    frame += ipaddress.IPv6Address(src).packed + ipaddress.IPv6Address(dst).packed + udp
    return frame + struct.pack("<I", zlib.crc32(frame) & 0xffffffff)


class Dhcpv6InformationTests(unittest.TestCase):
    def test_source_controls_native_apps_and_ipv6(self):
        for request in (True, False):
            with self.subTest(request=request):
                compiled = compile_document(dhcpv6_document(request_dns=request), INV)
                self.assertIn("hasIpv6 = true", compiled.ini_source)
                self.assertEqual(compiled.ini_source.count('typename = "sim.observers.SimDhcpv6Information"'), 2)
                self.assertIn("requestDns = " + str(request).lower(), compiled.ini_source)
                self.assertIn('dnsAddress = "2001:db8::53"', compiled.ini_source)

    def test_rejects_conflicting_or_unbound_source(self):
        for mutation in ("interface", "dns", "start", "link", "linklocal", "override"):
            with self.subTest(mutation=mutation):
                doc = copy.deepcopy(dhcpv6_document())
                server, client = doc["facts"][-2:]
                if mutation == "interface":
                    client["references"][0]["targetId"] = server["references"][0]["targetId"]
                elif mutation == "dns":
                    server["data"]["dnsAddress"] = "ff02::1"
                elif mutation == "start":
                    client["data"]["startTime"] = "99s"
                elif mutation == "link":
                    doc["relations"].clear()
                elif mutation == "linklocal":
                    doc["facts"].pop(0)
                else:
                    doc["inetOverrides"]["settings"].append({"scope": "global", "path": "hasIpv6", "value": False})
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_packet_replay_checks_transaction_dns_and_negative(self):
        client, server = "fe80::2", "fe80::1"
        cmac, smac = "020000000002", "020000000001"
        cid, sid = bytes.fromhex("00030001020000000002"), bytes.fromhex("00030001020000000001")
        for request_dns in (True, False):
            with self.subTest(request_dns=request_dns), tempfile.TemporaryDirectory() as folder:
                req = bytes([11, 1, 2, 3]) + option(1, cid) + option(6, bytes([0, 23 if request_dns else 24]))
                rep = bytes([7, 1, 2, 3]) + option(1, cid) + option(2, sid)
                if request_dns:
                    rep += option(23, ipaddress.IPv6Address("2001:db8::53").packed)
                packets = [udp_frame(client, "ff02::1:2", cmac, "333300010002", 546, 547, req),
                           udp_frame(server, client, smac, cmac, 547, 546, rep)]
                raw = capture(packets)
                root = Path(folder)
                (root / "capture.pcap").write_bytes(raw)
                manifest = {"pcapCaptureRequested": True, "pcapCaptures": [{"sourcePortId": "if-client-eth0", "relativePath": "capture.pcap"}],
                            "rawFilesSha256": {"capture.pcap": hashlib.sha256(raw).hexdigest()}}
                doc = dhcpv6_document(request_dns=request_dns)
                self.assertEqual(verify_dhcpv6_information(root, manifest, doc)["dnsAddress"],
                                 "2001:db8::53" if request_dns else None)
                bad = capture([packets[0], udp_frame(server, client, smac, cmac, 547, 546,
                                                  rep[:1] + b"\x04\x05\x06" + rep[4:])])
                (root / "capture.pcap").write_bytes(bad)
                manifest["rawFilesSha256"]["capture.pcap"] = hashlib.sha256(bad).hexdigest()
                with self.assertRaises(ValueError):
                    verify_dhcpv6_information(root, manifest, doc)
