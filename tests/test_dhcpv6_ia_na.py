"""Source contracts and synthetic wire replay. Native proof is a separate CI gate."""
import hashlib
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.pcap_dhcpv6 import verify_dhcpv6_na
from tests.test_dhcpv6_information import option, udp_frame
from tests.test_pcap_ndp import capture, frame
from tools.typed_v3_dhcpv6_fixture import dhcpv6_na_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


def packets(respond):
    cm, sm = "020000000002", "020000000001"
    cid, sid = bytes.fromhex("00030001" + cm), bytes.fromhex("00030001" + sm)
    address = ipaddress.IPv6Address("2001:db8::100").packed
    def ia(t1, t2, leased=False, offered=False):
        result = struct.pack("!III", 7, t1, t2)
        if leased:
            result += option(5, address + struct.pack("!II", 60 if offered else 0, 90 if offered else 0))
        return option(3, result)
    def msg(kind, xid, opts):
        return bytes([kind]) + xid.to_bytes(3, "big") + opts
    sol = msg(1, 123, option(1, cid) + ia(0, 0))
    result = [udp_frame("fe80::2", "ff02::1:2", cm, "333300010002", 546, 547, sol)]
    if respond:
        answer = option(1, cid) + option(2, sid)
        result += [
            udp_frame("fe80::1", "fe80::2", sm, cm, 547, 546, msg(2, 123, answer + ia(30, 45, True, True))),
            udp_frame("fe80::2", "ff02::1:2", cm, "333300010002", 546, 547,
                      msg(3, 124, answer + ia(0, 0, True))),
            udp_frame("fe80::1", "fe80::2", sm, cm, 547, 546, msg(7, 124, answer + ia(30, 45, True, True))),
            frame(135, "::", "ff02::1:ff00:100", cm, "3333ff000100", b"\0" * 4 + address, 255),
        ]
    return result


class Dhcpv6IaNaTests(unittest.TestCase):
    def test_source_controls_native_profile(self):
        for respond in (True, False):
            compiled = compile_document(dhcpv6_na_document(respond=respond), INV)
            self.assertIn('ipv6.typename = "sim.observers.SimIpv6NetworkLayer"', compiled.ini_source)
            self.assertIn("respond = " + str(respond).lower(), compiled.ini_source)
            self.assertIn("iaid = 7", compiled.ini_source)
            self.assertIn('address = "2001:db8::100"', compiled.ini_source)

    def test_rejects_unsupported_source(self):
        for mutation in ("linklocal", "multicast", "t1", "t2", "lifetime", "start", "iaid", "interface", "override"):
            with self.subTest(mutation=mutation):
                doc = dhcpv6_na_document()
                server, client = doc["facts"][-2:]
                if mutation == "linklocal": server["data"]["address"] = "fe80::1"
                elif mutation == "multicast": server["data"]["address"] = "ff02::1"
                elif mutation == "t1": server["data"]["t1"] = 12
                elif mutation == "t2": server["data"]["t2"] = 25
                elif mutation == "lifetime": server["data"]["validLifetime"] = 50
                elif mutation == "start": client["data"]["startTime"] = "9s"
                elif mutation == "iaid": client["data"]["iaid"] = 0
                elif mutation == "interface": client["references"] = server["references"]
                else: doc["inetOverrides"]["settings"].append({"scope": "global", "path": "hasIpv6", "value": False})
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)

    def test_wire_requires_order_identifiers_lifetimes_and_dad(self):
        for respond in (True, False):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                frames = packets(respond)
                def verify(frames):
                    raw = capture(frames)
                    (root / "trace.pcap").write_bytes(raw)
                    manifest = {"pcapCaptureRequested": True,
                                "pcapCaptures": [{"sourcePortId": "if-client-eth0", "relativePath": "trace.pcap"}],
                                "rawFilesSha256": {"trace.pcap": hashlib.sha256(raw).hexdigest()}}
                    return verify_dhcpv6_na(root, manifest, dhcpv6_na_document(respond=respond))
                result = verify(frames)
                self.assertEqual(result.get("address"), "2001:db8::100" if respond else None)
                if respond:
                    for broken in (frames[:-1], [frames[0], frames[2], frames[1], *frames[3:]],
                                   [frames[0], frames[1], frames[2], frames[4]]):
                        with self.assertRaises(ValueError):
                            verify(broken)
                else:
                    with self.assertRaises(ValueError):
                        verify(packets(True))
