"""Adversarial unit coverage for SHA-bound INET DHCP kernel-event banners."""
from __future__ import annotations

import unittest

from sim.verified_native_dhcp_kernel_events import verify_native_dhcp_kernel_events

NET = "SimNetwork_testfixture"
MAC = "inet::physicallayer::EthernetSignal"
PKT = "inet::Packet"


def banner(number: int, t: str, name: str, module: str,
           module_type: str, *, packet_type: str = PKT) -> str:
    return (f"** Event #{number}  t={t}  on {name} ({packet_type})  "
            f"in {NET}.{module} ({module_type}, id=41)    0% completed\n")


def positive_lines() -> list[str]:
    return [
        banner(5, "0", "DHCPDISCOVER", "client.udp", "Udp"),
        banner(12, "0.00002509", "DHCPDISCOVER", "server.eth[0].mac", "EthernetMacPhy", packet_type=MAC),
        banner(16, "0.00002509", "DHCPDISCOVER", "server.app[0]", "DhcpServer"),
        banner(17, "0.00002509", "DHCPOFFER", "server.udp", "Udp"),
        banner(23, "0.00005234", "DHCPOFFER", "client.eth[0].mac", "EthernetMacPhy", packet_type=MAC),
        banner(27, "0.00005234", "DHCPOFFER", "client.app[0]", "DhcpClient"),
        banner(28, "0.00005234", "DHCPREQUEST", "client.udp", "Udp"),
        banner(34, "0.00007839", "DHCPREQUEST", "server.eth[0].mac", "EthernetMacPhy", packet_type=MAC),
        banner(38, "0.00007839", "DHCPREQUEST", "server.app[0]", "DhcpServer"),
        banner(39, "0.00007839", "DHCPACK", "server.udp", "Udp"),
        banner(45, "0.00010564", "DHCPACK", "client.eth[0].mac", "EthernetMacPhy", packet_type=MAC),
        banner(49, "0.00010564", "DHCPACK", "client.app[0]", "DhcpClient"),
        banner(83, "5.00002932", "ping0-reply", "client.app[1]", "PingApp"),
    ]


def verify(lines: list[str], *, no_offer: bool = False) -> dict:
    return verify_native_dhcp_kernel_events(
        "".join(lines).encode(), network=NET, server="server",
        client="client", no_offer=no_offer,
    )


class KernelDhcpProofTests(unittest.TestCase):
    def test_exact_native_dora_with_real_ethernet_hops_and_icmp_reply(self):
        proof = verify(positive_lines())
        self.assertEqual(len(proof["checkedStages"]), 13)
        self.assertEqual(proof["checkedStages"][0]["simTimeSeconds"], "0")
        self.assertEqual(proof["checkedStages"][11]["simTimeSeconds"], "0.00010564")
        self.assertEqual(proof["checkedStages"][12]["simTimeSeconds"], "5.00002932")
        self.assertFalse(proof["wirePayloadDecoded"])
        self.assertFalse(proof["actualInterfaceAddressMeasured"])

    def test_negative_server_still_receives_ethernet_signal_but_no_offer(self):
        proof = verify(positive_lines()[:2], no_offer=True)
        self.assertEqual(proof["control"], "server-unavailable")
        self.assertEqual(len(proof["checkedStages"]), 2)

    def test_only_app_log_fragments_without_kernel_dispatch_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "missing/duplicated"):
            verify(["[INFO]\tSending DHCPDISCOVER.\n",
                    "[INFO]\tDHCPACK message arrived in REQUESTING state.\n"])

    def test_duplicate_ack_event_fails(self):
        lines = positive_lines()
        lines.insert(12, banner(50, "0.000106", "DHCPACK", "client.app[0]", "DhcpClient"))
        with self.assertRaisesRegex(ValueError, "monotone|missing/duplicated"):
            verify(lines)

    def test_wrong_module_for_discover_fails(self):
        lines = positive_lines()
        lines[2] = lines[2].replace("server.app[0] (DhcpServer", "client.app[0] (DhcpServer")
        with self.assertRaisesRegex(ValueError, "missing/duplicated"):
            verify(lines)

    def test_wrong_packet_type_at_link_mac_fails(self):
        lines = positive_lines()
        lines[1] = lines[1].replace(MAC, PKT)
        with self.assertRaisesRegex(ValueError, "missing/duplicated"):
            verify(lines)

    def test_no_on_wire_time_delta_fails(self):
        lines = positive_lines()
        lines[1] = lines[1].replace("t=0.00002509", "t=0")
        with self.assertRaisesRegex(ValueError, "positive transit"):
            verify(lines)

    def test_packet_time_order_fails(self):
        lines = positive_lines()
        lines[4] = lines[4].replace("t=0.00005234", "t=0.00002000")
        with self.assertRaisesRegex(ValueError, "monotone"):
            verify(lines)

    def test_native_packet_after_horizon_is_rejected(self):
        lines = positive_lines()
        lines[-1] = lines[-1].replace("t=5.00002932", "t=15")
        with self.assertRaisesRegex(ValueError, "monotone/bounded"):
            verify(lines)

    def test_offered_address_in_no_offer_case_fails(self):
        lines = positive_lines()[:2] + [positive_lines()[3]]
        with self.assertRaisesRegex(ValueError, "no-offer control"):
            verify(lines, no_offer=True)

    def test_server_app_receiving_discover_in_no_offer_case_fails(self):
        lines = positive_lines()[:3]
        with self.assertRaisesRegex(ValueError, "no-offer control"):
            verify(lines, no_offer=True)

    def test_ping_reply_in_no_offer_case_fails(self):
        lines = positive_lines()[:2] + [positive_lines()[-1]]
        with self.assertRaisesRegex(ValueError, "no-offer control"):
            verify(lines, no_offer=True)

    def test_bad_invented_banner_is_rejected(self):
        lines = positive_lines()
        lines[3] = lines[3].replace("Event #17  t=", "Event #17 time=")
        with self.assertRaisesRegex(ValueError, "unparseable"):
            verify(lines)

    def test_wrong_network_instance_fails(self):
        with self.assertRaisesRegex(ValueError, "missing/duplicated"):
            verify_native_dhcp_kernel_events(
                "".join(positive_lines()).encode(), network="SimNetwork_forged",
                server="server", client="client", no_offer=False,
            )

    def test_bad_encoding_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "malformed original"):
            verify_native_dhcp_kernel_events(
                b"\xff", network=NET, server="server", client="client", no_offer=False,
            )

    def test_invalid_module_name_rejected(self):
        with self.assertRaisesRegex(ValueError, "NED identifiers"):
            verify_native_dhcp_kernel_events(
                "".join(positive_lines()).encode(), network="../other",
                server="server", client="client", no_offer=False,
            )


if __name__ == "__main__":
    unittest.main()
