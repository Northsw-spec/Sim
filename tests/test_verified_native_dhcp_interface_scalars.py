"""Adversarial source-only checks for real INET DHCP interface-table witness."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import validate_document
from sim.verified_native_dhcp_interface_scalars import (
    KEYS, parse_dhcp_ipv4_native_scalars, verify_dhcp_ipv4_native_control,
)
from tools.run_native_dhcp_address_probe import augment_native_dhcp_ned, native_dhcp_research_capture_ini
from tools.typed_v3_dhcp_native_fixture import native_dhcp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
NETWORK = "SimNetwork_nativeproof"


def sample(**replacement: int) -> dict[str, int]:
    data = {
        "dhcpProbe.before.unassigned": 1,
        "dhcpProbe.before.address": 0,
        "dhcpProbe.before.netmask": 0xFFFFFFFF,
        "dhcpProbe.after.unassigned": 0,
        "dhcpProbe.after.address": int(ipaddress.IPv4Address("192.0.2.100")),
        "dhcpProbe.after.netmask": int(ipaddress.IPv4Address("255.255.255.0")),
    }
    data.update(replacement)
    return data


def record(data: dict[str, int], *, owner: str = NETWORK + ".dhcpAddressProbe") -> bytes:
    return "".join(f'scalar {owner} {k} {v}\n' for k, v in data.items()).encode()


class NativeDhcpIpv4ProbeTests(unittest.TestCase):
    def test_exact_native_sca_scalars_and_no_server_control(self):
        positive = sample()
        negative = sample(**{
            "dhcpProbe.after.unassigned": 1,
            "dhcpProbe.after.address": 0,
            "dhcpProbe.after.netmask": 0xFFFFFFFF,
        })
        self.assertEqual(parse_dhcp_ipv4_native_scalars(
            record(positive), network=NETWORK), positive)
        self.assertEqual(parse_dhcp_ipv4_native_scalars(
            record(negative), network=NETWORK), negative)
        report = verify_dhcp_ipv4_native_control(positive, negative)
        self.assertEqual(report["positiveAddress"], "192.0.2.100")
        self.assertEqual(report["status"], "TWO_NATIVE_INTERFACE_TABLE_STATES_VERIFIED")

    def test_native_source_insertion_is_deterministic_and_research_only(self):
        doc = native_dhcp_document()
        model = compile_document(validate_document(doc, INV), INV)
        changed = augment_native_dhcp_ned(model.ned_source)
        self.assertEqual(changed.count("dhcpAddressProbe: DhcpInterfaceAddressProbe"), 1)
        self.assertEqual(changed.count("import sim.observers.DhcpInterfaceAddressProbe;"), 1)
        self.assertIn("server.ethg[0] <--> Eth100M <--> client.ethg[0];", changed)
        self.assertEqual(doc["schemaVersion"], 1)
        self.assertNotIn("facts", doc)
        with self.assertRaisesRegex(ValueError, "unapproved"):
            augment_native_dhcp_ned(changed)


    def test_pcap_capture_options_are_owned_only_by_native_research_runner(self):
        doc = native_dhcp_document()
        model = compile_document(validate_document(doc, INV), INV)
        ini = native_dhcp_research_capture_ini(model.ini_source)
        for owner in ("client", "server"):
            self.assertIn(f"*.{owner}.eth[0].recordPcap = true", ini)
            self.assertIn(
                f"*.{owner}.eth[0].pcapRecorder[0].fileFormat = \"pcap\"", ini)
            self.assertIn(
                f'*.{owner}.eth[0].pcapRecorder[0].pcapFile = "'
                + '$' + f'{{resultdir}}/dhcp-{owner}.pcap"', ini)
            self.assertIn(f'*.{owner}.fcsMode = "computed"', ini)
            self.assertIn(f'*.{owner}.ipv4.ip.checksumMode = "computed"', ini)
            self.assertIn(f'*.{owner}.udp.checksumMode = "computed"', ini)
        self.assertEqual(ini.count("recordPcap = true"), 2)
        self.assertNotIn("recordPcap", model.ini_source)
        self.assertNotIn("recordPcap", str(doc))
        with self.assertRaisesRegex(ValueError, "unapproved source"):
            native_dhcp_research_capture_ini(ini)

    def test_rfc2131_research_client_variant_is_not_a_source_setting(self):
        model = compile_document(
            validate_document(native_dhcp_document(), INV), INV)
        original = native_dhcp_research_capture_ini(model.ini_source)
        patched = native_dhcp_research_capture_ini(
            model.ini_source, corrected_client=True)
        selector = '*.client.app[0].typename = "sim.observers.Rfc2131DhcpClient"'
        self.assertNotIn(selector, original)
        self.assertEqual(patched.count(selector), 1)
        self.assertNotIn('*.client.app[0].typename = "DhcpClient"', patched)
        self.assertEqual(patched.count("*.client.app[0].typename"), 1)
        self.assertNotIn("Rfc2131DhcpClient", model.ini_source)
        self.assertNotIn("Rfc2131DhcpClient", str(native_dhcp_document()))
        with self.assertRaisesRegex(ValueError, "unapproved source"):
            native_dhcp_research_capture_ini(patched)
        with self.assertRaisesRegex(ValueError, "unapproved source"):
            native_dhcp_research_capture_ini(original)
        with self.assertRaisesRegex(ValueError, "explicit bool"):
            native_dhcp_research_capture_ini(
                model.ini_source, corrected_client=1)
        with self.assertRaisesRegex(ValueError, "exactly one original typename"):
            native_dhcp_research_capture_ini(
                model.ini_source.replace(
                    '*.client.app[0].typename = "DhcpClient"',
                    '*.client.app[0].typename = "WrongClient"'),
                corrected_client=True)


    def test_out_of_pool_client_and_guarded_server_are_research_only(self):
        source = compile_document(
            validate_document(native_dhcp_document(), INV), INV).ini_source
        attacking = native_dhcp_research_capture_ini(
            source, out_of_pool_client=True)
        guarded = native_dhcp_research_capture_ini(
            source, out_of_pool_client=True, guarded_server=True)
        in_range = native_dhcp_research_capture_ini(
            source, guarded_server=True)
        client_selector = '*.client.app[0].typename = "sim.observers.OutOfPoolDhcpClient"'
        server_selector = '*.server.app[0].typename = "sim.observers.PoolGuardDhcpServer"'
        self.assertIn(client_selector, attacking)
        self.assertNotIn(server_selector, attacking)
        self.assertIn(client_selector, guarded)
        self.assertIn(server_selector, guarded)
        self.assertIn(server_selector, in_range)
        self.assertNotIn(client_selector, in_range)
        for setting in (attacking, guarded, in_range):
            self.assertEqual(setting.count("*.client.app[0].typename"), 1)
            self.assertEqual(setting.count("*.server.app[0].typename"), 1)
            self.assertNotIn('*.client.app[0].typename = "DhcpClient"'
                             if client_selector in setting else
                             '*.server.app[0].typename = "DhcpServer"',
                             setting if client_selector in setting else
                             guarded)
            with self.assertRaisesRegex(ValueError, "unapproved source"):
                native_dhcp_research_capture_ini(setting)
        self.assertNotIn("OutOfPoolDhcpClient", source)
        self.assertNotIn("PoolGuardDhcpServer", source)
        self.assertNotIn("OutOfPoolDhcpClient", str(native_dhcp_document()))

    def test_native_pool_variant_rejects_bad_selector_and_bool(self):
        source = compile_document(
            validate_document(native_dhcp_document(), INV), INV).ini_source
        with self.assertRaisesRegex(ValueError, "mutually exclusive"):
            native_dhcp_research_capture_ini(
                source, corrected_client=True, out_of_pool_client=True)
        with self.assertRaisesRegex(ValueError, "explicit bool"):
            native_dhcp_research_capture_ini(source, guarded_server=1)
        with self.assertRaisesRegex(ValueError, "exactly one original typename"):
            native_dhcp_research_capture_ini(
                source.replace('*.server.app[0].typename = "DhcpServer"',
                               '*.server.app[0].typename = "WrongServer"'),
                guarded_server=True)
        with self.assertRaisesRegex(ValueError, "exactly one original typename"):
            native_dhcp_research_capture_ini(
                source.replace('*.client.app[0].typename = "DhcpClient"',
                               '*.client.app[0].typename = "WrongClient"'),
                out_of_pool_client=True)

    def test_occupied_and_cross_mac_reboot_probe_replaces_exact_one_typename(self):
        source = compile_document(
            validate_document(native_dhcp_document(), INV), INV).ini_source
        for variant, name in (
            ("collision_client", "LeaseCollisionDhcpClient"),
            ("reboot_client", "CrossMacRebootDhcpClient"),
            ("ciaddr_client", "CrossMacCiaddrDhcpClient"),
        ):
            with self.subTest(variant=variant):
                ini = native_dhcp_research_capture_ini(source, **{variant: True})
                self.assertEqual(ini.count("*.client.app[0].typename"), 1)
                self.assertIn(
                    '*.client.app[0].typename = "sim.observers.' + name + '"',
                    ini)
                self.assertNotIn('*.client.app[0].typename = "DhcpClient"', ini)
                self.assertEqual(ini.count("*.server.app[0].typename"), 1)
                self.assertNotIn(name, source)
                with self.assertRaisesRegex(ValueError, "unapproved source"):
                    native_dhcp_research_capture_ini(ini)
                with self.assertRaisesRegex(ValueError, "exactly one original typename"):
                    native_dhcp_research_capture_ini(
                        source.replace(
                            '*.client.app[0].typename = "DhcpClient"',
                            '*.client.app[0].typename = "WrongClient"'),
                        **{variant: True})
        for rejected in (
            {"collision_client": True, "reboot_client": True},
            {"collision_client": True, "out_of_pool_client": True},
            {"reboot_client": True, "corrected_client": True},
            {"ciaddr_client": True, "reboot_client": True},
            {"ciaddr_client": True, "collision_client": True},
        ):
            with self.subTest(rejected=rejected), self.assertRaisesRegex(
                    ValueError, "mutually exclusive"):
                native_dhcp_research_capture_ini(source, **rejected)
        for rejected in ({"collision_client": 1}, {"reboot_client": "yes"},
                         {"ciaddr_client": 1}):
            with self.subTest(rejected=rejected), self.assertRaisesRegex(
                    ValueError, "explicit bool"):
                native_dhcp_research_capture_ini(source, **rejected)

    def test_untrusted_pcap_override_not_accepted_as_capture_source(self):
        model = compile_document(
            validate_document(native_dhcp_document(), INV), INV)
        for suffix in (
            '*.client.eth[0].pcapRecorder[0].fileFormat = "pcap"',
            "*.client.eth[0].recordPcap = true",
            '*.server.fcsMode = "computed"',
            '*.client.udp.checksumMode = "disabled"',
        ):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(
                    ValueError, "unapproved source"):
                native_dhcp_research_capture_ini(model.ini_source + "\n" + suffix + "\n")


    def test_native_source_insertion_blocks_incomplete_topology(self):
        original = compile_document(
            validate_document(native_dhcp_document(), INV), INV).ned_source
        for bad in (
            original.replace("client: StandardHost", "client: Router"),
            original.replace("server.ethg[0]", "server.ethg[1]"),
            original.replace("    connections:\n", "    connections allowunconnected:\n"),
        ):
            with self.subTest(bad=bad[:100]):
                with self.assertRaisesRegex(ValueError, "unapproved"):
                    augment_native_dhcp_ned(bad)

    def test_wrong_owner_and_duplicate_native_scalar_are_rejected(self):
        data = sample()
        with self.assertRaisesRegex(ValueError, "module owner"):
            parse_dhcp_ipv4_native_scalars(
                record(data, owner=NETWORK + ".client.app[0]"), network=NETWORK)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_dhcp_ipv4_native_scalars(
                record(data) + record(data), network=NETWORK)

    def test_nonintegral_missing_oversized_and_untrusted_native_sca(self):
        data = sample()
        for bad in (
            record({k: v for k, v in data.items() if k != "dhcpProbe.before.address"}),
            record(data).replace(
                b"dhcpProbe.after.address 3221226084",
                b"dhcpProbe.after.address 3221226084.2",
            ),
            record(data).replace(
                b"dhcpProbe.after.address 3221226084",
                b"dhcpProbe.after.address 9999999999",
            ),
            b"\xff" + record(data),
            b"X" * (2 * 1024 * 1024 + 1),
        ):
            with self.subTest(size=len(bad)):
                with self.assertRaises(ValueError):
                    parse_dhcp_ipv4_native_scalars(bad, network=NETWORK)

    def test_invalid_module_network_name_rejected(self):
        for name in ("../../elsewhere", "sim.generated.Network", "Forged", ""):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    parse_dhcp_ipv4_native_scalars(record(sample()), network=name)

    def test_negative_case_stays_unassigned_after_dhcp(self):
        pos = sample()
        bad = sample()
        with self.assertRaisesRegex(ValueError, "no-server"):
            verify_dhcp_ipv4_native_control(pos, bad)

    def test_before_dhcp_address_is_not_allowed_even_if_after_is_correct(self):
        preassigned = sample(**{
            "dhcpProbe.before.unassigned": 0,
            "dhcpProbe.before.address": int(ipaddress.IPv4Address("192.0.2.100")),
        })
        negative = sample(**{
            "dhcpProbe.after.unassigned": 1,
            "dhcpProbe.after.address": 0,
        })
        with self.assertRaisesRegex(ValueError, "before DHCP"):
            verify_dhcp_ipv4_native_control(preassigned, negative)

    def test_wrong_native_subnet_and_ip_are_rejected(self):
        negative = sample(**{
            "dhcpProbe.after.unassigned": 1,
            "dhcpProbe.after.address": 0,
        })
        for bad in (
            sample(**{"dhcpProbe.after.netmask": 0xFFFF0000}),
            sample(**{"dhcpProbe.after.address": int(ipaddress.IPv4Address("192.0.2.101"))}),
            sample(**{"dhcpProbe.after.unassigned": 1}),
        ):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "lease IPv4"):
                    verify_dhcp_ipv4_native_control(bad, negative)

    def test_bool_values_are_never_valid_native_integer_scalar_proofs(self):
        positive = sample(**{"dhcpProbe.before.unassigned": True})
        negative = sample(**{
            "dhcpProbe.after.unassigned": 1,
            "dhcpProbe.after.address": 0,
        })
        with self.assertRaisesRegex(ValueError, "unsigned native integers"):
            verify_dhcp_ipv4_native_control(positive, negative)

    def test_known_scalar_set_is_exact(self):
        self.assertEqual(len(KEYS), 6)


if __name__ == "__main__":
    unittest.main()
