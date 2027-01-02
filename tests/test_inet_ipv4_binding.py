"""Versioned IPv4/route binding contract tests; these do NOT run OMNeT++."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineSetting
from sim.inet_ipv4_binding import BINDING_ID
from sim.semantic_v3 import project_v3_for_engine
from tools.typed_v3_ppp_fixture import ethernet_ppp_document, ppp_direct_document
from tools.typed_v3_ipv4_fixture import two_router_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def router_document():
    return two_router_document()


def port(doc, device_id, index):
    return next(p for p in doc["elements"] if p["kind"] == "network.interface"
                and p.get("parentId") == device_id
                and p["properties"]["binding"] == {"gate": "ethg", "index": index})


def add_route(doc, identity, device_id, destination, next_hop, interface_id, metric=None):
    data = {"destination": destination, "nextHop": next_hop}
    if metric is not None:
        data["metric"] = metric
    doc["facts"].append({
        "id": identity, "kind": "network.ipv4.static-route", "kindVersion": 1,
        "ownerId": device_id, "data": data,
        "references": [{"role": "outgoing-interface", "targetId": interface_id}],
    })


class InetIpv4BindingTests(unittest.TestCase):
    def test_adapter_is_explicitly_versioned_and_deterministic(self):
        self.assertIn("inet-4.7.0", BINDING_ID)
        doc = router_document()
        first = compile_document(doc, INV)
        second = compile_document(doc, INV)
        self.assertEqual(first.ini_source, second.ini_source)
        self.assertIn('names=\\"eth0\\"', first.ini_source)
        self.assertIn('names=\\"eth1\\"', first.ini_source)
        self.assertIn("192.168.1.2", first.ini_source)
        self.assertIn("192.168.60.1", first.ini_source)

    def test_requested_native_route_dump_is_projected_by_the_ipv4_adapter(self):
        doc = router_document()
        configurator = next(
            item for item in doc["elements"]
            if item["properties"].get("binding", {}).get("nedType", "").endswith(
                "Ipv4NetworkConfigurator"
            )
        )
        configurator["properties"]["binding"]["parameters"]["dumpRoutes"] = True

        plan = project_v3_for_engine(doc, INV)
        observed_settings = [
            setting for setting in plan.settings
            if setting.path == "cmdenv-express-mode"
        ]
        self.assertEqual(
            observed_settings,
            [EngineSetting("global", "cmdenv-express-mode", False)],
        )
        compiled = compile_document(doc, INV)
        self.assertEqual(compiled.ini_source.count("cmdenv-express-mode = false"), 1)

    def test_static_route_uses_explicit_owner_output_interface_and_disables_autoroutes(self):
        doc = router_document()
        add_route(doc, "r1", "router-a", "10.99.0.0/24", "192.168.60.2",
                  port(doc, "router-a", 1)["id"], metric=5)
        result = compile_document(doc, INV)
        self.assertIn("10.99.0.0", result.ini_source)
        self.assertIn("192.168.60.2", result.ini_source)
        self.assertIn("addStaticRoutes = false", result.ini_source)
        self.assertIn('interface=\\"eth1\\"', result.ini_source)

    def test_multicast_router_static_route_uses_explicit_output_interface(self):
        doc = router_document()
        router = next(item for item in doc["elements"] if item["id"] == "router-a")
        router["properties"]["binding"]["nedType"] = "inet.node.inet.MulticastRouter"
        add_route(doc, "multicast-router-route", "router-a", "10.99.0.0/24",
                  "192.168.60.2", port(doc, "router-a", 1)["id"])
        result = compile_document(doc, INV)
        self.assertIn("10.99.0.0", result.ini_source)
        self.assertIn("192.168.60.2", result.ini_source)
        self.assertIn("addStaticRoutes = false", result.ini_source)
        self.assertIn('interface=\\"eth1\\"', result.ini_source)

    def test_v3_manual_routes_must_remain_enabled_without_shortest_path_synthesis(self):
        doc = ethernet_ppp_document()
        output = compile_document(validate_document(doc, INV), INV)
        self.assertIn("addStaticRoutes = false", output.ini_source)
        self.assertIn("addManualRoutes = true", output.ini_source)
        self.assertIn("route", output.ini_source)
        for authority in ("module-override", "ned-parameter", "pattern-override"):
            altered = ethernet_ppp_document()
            if authority == "module-override":
                altered["inetOverrides"]["settings"].append({
                    "scope": "module", "moduleId": "ip-config",
                    "path": "addManualRoutes", "value": False,
                })
            elif authority == "pattern-override":
                altered["inetOverrides"]["settings"].append({
                    "scope": "pattern", "pattern": "**",
                    "path": "addManualRoutes", "value": False,
                })
            else:
                configurator = next(item for item in altered["elements"]
                                    if item["id"] == "ip-config")
                configurator["properties"]["binding"]["parameters"][
                    "addManualRoutes"] = False
            with self.subTest(authority=authority):
                with self.assertRaisesRegex(DocumentError,
                                            "DUPLICATE_SEMANTIC_AUTHORITY"):
                    compile_document(altered, INV)

    def test_no_static_route_facts_never_enable_inet_autoroutes(self):
        doc = ppp_direct_document()  # two explicit /24 addresses, ZERO route facts
        self.assertFalse(any(f["kind"] == "network.ipv4.static-route" for f in doc["facts"]))
        compiled = compile_document(doc, INV)
        self.assertIn("addStaticRoutes = false", compiled.ini_source)
        self.assertIn("assignAddresses = true", compiled.ini_source)
        self.assertNotIn("10.x.x.x", compiled.ini_source)

    def test_v3_omitted_ip_on_live_interface_is_preserved_but_not_executable(self):
        doc = ethernet_ppp_document()
        doc["facts"] = [f for f in doc["facts"] if f["id"] != "ip-router-ppp"]
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_v3_manual_policy_blocks_inet_auto_override(self):
        doc = ppp_direct_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "ip-config",
            "path": "addStaticRoutes", "value": True,
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)
        doc = ppp_direct_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**",
            "path": "assignAddresses", "value": False,
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_zero_route_control_preserves_source_topology_and_identity(self):
        positive = ethernet_ppp_document()
        missing = ethernet_ppp_document(missing_route=True)
        empty = ethernet_ppp_document(no_static_routes=True)
        for doc in (missing, empty):
            self.assertEqual(doc["id"], positive["id"])
            self.assertEqual(doc["simulation"], positive["simulation"])
            self.assertEqual(doc["relations"], positive["relations"])
            self.assertEqual(doc["elements"], positive["elements"])
            self.assertEqual(
                [f for f in doc["facts"] if f["kind"] != "network.ipv4.static-route"],
                [f for f in positive["facts"] if f["kind"] != "network.ipv4.static-route"],
            )
        self.assertIn("addStaticRoutes = false", compile_document(empty, INV).ini_source)

    def test_nodes_resolve_a_nonstandard_global_configurator_name(self):
        doc = router_document()
        configurator = next(item for item in doc["elements"]
                            if item["kind"] == "network.device"
                            and item["properties"]["binding"]["nedType"].endswith("Ipv4NetworkConfigurator"))
        configurator["properties"]["binding"]["nedName"] = "cfgConfigurator"

        result = compile_document(doc, INV)

        self.assertIn(
            f'*.{result.module_names["router-a"]}.ipv4.configurator.networkConfiguratorModule = "cfgConfigurator"',
            result.ini_source,
        )

    def test_network_configurator_module_override_cannot_shadow_typed_binding(self):
        doc = router_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "ipv4.configurator.networkConfiguratorModule",
            "value": "wrongConfigurator",
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_duplicate_primary_ip_on_one_port_fails_closed(self):
        doc = router_document()
        selected = port(doc, "router-a", 0)["id"]
        doc["facts"] = [f for f in doc["facts"]
                        if not (f["kind"] == "network.ipv4.address"
                                and f.get("ownerId") == selected)]
        for identity, address in (("dup-a", "10.1.1.1"), ("dup-b", "10.1.1.2")):
            doc["facts"].append({
                "id": identity, "kind": "network.ipv4.address", "kindVersion": 1,
                "ownerId": selected,
                "data": {"address": address, "prefixLength": 24}, "references": [],
            })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_ADDRESS"):
            compile_document(doc, INV)

    def test_unbound_switch_address_is_rejected_without_using_a_generic_guess(self):
        doc = json.loads((ROOT / "tests/fixtures/v3/scenarios/g3/vlan-two-switch.json").read_text(encoding="utf-8"))
        selected = next(p for p in doc["elements"] if p["kind"] == "network.interface"
                        and next(d for d in doc["elements"] if d["id"] == p["parentId"])
                        ["properties"]["binding"]["nedType"] == "inet.node.ethernet.EthernetSwitch")
        doc["facts"].append({
            "id": "bad", "kind": "network.ipv4.address", "kindVersion": 1,
            "ownerId": selected["id"],
            "data": {"address": "10.9.9.1", "prefixLength": 24}, "references": [],
        })
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_configurator_xml_and_typed_ipv4_cannot_compete(self):
        doc = router_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "configurator", "path": "config",
            "value": {"type": "xml", "value": "<config/>"},
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_unrelated_module_config_parameter_does_not_shadow_global_ipv4(self):
        doc = router_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "router-b", "path": "config",
            "value": "opaque non-IPv4 configuration",
        })
        compiled = compile_document(doc, INV)  # Source contract, not engine proof.
        self.assertIn("192.168.1.1", compiled.ini_source)
        self.assertIn('config = "opaque non-IPv4 configuration"', compiled.ini_source)

    def test_actual_configurator_module_config_remains_blocked(self):
        doc = router_document()
        configurator = next(item for item in doc["elements"] if item["id"] == "configurator")
        configurator["properties"]["binding"]["parameters"]["config"] = "<config/>"
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_wildcard_config_is_still_fail_closed(self):
        doc = router_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "config",
            "value": {"type": "xml", "value": "<config/>"},
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(doc, INV)

    def test_product_ipv4_ingress_rejects_v1_v2_without_migration(self):
        for version in (1, 2):
            doc = {"schemaVersion": version}
            with self.subTest(version=version), self.assertRaisesRegex(
                DocumentError, "UNSUPPORTED_SCHEMA",
            ):
                compile_document(doc, INV)

    def test_route_output_interface_must_belong_to_route_owner(self):
        doc = router_document()
        add_route(doc, "wrong-owner", "router-a", "10.99.0.0/24", "192.168.60.2",
                  port(doc, "router-b", 0)["id"])
        with self.assertRaises(DocumentError):
            compile_document(doc, INV)


if __name__ == "__main__":
    unittest.main()
