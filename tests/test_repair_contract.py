"""Adversarial v3 repair constraints for the live native reference catalogue."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from sim.domain import DocumentError
from sim.repair import validate_repair_candidate

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
CATALOG = {s["id"]: s for s in json.loads(
    (ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))["scenarios"]}


def baseline(case: str):
    return json.loads((ROOT / CATALOG[case]["document"]).read_text(encoding="utf-8"))


def repaired(case: str):
    return json.loads((ROOT / CATALOG[case]["repairDocument"]).read_text(encoding="utf-8"))


def check(case: str, candidate):
    return validate_repair_candidate(CATALOG[case], candidate, root=ROOT, inventory=INVENTORY)


class RepairConstraintsTests(unittest.TestCase):
    def test_unrelated_boolean_number_changes_cannot_hide_in_repair(self):
        case = "wireless-client-wrong-channel"
        candidate = repaired(case)
        setting = next(item for item in candidate["inetOverrides"]["settings"]
                       if type(item.get("value")) is bool)
        setting["value"] = int(setting["value"])
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check(case, candidate)

    def test_all_repairable_catalogue_cases_use_exact_v3_allowlists(self):
        repairable = [case for case in CATALOG.values() if case.get("repairDocument")]
        self.assertEqual(len(repairable), 48)
        for case in repairable:
            with self.subTest(case=case["id"]):
                candidate = repaired(case["id"])
                report = check(case["id"], candidate)
                self.assertEqual(report["policy"], "V3_STRUCTURAL_CONSTRAINTS_CHECKED")
                self.assertTrue(report["constraintsChecked"])
                self.assertTrue(report["changed"])
                with self.assertRaises(DocumentError) as no_op:
                    check(case["id"], baseline(case["id"]))
                self.assertIn(no_op.exception.code,
                              {"REPAIR_NOT_APPLIED", "REPAIR_STRUCTURE_CHANGED"})
                unauthorized = copy.deepcopy(candidate)
                unauthorized["revision"] += 1
                with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
                    check(case["id"], unauthorized)

    def test_switch_and_router_repairs_change_only_the_diagnosed_configuration(self):
        expected = {
            "switch-vlan-ingress-filter": ["update-fact:vlan-policy-switch-a:/data/inboundFilter/eth0"],
            "switch-trunk-egress-filter": ["update-fact:vlan-policy-switch-a:/data/outboundFilter/eth1"],
            "ipv4-router-missing-return-route": ["add-fact:router-b-left-net"],
            "ipv4-router-default-route-missing": ["add-fact:router-a-default"],
            "ipv4-static-routing-loop": ["remove-fact:router-b-loop-host-route"],
        }
        for case, changes in expected.items():
            with self.subTest(case=case):
                self.assertEqual(check(case, repaired(case))["changed"], changes)

    def test_ipv6_and_default_route_repairs_are_limited_to_the_fault(self):
        expected = {
            "ipv6-routed-forward-route-missing": ["add-fact:route-out"],
            "ipv6-routed-return-route-missing": ["add-fact:route-back"],
            "ipv6-routed-wrong-destination-prefix": ["update-fact:route-out:/data/destination"],
            "ipv6-routed-wrong-return-prefix": ["update-fact:route-back:/data/destination"],
            "ipv4-host-default-gateway-missing": ["add-fact:host-a-default"],
            "ipv4-router-default-next-hop-wrong": ["update-fact:router-a-default:/data/nextHop"],
            "ipv4-stale-route-overrides-default": ["remove-fact:router-a-stale-route"],
        }
        for case, changes in expected.items():
            with self.subTest(case=case):
                self.assertEqual(check(case, repaired(case))["changed"], changes)

    def test_router_and_link_repairs_are_limited_to_the_fault(self):
        expected = {
            "ipv4-router-wrong-destination-network": ["update-fact:router-a-right-net:/data/destination"],
            "ipv4-router-return-wrong-next-hop": ["update-fact:router-b-left-net:/data/nextHop"],
            "ipv4-router-transit-address-mismatch": ["update-fact:ip-router-b-eth0:/data/address"],
            "switch-trunk-link-interrupted": ["remove-fact:cable-down"],
            "switch-client-link-interrupted": ["remove-fact:cable-down"],
            "ipv4-router-transit-link-interrupted": ["remove-fact:cable-down"],
        }
        for case, changes in expected.items():
            with self.subTest(case=case):
                self.assertEqual(check(case, repaired(case))["changed"], changes)

    def test_common_service_repairs_change_only_the_diagnosed_setting(self):
        expected = {
            "ripv2-peer-interface-disabled": [
                "update-fact:ripv2-interface-if-router-a-ethg-1:/data/mode"],
            "dhcpv6-ia-na-no-advertise": ["update-fact:server-na:/data/respond"],
            "dhcpv6-lease-renewal-fails": ["update-fact:server-na:/data/answerRebind"],
            "dhcpv6-dns-information-not-requested": [
                "update-fact:client-info:/data/requestDns"],
            "ntp-server-silent": ["update-fact:ntp-server:/data/respond"],
        }
        for case, changes in expected.items():
            with self.subTest(case=case):
                self.assertEqual(check(case, repaired(case))["changed"], changes)

    def test_dhcp_repair_changes_only_server_start_time(self):
        candidate = repaired("dhcpv4-late-server")
        report = check("dhcpv4-late-server", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:dhcp-server:/data/startTime",
        ])
        self.assertTrue(report["constraintsChecked"])

        before = next(fact for fact in baseline("dhcpv4-late-server")["facts"]
                      if fact["id"] == "dhcp-server")
        after = next(fact for fact in candidate["facts"]
                     if fact["id"] == "dhcp-server")
        self.assertEqual(before["data"]["startTime"], "11.9s")
        self.assertNotIn("startTime", after["data"])

        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"]
             if fact["id"] == "dhcp-server")["data"]["poolEnd"] = "192.0.2.200"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("dhcpv4-late-server", unauthorized)

    def test_missing_route_repair_adds_explicit_forward_and_return_host_routes(self):
        candidate = repaired("missing-route")
        report = check("missing-route", candidate)
        self.assertEqual(report["changed"], [
            "add-fact:route-destination-source", "add-fact:route-source-destination",
        ])
        candidate["simulation"]["seed"] += 1
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("missing-route", candidate)

        missing_return = repaired("missing-route")
        missing_return["facts"] = [
            fact for fact in missing_return["facts"]
            if fact["id"] != "route-destination-source"
        ]
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("missing-route", missing_return)

    def test_vlan_repair_changes_only_the_two_host_egress_policy_values(self):
        candidate = repaired("vlan-two-switch-bad-tag")
        report = check("vlan-two-switch-bad-tag", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:vlan-policy-host-b:/data/outboundFilter/eth0",
            "update-fact:vlan-policy-host-b:/data/outboundMapper/eth0/-1",
        ])
        candidate["relations"].pop()
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("vlan-two-switch-bad-tag", candidate)

    def test_wrong_next_hop_repair_changes_only_the_static_route_next_hop(self):
        candidate = repaired("ipv4-wrong-next-hop")
        report = check("ipv4-wrong-next-hop", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:router-a-right-net:/data/nextHop",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "router-a-right-net")[
            "data"]["destination"] = "192.168.3.0/24"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("ipv4-wrong-next-hop", unauthorized)


    def test_router_gateway_address_repair_changes_only_router_lan_address(self):
        candidate = repaired("ipv4-router-gateway-address-mismatch")
        report = check("ipv4-router-gateway-address-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:ip-router-a-eth0:/data/address",
        ])

    def test_route_prefix_repair_changes_only_destination_prefix(self):
        candidate = repaired("ipv4-route-prefix-too-specific")
        report = check("ipv4-route-prefix-too-specific", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:router-a-right-net:/data/destination",
        ])

    def test_route_egress_repair_changes_only_interface_reference(self):
        candidate = repaired("ipv4-route-wrong-egress-interface")
        report = check("ipv4-route-wrong-egress-interface", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:router-a-right-net:/references",
        ])

    def test_more_specific_route_repair_removes_only_the_blackhole_host_route(self):
        candidate = repaired("ipv4-more-specific-route-blackhole")
        report = check("ipv4-more-specific-route-blackhole", candidate)
        self.assertEqual(report["changed"], [
            "remove-fact:router-a-host-blackhole",
        ])

    def test_dhcp_pool_repair_changes_only_the_pool_end(self):
        candidate = repaired("dhcpv4-scope-exhausted")
        report = check("dhcpv4-scope-exhausted", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:dhcp-server:/data/poolEnd",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "dhcp-server")[
            "data"]["leaseTime"] = "120s"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("dhcpv4-scope-exhausted", unauthorized)

    def test_default_gateway_repair_changes_only_the_client_next_hop(self):
        candidate = repaired("ipv4-wrong-default-gateway")
        report = check("ipv4-wrong-default-gateway", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:host-a-default:/data/nextHop",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "host-a-default")[
            "data"]["destination"] = "192.168.3.0/24"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("ipv4-wrong-default-gateway", unauthorized)

    def test_dns_repair_changes_only_the_server_record_name(self):
        candidate = repaired("dns-record-mismatch")
        report = check("dns-record-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:dns-server-record:/data/recordName",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "dns-server-record")[
            "data"]["recordAddress"] = "203.0.113.9"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("dns-record-mismatch", unauthorized)

    def test_missing_return_route_repair_adds_only_the_return_route(self):
        candidate = repaired("ipv4-missing-return-route")
        report = check("ipv4-missing-return-route", candidate)
        self.assertEqual(report["changed"], [
            "add-fact:route-destination-source",
        ])
        before_routes = {fact["id"] for fact in baseline("ipv4-missing-return-route")["facts"]
                         if fact["kind"] == "network.ipv4.static-route"}
        after_routes = {fact["id"] for fact in candidate["facts"]
                        if fact["kind"] == "network.ipv4.static-route"}
        self.assertEqual(before_routes, {"route-source-destination"})
        self.assertEqual(after_routes, {"route-source-destination", "route-destination-source"})

    def test_dns_wrong_a_record_repair_changes_only_the_server_address(self):
        candidate = repaired("dns-wrong-a-record")
        report = check("dns-wrong-a-record", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:dns-server-record:/data/recordAddress",
        ])
        before = next(fact for fact in baseline("dns-wrong-a-record")["facts"]
                      if fact["id"] == "dns-server-record")
        after = next(fact for fact in candidate["facts"]
                     if fact["id"] == "dns-server-record")
        self.assertEqual(before["data"]["recordAddress"], "203.0.113.77")
        self.assertEqual(after["data"]["recordAddress"], "198.51.100.27")
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"]
             if fact["id"] == "dns-server-record")["data"]["recordTtl"] = 60
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("dns-wrong-a-record", unauthorized)


    def test_dns_query_name_repair_changes_only_the_client_lookup_name(self):
        candidate = repaired("dns-query-name-mismatch")
        report = check("dns-query-name-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:dns-client-query:/data/queryName",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "dns-server-record")[
            "data"]["recordAddress"] = "203.0.113.77"
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("dns-query-name-mismatch", unauthorized)

    def test_vlan_trunk_repair_changes_only_the_ingress_allowlist(self):
        candidate = repaired("vlan-trunk-allowed-list-mismatch")
        report = check("vlan-trunk-allowed-list-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:vlan-policy-switch-b:/data/inboundFilter/*",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "vlan-policy-switch-b")[
            "data"]["outboundFilter"]["*"] = [81]
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("vlan-trunk-allowed-list-mismatch", unauthorized)

    def test_ospfv2_network_type_repair_changes_only_one_interface(self):
        candidate = repaired("ospfv2-network-type-mismatch")
        report = check("ospfv2-network-type-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:ospf-router-b-eth0:/data/networkType",
            "update-fact:ospf-router-b-eth0:/data/priority",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "ospf-router-b-eth0")[
            "data"]["areaId"] = "0.0.0.1"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("ospfv2-network-type-mismatch", unauthorized)

    def test_nat_repair_adds_only_one_static_udp_translation_fact(self):
        candidate = repaired("nat-missing-static-map")
        report = check("nat-missing-static-map", candidate)
        self.assertEqual(report["changed"], [
            "add-fact:nat-static-udp-address-map",
        ])
        unauthorized = copy.deepcopy(candidate)
        unauthorized["facts"] = [fact for fact in unauthorized["facts"]
                                  if fact["id"] != "nat-static-udp-address-map"]
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("nat-missing-static-map", unauthorized)

    def test_subnet_repair_changes_only_the_client_interface_address(self):
        candidate = repaired("ipv4-wrong-subnet-address")
        report = check("ipv4-wrong-subnet-address", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:ip-host-a-eth0:/data/address",
        ])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "ip-host-a-eth0")[
            "data"]["prefixLength"] = 23
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("ipv4-wrong-subnet-address", unauthorized)

    def test_prefix_length_repair_changes_only_both_endpoint_prefixes(self):
        candidate = repaired("ipv4-wrong-prefix-length")
        report = check("ipv4-wrong-prefix-length", candidate)
        self.assertEqual(report["changed"], [
            "update-fact:ip-host-a-eth0:/data/prefixLength",
            "update-fact:ip-host-b-eth0:/data/prefixLength",
        ])
        self.assertTrue(report["constraintsChecked"])
        for identity in ("ip-host-a-eth0", "ip-host-b-eth0"):
            original = next(fact for fact in baseline("ipv4-wrong-prefix-length")["facts"]
                            if fact["id"] == identity)
            fixed = next(fact for fact in candidate["facts"] if fact["id"] == identity)
            self.assertEqual(original["data"]["prefixLength"], 25)
            self.assertEqual(fixed["data"]["prefixLength"], 24)
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "ip-host-a-eth0")[
            "data"]["address"] = "10.0.0.2"
        with self.assertRaisesRegex(DocumentError, "REPAIR_UNRELATED_CHANGE"):
            check("ipv4-wrong-prefix-length", unauthorized)

    def test_wifi_repair_changes_only_the_client_channel(self):
        candidate = repaired("wireless-client-wrong-channel")
        report = check("wireless-client-wrong-channel", candidate)
        self.assertEqual(report["changed"], ["update-fact:wifi-host-a:/data/channelIndex"])
        self.assertTrue(report["constraintsChecked"])

    def test_physical_link_repair_removes_only_the_interruption_fact(self):
        candidate = repaired("ipv4-physical-link-interrupted")
        report = check("ipv4-physical-link-interrupted", candidate)
        self.assertEqual(report["changed"], ["remove-fact:cable-down"])
        self.assertTrue(report["constraintsChecked"])

    def test_acl_repair_removes_only_the_stale_udp_discard_policy(self):
        candidate = repaired("ipv4-egress-acl-block")
        report = check("ipv4-egress-acl-block", candidate)
        self.assertEqual(report["changed"], ["remove-fact:egress-discard"])
        unauthorized = copy.deepcopy(candidate)
        next(fact for fact in unauthorized["facts"] if fact["id"] == "echo-traffic")[
            "data"]["destinationPort"] = 1235
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("ipv4-egress-acl-block", unauthorized)

    def test_candidate_may_choose_different_values_only_at_approved_v3_paths(self):
        candidate = repaired("vlan-two-switch-bad-tag")
        host_policy = next(fact for fact in candidate["facts"] if fact["id"] == "vlan-policy-host-b")
        host_policy["data"]["outboundMapper"]["eth0"]["-1"] = 43
        host_policy["data"]["outboundFilter"]["eth0"] = [43]
        self.assertTrue(check("vlan-two-switch-bad-tag", candidate)["constraintsChecked"])

    def test_ospf_repair_preserves_ranges_and_restores_only_mismatched_core_area(self):
        candidate = repaired("ospfv2-area-mismatch")
        report = check("ospfv2-area-mismatch", candidate)
        self.assertEqual(report["changed"], [
            "remove-fact:ospf-area-1",
            "update-fact:ospf-router-b-eth0:/data/areaId",
            "update-fact:ospf-router-b:/data/areaId",
            "update-fact:ospf-router-b:/kindVersion",
        ])
        candidate["revision"] += 1
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("ospfv2-area-mismatch", candidate)

    def test_rstp_disabled_repair_adds_only_the_three_explicit_instances(self):
        candidate = repaired("rstp-disabled-loop-control")
        report = check("rstp-disabled-loop-control", candidate)
        self.assertEqual(report["changed"], [
            "add-fact:stp-bridge-a", "add-fact:stp-bridge-b", "add-fact:stp-bridge-c",
        ])
        candidate["elements"][0]["properties"]["binding"]["nedName"] = "ChangedBridge"
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("rstp-disabled-loop-control", candidate)

    def test_mixed_rstp_repair_removes_only_the_disconnected_non_stp_observation_branch(self):
        candidate = repaired("rstp-mixed-interface")
        report = check("rstp-mixed-interface", candidate)
        self.assertEqual(report["changed"], [
            "remove-element:if-non-stp-edge-ethg-0",
            "remove-element:if-observation-host-ethg-0",
            "remove-element:non-stp-edge",
            "remove-element:observation-host",
            "remove-relation:host-edge",
        ])
        candidate["simulation"]["seed"] += 1
        with self.assertRaisesRegex(DocumentError, "REPAIR_STRUCTURE_CHANGED"):
            check("rstp-mixed-interface", candidate)

    def test_repair_policy_rejects_path_traversal_and_symbolic_links(self):
        scenario = copy.deepcopy(CATALOG["missing-route"])
        scenario["repairPolicy"]["schemaVersion"] = 2.0
        with self.assertRaisesRegex(DocumentError, "INVALID_REPAIR_POLICY"):
            validate_repair_candidate(scenario, repaired("missing-route"), root=ROOT,
                                      inventory=INVENTORY)
        scenario = copy.deepcopy(CATALOG["missing-route"])
        scenario["repairPolicy"]["repairDocument"] = "../../etc/passwd"
        with self.assertRaisesRegex(DocumentError, "INVALID_REPAIR_POLICY"):
            validate_repair_candidate(scenario, repaired("missing-route"), root=ROOT,
                                      inventory=INVENTORY)
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary)
            (base/"baseline.json").write_text(json.dumps(baseline("missing-route")),encoding="utf-8")
            target=base/"target.json"
            target.write_text(json.dumps(repaired("missing-route")),encoding="utf-8")
            (base/"repair.json").symlink_to(target)
            linked=copy.deepcopy(CATALOG["missing-route"])
            linked["document"]="baseline.json"
            linked["repairPolicy"]["repairDocument"]="repair.json"
            with self.assertRaisesRegex(DocumentError,"symbolic link"):
                validate_repair_candidate(linked,repaired("missing-route"),root=base,
                                          inventory=INVENTORY)

    def test_positive_reference_has_no_causal_repair_policy(self):
        self.assertFalse(check("direct-hosts", baseline("direct-hosts"))["constraintsChecked"])


if __name__ == "__main__":
    unittest.main()
