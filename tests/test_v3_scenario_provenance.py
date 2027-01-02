"""Provenance regression: typed v3 engine probes are not catalogue repairs."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from sim.domain import validate_document
from sim.scenario_provenance import EVIDENCE_SOURCE_FILES, bind_scenario_sources
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_stp_fixture import typed_stp_document
from tools.typed_v3_vlan_fixture import typed_vlan_document
from tools.typed_v3_dhcp_product_fixture import typed_v3_dhcp_no_offer_document
from tools.typed_v3_acl_fixture import ipv4_acl_document

ROOT = Path(__file__).resolve().parents[1]


def typed_acl_deny_document():
    return ipv4_acl_document("deny")


TESTS = (
    (typed_ospf_document, "ospfv2-path", "typed-v3-ospfv2-path"),
    (typed_stp_document, "rstp-ring", "typed-v3-rstp-ring"),
    (typed_vlan_document, "vlan-two-switch", "typed-v3-vlan-two-switch"),
    (typed_v3_dhcp_no_offer_document, "dhcpv4-late-server",
     "typed-v3-executable-dhcp-no-offer-before-ping"),
    (typed_acl_deny_document, "ipv4-egress-acl-block", "typed-v3-ipv4-acl-deny"),
)


class V3ScenarioProvenanceTests(unittest.TestCase):
    def test_all_g2_g3_catalogue_inputs_are_direct_v3_and_keep_distinct_oracles(self):
        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text(encoding="utf-8"))
        inventory = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
        expected_ids = {
            "direct-hosts", "switched-hosts", "missing-route",
            "vlan-two-switch", "vlan-two-switch-bad-tag", "vlan-trunk-allowed-list-mismatch",
            "ospfv2-path", "ospfv2-area-mismatch", "ospfv2-network-type-mismatch", "rstp-ring",
            "ipv4-wrong-next-hop", "ipv4-route-prefix-too-specific", "ipv4-route-wrong-egress-interface", "ipv4-more-specific-route-blackhole", "ipv4-wrong-default-gateway", "ipv4-router-gateway-address-mismatch", "dns-record-mismatch", "ipv4-missing-return-route", "dns-wrong-a-record", "dns-query-name-mismatch", "nat-missing-static-map",
            "rstp-disabled-loop-control", "rstp-mixed-interface", "dhcpv4-late-server",
            "ipv4-wrong-subnet-address", "ipv4-wrong-prefix-length", "ipv4-egress-acl-block", "dhcpv4-scope-exhausted", "ipv4-physical-link-interrupted", "wireless-client-wrong-channel",
            "switch-vlan-ingress-filter", "switch-trunk-egress-filter", "ipv4-router-missing-return-route", "ipv4-router-default-route-missing", "ipv4-static-routing-loop",
            "ipv4-router-wrong-destination-network", "ipv4-router-return-wrong-next-hop", "ipv4-router-transit-address-mismatch", "switch-trunk-link-interrupted", "switch-client-link-interrupted", "ipv4-router-transit-link-interrupted",
            "ipv6-routed-forward-route-missing", "ipv6-routed-return-route-missing", "ipv6-routed-wrong-destination-prefix", "ipv6-routed-wrong-return-prefix", "ipv4-host-default-gateway-missing", "ipv4-router-default-next-hop-wrong", "ipv4-stale-route-overrides-default",
            "ripv2-peer-interface-disabled", "dhcpv6-ia-na-no-advertise",
            "dhcpv6-lease-renewal-fails", "dhcpv6-dns-information-not-requested",
            "ntp-server-silent", "bfd-peer-silent", "ipfix-missing-template", "vxlan-vni-mismatch",
        }
        scenarios = catalogue["scenarios"]
        self.assertEqual({item["id"] for item in scenarios}, expected_ids)
        self.assertEqual(len(scenarios), len(expected_ids))
        for scenario in scenarios:
            with self.subTest(scenario=scenario["id"]):
                document_path = ROOT / scenario["document"]
                document = json.loads(document_path.read_text(encoding="utf-8"))
                self.assertEqual(document["schemaVersion"], 3)
                self.assertNotIn("migrationMetadata", document)
                self.assertEqual(validate_document(document, inventory), document)

                # The schemaVersion 1 here belongs to the assertion rubric,
                # not to a NetworkDocument source or an intermediate model.
                oracle = json.loads((ROOT / scenario["expectations"]).read_text(encoding="utf-8"))
                self.assertEqual(oracle["schemaVersion"], 1)
                self.assertIsInstance(oracle.get("assertions"), list)
                self.assertFalse({"modules", "devices", "elements", "facts"} & set(oracle))
                if scenario.get("repairDocument"):
                    repaired = json.loads((ROOT / scenario["repairDocument"]).read_text(encoding="utf-8"))
                    self.assertEqual(repaired["schemaVersion"], 3)
                    self.assertEqual(validate_document(repaired, inventory), repaired)
                    repair_oracle = json.loads(
                        (ROOT / scenario["repairExpectations"]).read_text(encoding="utf-8"))
                    self.assertEqual(repair_oracle["schemaVersion"], 1)
                    self.assertIsInstance(repair_oracle.get("assertions"), list)

                group = "g2" if scenario["id"] in {
                    "direct-hosts", "switched-hosts", "missing-route"} else "g3"
                self.assertFalse((ROOT / "tests/fixtures" / group / (scenario["id"] + ".json")).exists())

    def test_direct_v3_catalogue_sources_are_independent_of_probe_builders(self):
        for factory, name, expected_id in TESTS:
            with self.subTest(case=name):
                doc = factory()
                self.assertEqual(doc["id"], expected_id)
                catalogue_path = ROOT / "tests/fixtures/v3/scenarios/g3" / (name + ".json")
                catalogue = json.loads(catalogue_path.read_text(encoding="utf-8"))
                self.assertEqual(catalogue["schemaVersion"], 3)
                self.assertNotIn("migrationMetadata", catalogue)
                self.assertNotEqual(doc["id"], catalogue["id"])
                doc_bytes = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
                expected_bytes = (ROOT / "tests/fixtures/g3" / (name + ".expected.json")).read_bytes()
                self.assertIsNone(bind_scenario_sources(
                    doc["id"], hashlib.sha256(doc_bytes).hexdigest(),
                    hashlib.sha256(expected_bytes).hexdigest(), root=ROOT))

    def test_typed_compiler_and_fact_catalogue_are_hashed_for_engine_replay(self):
        required = (
            "capabilities/fact-model-v3.json", "sim/semantic_v3.py", "sim/engine_ir.py",
            "sim/model_binding.py",
            "sim/inet_icmp_traffic_binding.py", "sim/inet_ospfv2_binding.py",
            "sim/inet_ospfv3_binding.py", "sim/pcap_ospfv3.py",
            "tools/typed_v3_ospfv3_fixture.py", "tools/run_v3_ospfv3_integration.py",
            "sim/inet_ipv4_nat_binding.py", "sim/pcap_ipv4_nat.py", "sim/pcap_udp.py",
            "tools/typed_v3_nat_fixture.py", "tools/run_v3_nat_integration.py",
            "sim/inet_stp_binding.py", "sim/inet_vlan_binding.py",
            "sim/runtime_interactions.py",
        )
        self.assertEqual(len(EVIDENCE_SOURCE_FILES), len(set(EVIDENCE_SOURCE_FILES)))
        self.assertTrue(all((ROOT / item).is_file() for item in EVIDENCE_SOURCE_FILES))
        for filename in required:
            self.assertIn(filename, EVIDENCE_SOURCE_FILES)
        offline = json.loads((ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8"))
        self.assertIn("sim/runtime_interactions.py", offline["files"])
        self.assertEqual(offline["files"].count("sim/runtime_interactions.py"), 1)


if __name__ == "__main__":
    unittest.main()
