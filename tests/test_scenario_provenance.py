from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sim.scenario_provenance import (
    EVIDENCE_SOURCE_FILES, bind_scenario_sources, bind_verified_status, sha256_file,
)


ROOT = Path(__file__).resolve().parents[1]


class ScenarioProvenanceTests(unittest.TestCase):
    def test_all_engine_evidence_sources_are_pinned(self):
        # A change in the parser that attributes a kernel SendHop or a native
        # vector sample changes the meaning of displayed engine evidence.
        # All such readers must be part of the authenticated source set;
        # omission previously allowed an incomplete sourceSha256 record.
        # Probe transforms and acceptance harnesses also define evidence meaning.
        required = {
            "sim/kernel_cable_hops.py",
            "sim/observed_timeline.py",
            "sim/verified_isolated_probe.py",
            "sim/icmp_probes.py",
            "sim/link_fault_probes.py",
            "sim/app.py",
            "sim/app_config.py",
            "sim/engine_run_api.py",
            "sim/engine_run_setup.py",
            "sim/engine_run_worker.py",
            "sim/channel_parameter_contracts.py",
            "sim/dhcp_source_contracts.py",
            "sim/source_semantic_contracts.py",
            "sim/pcap.py",
            "sim/pcap_wifi.py",
            "sim/pcap_pim.py",
            "sim/pcap_ripng.py",
            "sim/observers/SimRipng.ned",
            "sim/observers/cpp/SimRipng.cc",
            "sim/pcap_igmp.py",
            "sim/sca.py",
            "sim/inet_eigrp_binding.py",
            "sim/verified_eigrp_routes.py",
            "sim/inet_arp_binding.py",
            "sim/verified_arp_observation.py",
            "sim/inet_igmp_binding.py",
            "sim/inet_sctp_binding.py",
            "sim/inet_pim_binding.py",
            "tools/verify_evidence.py",
            "tools/run_probe_source_acceptance.py",
            "tools/run_v3_compound_integration.py",
            "tools/run_v3_directed_integration.py",
            "tools/run_v3_ethernet_hub_integration.py",
            "tools/run_v3_wlan_infrastructure_integration.py",
            "tools/run_v3_ppp_integration.py",
            "tools/run_v3_eigrp_integration.py",
            "tools/run_v3_sctp_integration.py",
            "tools/run_v3_pim_integration.py",
            "tools/run_v3_ripng_integration.py",
            "tools/run_v3_arp_integration.py",
            "tools/run_v3_igmp_integration.py",
            "sim/inet_wlan_interface_binding.py",
            "tools/typed_v3_compound_fixture.py",
            "tools/typed_v3_directed_fixture.py",
            "tools/typed_v3_ppp_fixture.py",
            "tools/typed_v3_eigrp_fixture.py",
            "tools/typed_v3_sctp_fixture.py",
            "tools/typed_v3_pim_fixture.py",
            "tools/typed_v3_ripng_fixture.py",
            "tools/typed_v3_arp_fixture.py",
            "tools/typed_v3_igmp_fixture.py",
            "tools/run_v3_wireless_integration.py",
            "tools/typed_v3_wireless_fixture.py",
            "tests/ospf_carrier_acceptance.py",
            "tests/packaged_browser_acceptance.py",
            "tests/three_router_ospf_acceptance.py",
        }
        required.update(path.relative_to(ROOT).as_posix()
                        for path in ROOT.glob("tools/run_v3_*_integration.py"))
        required.update(path.relative_to(ROOT).as_posix()
                        for path in (ROOT / "tests").glob("*_acceptance.py"))
        self.assertTrue(required.issubset(set(EVIDENCE_SOURCE_FILES)))
        self.assertEqual(len(EVIDENCE_SOURCE_FILES), len(set(EVIDENCE_SOURCE_FILES)))
        for relative in required:
            with self.subTest(relative=relative):
                self.assertTrue((ROOT / relative).is_file())
                self.assertEqual(len(sha256_file(ROOT / relative)), 64)

    def test_product_evidence_sources_are_in_offline_source_manifest(self):
        manifest = json.loads((ROOT / "tools/source_only_manifest.json").read_text(encoding="utf-8"))
        self.assertTrue(set(EVIDENCE_SOURCE_FILES).issubset(set(manifest["files"])))

    def test_reference_evidence_binds_exact_catalogue_inputs(self):
        document = ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json"
        expectations = ROOT / "tests/fixtures/g2/direct-hosts.expected.json"
        payload = json.loads(document.read_text(encoding="utf-8"))

        binding = bind_scenario_sources(
            payload["id"], sha256_file(document), sha256_file(expectations), root=ROOT
        )

        self.assertEqual(binding, {
            "catalogId": "direct-hosts",
            "document": "tests/fixtures/v3/scenarios/g2/direct-hosts.json",
            "expectations": "tests/fixtures/g2/direct-hosts.expected.json",
            "mode": "REFERENCE",
        })

    def test_rehashed_weaker_expectation_is_not_a_trusted_scenario(self):
        document = ROOT / "tests/fixtures/v3/scenarios/g2/direct-hosts.json"
        expectations = ROOT / "tests/fixtures/g2/direct-hosts.expected.json"
        changed = json.loads(expectations.read_text(encoding="utf-8"))
        next(item for item in changed["assertions"] if item["scalar"] == "Pings sent")["value"] = 0
        changed_bytes = (json.dumps(changed, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()

        binding = bind_scenario_sources(
            json.loads(document.read_text(encoding="utf-8"))["id"],
            sha256_file(document),
            hashlib.sha256(changed_bytes).hexdigest(),
            root=ROOT,
        )

        self.assertIsNone(binding)

    def test_reference_document_hash_must_match_the_committed_fixture(self):
        document = ROOT / "tests/fixtures/v3/scenarios/g2/missing-route.json"
        expectations = ROOT / "tests/fixtures/g2/missing-route.expected.json"
        payload = json.loads(document.read_text(encoding="utf-8"))

        binding = bind_scenario_sources(
            payload["id"], "0" * 64, sha256_file(expectations), root=ROOT
        )

        self.assertIsNone(binding)

    def test_repair_uses_the_committed_repair_rubric_with_changed_document(self):
        scenario = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/missing-route.json").read_text(encoding="utf-8"))
        repair_expectations = ROOT / "tests/fixtures/g2/missing-route.repaired.expected.json"
        changed_document_hash = hashlib.sha256(b"student-edited-network-document").hexdigest()

        binding = bind_scenario_sources(
            scenario["id"], changed_document_hash, sha256_file(repair_expectations), root=ROOT
        )

        self.assertIsNotNone(binding)
        self.assertEqual(binding["mode"], "REPAIR")
        self.assertEqual(binding["catalogId"], "missing-route")

    def test_untrusted_custom_expectations_cannot_claim_scenario_verified(self):
        self.assertEqual(bind_verified_status("SCENARIO_VERIFIED", None), "CUSTOM_ASSERTIONS_PASSED")
        self.assertEqual(bind_verified_status("SCENARIO_REJECTED", None), "CUSTOM_ASSERTIONS_FAILED")
        self.assertEqual(bind_verified_status("SCENARIO_VERIFIED", {"mode": "REFERENCE"}), "SCENARIO_VERIFIED")
        self.assertEqual(bind_verified_status("SCENARIO_REJECTED", {"mode": "REFERENCE"}), "SCENARIO_REJECTED")
        self.assertEqual(bind_verified_status("ENGINE_TESTED", None), "ENGINE_TESTED")
        self.assertEqual(bind_verified_status("SCENARIO_VERIFIED", {"mode": "REPAIR"}), "REPAIR_OUTCOME_PASSED")
        self.assertEqual(bind_verified_status("SCENARIO_REJECTED", {"mode": "REPAIR"}), "REPAIR_OUTCOME_FAILED")
        self.assertEqual(bind_verified_status("SCENARIO_VERIFIED", {"mode": "REFERENCE"}), "SCENARIO_VERIFIED")


if __name__ == "__main__":
    unittest.main()
