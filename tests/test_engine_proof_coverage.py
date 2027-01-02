"""Adversarial release gates against false protocol proof from green source tests."""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim.binding_registry import GRAPH_BINDINGS
from sim.domain import validate_document
from tools.audit_engine_coverage import (
    CoverageError, _check_case, _check_original_raw,
    _extract_suite_cases, _index_original_raw_manifests, _sha,
    audit_engine, validate_contract, _assert_source_case_contract,
    _assert_same_control_family, _assert_original_run_inventory_complete,
    _assert_exact_suite_case_ids,
)
from tools.typed_v3_mixed_fixture import (
    ospf_icmp_document, ospf_v2_instance_icmp_document, vlan_rstp_icmp_document,
)
from tools.typed_v3_multiapp_fixture import three_family_document
from tools.typed_v3_dhcp_product_fixture import (
    typed_v3_dhcp_document, typed_v3_dhcp_staggered_document,
    typed_v3_dhcp_no_offer_document, typed_v3_dhcp_last_host_document,
    typed_v3_dhcp_t1_renew_document, typed_v3_dhcp_t2_rebind_document,
    typed_v3_dhcp_dual_t1_document,
)
from tools.typed_v3_tcp_fixture import typed_tcp_vlan_document
from tools.typed_v3_ospfv3_fixture import ospfv3_document
from tools.typed_v3_nat_fixture import ipv4_nat_document
from tools.typed_v3_fault_fixture import (
    timed_link_failure_document, direct_link_document, parallel_link_document,
    high_volume_direct_link_document, high_volume_direct_link_expectations,
    cross_pod_local_ethernet_fault_document,
    directed_arc_and_physical_fault_document,
)

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
MANIFEST = json.loads((ROOT / "capabilities/engine-proof-coverage-v1.json")
                      .read_text(encoding="utf-8"))
COMMIT = "a" * 40


class EngineProofCoverageContracts(unittest.TestCase):
    def test_exact_fact_registration_requires_a_declared_motor_proof(self):
        suites = validate_contract(MANIFEST)
        # Requiring named protocol suites is a stronger invariant than
        # freezing the count when capabilities expand.
        self.assertEqual(len(suites), 39)
        dns = next(x for x in suites if x["id"] == "v3-dns-evidence")
        self.assertEqual(dns["expectedCases"], 2)
        self.assertEqual(dns["requiredCaseIds"], ["dns-a-positive"])
        self.assertEqual(dns["requiredNegativeIds"], ["dns-a-nxdomain"])
        self.assertEqual(dns["allCaseIds"], ["dns-a-positive", "dns-a-nxdomain"])
        self.assertIn("v3-dns-evidence", MANIFEST["proofSourceSuiteIds"])
        ospfv3 = next(x for x in suites if x["id"] == "v3-ospfv3-evidence")
        self.assertEqual(ospfv3["expectedCases"], 2)
        self.assertEqual(ospfv3["requiredCaseIds"], ["typed-v3-ospfv3-route"])
        self.assertEqual(ospfv3["requiredNegativeIds"], ["typed-v3-ospfv3-area-mismatch"])
        self.assertEqual(
            {"network.routing.ospfv3.instance@1", "network.routing.ospfv3.interface@1"}
            & set(MANIFEST["requiredBoundFactKinds"]),
            {"network.routing.ospfv3.instance@1", "network.routing.ospfv3.interface@1"},
        )
        self.assertIn("v3-ospfv3-evidence", MANIFEST["proofSourceSuiteIds"])
        nat = next(x for x in suites if x["id"] == "v3-nat-evidence")
        self.assertEqual(nat["expectedCases"], 2)
        self.assertEqual(nat["requiredCaseIds"], ["nat-static-udp-positive"])
        self.assertEqual(nat["requiredNegativeIds"], ["nat-static-udp-no-translation"])
        self.assertIn("network.nat.ipv4.static-map@1", MANIFEST["requiredBoundFactKinds"])
        self.assertIn("v3-nat-evidence", MANIFEST["proofSourceSuiteIds"])
        self.assertEqual(
            ["network.service.dns-server@2", "network.traffic.dns-query@1"],
            sorted(kind for kind in MANIFEST["requiredBoundFactKinds"]
                   if kind.startswith("network.service.dns-server@")
                   or kind.startswith("network.traffic.dns-query@")),
        )
        bgp = next(x for x in suites if x["id"] == "v3-bgp-evidence")
        self.assertEqual(bgp["expectedCases"], 1)
        self.assertEqual(bgp["requiredCaseIds"], ["typed-v3-bgpv4-direct-ebgp-route-cycle"])
        self.assertEqual(bgp["allCaseIds"], ["typed-v3-bgpv4-direct-ebgp-route-cycle"])
        self.assertIn("v3-bgp-evidence", MANIFEST["proofSourceSuiteIds"])
        self.assertIn("network.routing.bgpv4.instance@1", MANIFEST["requiredBoundFactKinds"])
        ripv2 = next(x for x in suites if x["id"] == "v3-ripv2-evidence")
        self.assertEqual(ripv2["expectedCases"], 2)
        self.assertEqual(ripv2["requiredCaseIds"], ["typed-v3-ripv2-direct-pair-positive"])
        self.assertEqual(ripv2["requiredNegativeIds"], [
            "typed-v3-ripv2-peer-interface-disabled",
        ])
        self.assertEqual(ripv2["allCaseIds"], [
            "typed-v3-ripv2-direct-pair-positive",
            "typed-v3-ripv2-peer-interface-disabled",
        ])
        self.assertIn("v3-ripv2-evidence", MANIFEST["proofSourceSuiteIds"])
        self.assertEqual(
            {"network.routing.ripv2.instance@1", "network.routing.ripv2.interface@1"}
            & set(MANIFEST["requiredBoundFactKinds"]),
            {"network.routing.ripv2.instance@1", "network.routing.ripv2.interface@1"},
        )
        pim = next(x for x in suites if x["id"] == "v3-pim-evidence")
        self.assertEqual(pim["expectedCases"], 8)
        self.assertEqual(pim["requiredCaseIds"], [
            "typed-v3-pim-dm-positive", "typed-v3-pim-sm-positive",
            "typed-v3-pim-dm-forward", "typed-v3-pim-sm-forward",
        ])
        self.assertEqual(pim["requiredNegativeIds"], [
            "typed-v3-pim-dm-single-peer-control",
            "typed-v3-pim-sm-single-peer-control",
            "typed-v3-pim-dm-no-downstream", "typed-v3-pim-sm-no-downstream",
        ])
        self.assertIn("v3-pim-evidence", MANIFEST["proofSourceSuiteIds"])
        self.assertTrue({"network.routing.pim-dm@1", "network.routing.pim-sm@1",
                         "network.service.udp-multicast@1", "network.traffic.udp-multicast@1"}
                        <= set(MANIFEST["requiredBoundFactKinds"]))
        dhcp = next(x for x in suites if x["id"] == "v3-dhcp-product-evidence")
        self.assertEqual(dhcp["format"], "results")
        self.assertEqual(dhcp["expectedCases"], 7)
        self.assertEqual(dhcp["requiredCaseIds"], [
            "typed-v3-executable-dhcp-two-hosts",
            "typed-v3-executable-dhcp-staggered-start",
            "typed-v3-executable-dhcp-last-usable-host",
            "typed-v3-executable-dhcp-t1-renewal",
            "typed-v3-executable-dhcp-t2-rebinding-after-outage",
            "typed-v3-executable-dhcp-dual-t1-renewal",
        ])
        self.assertEqual(dhcp["requiredNegativeIds"], [
            "typed-v3-executable-dhcp-no-offer-before-ping",
        ])
        self.assertEqual(dhcp["allCaseIds"], [
            "typed-v3-executable-dhcp-two-hosts",
            "typed-v3-executable-dhcp-staggered-start",
            "typed-v3-executable-dhcp-no-offer-before-ping",
            "typed-v3-executable-dhcp-last-usable-host",
            "typed-v3-executable-dhcp-t1-renewal",
            "typed-v3-executable-dhcp-t2-rebinding-after-outage",
            "typed-v3-executable-dhcp-dual-t1-renewal",
        ])
        self.assertEqual(
            [doc["id"] for doc in (
                typed_v3_dhcp_document(),
                typed_v3_dhcp_staggered_document(),
                typed_v3_dhcp_no_offer_document(),
                typed_v3_dhcp_last_host_document(),
                typed_v3_dhcp_t1_renew_document(),
                typed_v3_dhcp_t2_rebind_document(),
                typed_v3_dhcp_dual_t1_document(),
            )],
            dhcp["allCaseIds"],
        )
        self.assertIn("v3-dhcp-product-evidence", MANIFEST["proofSourceSuiteIds"])
        wireless = next(x for x in suites if x["id"] == "v3-wireless-evidence")
        self.assertEqual(wireless["expectedCases"], 2)
        self.assertEqual(wireless["requiredCaseIds"],
                         ["wireless-typed-icmp-near-positive"])
        self.assertEqual(wireless["requiredNegativeIds"],
                         ["wireless-typed-icmp-far-negative"])
        self.assertEqual(wireless["allCaseIds"], [
            "wireless-typed-icmp-near-positive",
            "wireless-typed-icmp-far-negative",
        ])
        self.assertTrue(any(x["id"] == "v3-compound-evidence" for x in suites))
        self.assertTrue(any(x["id"] == "v3-ppp-evidence" for x in suites))
        self.assertTrue(any(x["id"] == "v3-directed-evidence" for x in suites))
        self.assertEqual(
            sorted(MANIFEST["requiredBoundFactKinds"]),
            sorted(kind for item in GRAPH_BINDINGS for kind in item.kinds),
        )
        self.assertTrue(any(x["id"] == "v3-multiapp-evidence" for x in suites))
        compound = next(x for x in suites if x["id"] == "v3-compound-evidence")
        self.assertEqual(compound["expectedCases"], 12)
        self.assertIn("compound-two-pods-scoped-names", compound["requiredCaseIds"])


    def test_general_native_root_and_source_bound_models_are_mandatory_release_cases(self):
        # The real native general-model job used to exit zero without creating
        # a report checked by audit_engine. It must now be a release blocker.
        general = next(s for s in MANIFEST["suites"]
                       if s["id"] == "v3-general-model-evidence")
        self.assertEqual(general["format"], "results")
        self.assertEqual(general["expectedCases"], 14)
        self.assertEqual(len(general["requiredCaseIds"]), 8)
        self.assertEqual(len(general["observationOnlyIds"]), 6)
        self.assertEqual(
            set(general["requiredCaseIds"] + general["observationOnlyIds"]),
            set(general["allCaseIds"]),
        )
        self.assertTrue(all(case.endswith("-engine-tested")
                            for case in general["observationOnlyIds"]))
        self.assertIn("general-linear-native-icmp-positive", general["requiredCaseIds"])
        self.assertIn("general-linear-native-icmp-reverse-positive", general["requiredCaseIds"])
        self.assertIn("general-linear-native-conditional-icmp-positive", general["requiredCaseIds"])
        self.assertIn("general-dual-native-icmp-positive", general["requiredCaseIds"])
        self.assertIn("general-linear-native-icmp-single-packet-control",
                      general["requiredCaseIds"])
        self.assertEqual(len(general["requiredNativeMultiProbeByCase"]), 1)
        self.assertEqual(len(general["requiredNativeRootByCase"]), 3)
        self.assertEqual(len(general["requiredNativeRootCausalNegativeByCase"]), 1)
        self.assertEqual(
            {rule["source"] for rule in general["requiredNativeRootByCase"].values()},
            {"client", "server"},
        )
        from tools.run_v3_general_model_integration import main
        source = (ROOT / "tools/run_v3_general_model_integration.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"v3-general-model-evidence"', source)
        self.assertIn('(output / "suite-report.json").write_text(', source)
        self.assertIn('"results": results', source)
        workflow = (ROOT / ".github/workflows/pinned-v3-engine.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('--output "$RUNNER_TEMP/v3-general-model-evidence"', workflow)
        # Exact identity counts + source-owned collection and raw inventory
        # are enforced by the same auditor as the other 15 product suites.
        with self.assertRaises(CoverageError):
            _assert_exact_suite_case_ids(
                general["id"], general["allCaseIds"][:-1], general["allCaseIds"]
            )
        altered = copy.deepcopy(MANIFEST)
        target = next(s for s in altered["suites"]
                      if s["id"] == "v3-general-model-evidence")
        target["requiredNegativeIds"] = [general["observationOnlyIds"][0]]
        with self.assertRaisesRegex(CoverageError, "roles"):
            validate_contract(altered)

    def test_native_root_single_packet_control_is_paired_and_raw_asserted(self):
        from tools.audit_engine_coverage import _assert_native_root_causal_negative_case_contract
        from tools.run_v3_general_model_integration import (
            _native_root_single_packet_expectations,
        )
        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-general-model-evidence")
        rule = entry["requiredNativeRootCausalNegativeByCase"][
            "general-linear-native-icmp-single-packet-control"]
        baseline = {"schemaVersion": 3, "id": rule["baselineCaseId"], "revision": 0,
                    "elements": [], "relations": [], "facts": [],
                    "simulation": {"seed": 17, "simTimeLimit": "4s",
                                   "nativeRoot": {
                                       "nedType": "inet.networks.ethernet.LinearNetwork",
                                       "modelContract": "inet-ast-4.7.0", "parameters": {},
                                       "applications": [{
                                           "id": "native-icmp-client",
                                           "kind": "network.traffic.icmp", "kindVersion": 2,
                                           "modulePath": "client",
                                           "data": {"destinationModule": "server", "count": 3},
                                       }]}},
                    "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}}
        control = copy.deepcopy(baseline)
        control["id"] = rule["documentId"]
        control["simulation"]["nativeRoot"]["applications"][0]["data"]["count"] = 1
        case = {"documentId": rule["documentId"], "assertions": [
            {"moduleId": "client", "moduleSuffix": "app[0]",
             "scalar": scalar, "operator": "=", "expected": 1,
             "matches": 1, "actual": "1", "passed": True}
            for scalar in ("pingTxSeq:count", "pingRxSeq:count")
        ]}
        self.assertEqual(
            _native_root_single_packet_expectations(),
            {"schemaVersion": 1, "assertions": [
                {"moduleId": "client", "moduleSuffix": "app[0]",
                 "scalar": scalar, "operator": "=", "value": 1}
                for scalar in ("pingTxSeq:count", "pingRxSeq:count")
            ]},
        )
        _assert_native_root_causal_negative_case_contract(
            case, control, baseline, rule,
        )
        for attack in ("changed_topology", "weaker_assertion", "wrong_count",
                       "unsupported_operator"):
            wrong_doc = copy.deepcopy(control)
            wrong_case = copy.deepcopy(case)
            if attack == "changed_topology":
                wrong_doc["simulation"]["nativeRoot"]["nedType"] = (
                    "inet.networks.ppp.LinearNetwork")
            elif attack == "weaker_assertion":
                wrong_case["assertions"][1]["expected"] = 0
            elif attack == "unsupported_operator":
                wrong_case["assertions"][0]["operator"] = "=="
            else:
                wrong_doc["simulation"]["nativeRoot"]["applications"][0]["data"]["count"] = 2
            with self.subTest(attack=attack), self.assertRaises(CoverageError):
                _assert_native_root_causal_negative_case_contract(
                    wrong_case, wrong_doc, baseline, rule,
                )
    def test_native_root_source_contract_cannot_swap_models_hosts_or_ping_rubric(self):
        from tools.audit_engine_coverage import _assert_native_root_source_case_contract
        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-general-model-evidence")
        rules = entry["requiredNativeRootByCase"]
        self.assertEqual(len(rules), 3)
        for identity, rule in rules.items():
            with self.subTest(case=identity):
                native_root = {
                    "nedType": rule["nedType"],
                    "modelContract": "inet-ast-4.7.0",
                    "parameters": {},
                    "applications": [{
                        "id": "native-icmp-" + rule["source"],
                        "kind": "network.traffic.icmp", "kindVersion": 2,
                        "modulePath": rule["source"],
                        "data": {"destinationModule": rule["destination"],
                                 "count": rule["count"]},
                    }],
                }
                if rule["moduleParameters"]:
                    native_root["moduleParameters"] = copy.deepcopy(rule["moduleParameters"])
                doc = {"schemaVersion": 3, "id": identity, "revision": 0,
                       "elements": [], "relations": [], "facts": [],
                       "simulation": {"seed": rule["seed"],
                                      "simTimeLimit": rule["simTimeLimit"],
                                      "nativeRoot": native_root},
                       "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}}
                case = {"documentId": identity, "assertions": [
                    {"moduleId": rule["source"], "moduleSuffix": "app[0]",
                     "scalar": scalar, "operator": ">=", "expected": 2,
                     "matches": 1, "actual": "3", "passed": True}
                    for scalar in ("pingTxSeq:count", "pingRxSeq:count")
                ]}
                _assert_native_root_source_case_contract(case, doc, rule)
                for attack in ("wrong_root", "wrong_source", "wrong_destination",
                               "fewer_packets", "wrong_seed", "missing_children",
                               "wrong_scalar", "weaker_threshold", "foreign_module",
                               "dropped_assertion", "weaker_override"):
                    wrong_doc = copy.deepcopy(doc)
                    wrong_case = copy.deepcopy(case)
                    if attack == "wrong_root":
                        wrong_doc["simulation"]["nativeRoot"]["nedType"] = (
                            "inet.networks.ppp.LinearNetwork")
                    elif attack == "wrong_source":
                        wrong_doc["simulation"]["nativeRoot"]["applications"][0]["modulePath"] = "switch"
                    elif attack == "wrong_destination":
                        wrong_doc["simulation"]["nativeRoot"]["applications"][0]["data"]["destinationModule"] = "switch"
                    elif attack == "fewer_packets":
                        wrong_doc["simulation"]["nativeRoot"]["applications"][0]["data"]["count"] = 1
                    elif attack == "wrong_seed":
                        wrong_doc["simulation"]["seed"] = 18
                    elif attack == "missing_children":
                        wrong_doc["simulation"]["nativeRoot"].pop("moduleParameters", None)
                        if not rule["moduleParameters"]:
                            wrong_doc["simulation"]["nativeRoot"]["moduleParameters"] = {}
                    elif attack == "wrong_scalar":
                        wrong_case["assertions"][1]["scalar"] = "simTime"
                    elif attack == "weaker_threshold":
                        wrong_case["assertions"][1]["expected"] = 0
                    elif attack == "foreign_module":
                        wrong_case["assertions"][0]["moduleId"] = "server" if rule["source"] == "client" else "client"
                    elif attack == "dropped_assertion":
                        wrong_case["assertions"].pop()
                    else:
                        wrong_doc["inetOverrides"]["settings"].append({"moduleId": "client"})
                    with self.subTest(attack=attack):
                        with self.assertRaises(CoverageError):
                            _assert_native_root_source_case_contract(
                                wrong_case, wrong_doc, rule)
                corrupted = copy.deepcopy(MANIFEST)
                replaced = next(s for s in corrupted["suites"]
                                if s["id"] == "v3-general-model-evidence")
                replaced["requiredNativeRootByCase"][identity]["count"] = 0
                with self.assertRaisesRegex(CoverageError, "source contract"):
                    validate_contract(corrupted)
        missing = copy.deepcopy(MANIFEST)
        target = next(s for s in missing["suites"]
                      if s["id"] == "v3-general-model-evidence")
        target["requiredNativeRootByCase"].pop(next(iter(rules)))
        with self.assertRaisesRegex(CoverageError, "obligations"):
            validate_contract(missing)

    def test_dual_native_pingapp_requires_exact_two_host_source_and_four_scalars(self):
        from tools.audit_engine_coverage import _assert_native_dual_source_case_contract
        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-general-model-evidence")
        rules = entry["requiredNativeMultiProbeByCase"]
        self.assertEqual(list(rules), ["general-dual-native-icmp-positive"])
        rule = rules["general-dual-native-icmp-positive"]
        doc = {"schemaVersion": 3, "id": rule["documentId"], "revision": 0,
               "elements": [], "relations": [], "facts": [],
               "simulation": {"simTimeLimit": rule["simTimeLimit"],
                              "seed": rule["seed"],
                              "nativeRoot": {
                                  "nedType": rule["nedType"],
                                  "modelContract": "inet-ast-4.7.0",
                                  "parameters": {},
                                  "applications": [{
                                      "id": "native-icmp-" + probe["source"],
                                      "kind": "network.traffic.icmp", "kindVersion": 2,
                                      "modulePath": probe["source"],
                                      "data": {"destinationModule": probe["destination"],
                                               "count": probe["count"]},
                                  } for probe in rule["probes"]],
                              }},
               "inetOverrides": {"status": "NO_OVERRIDES", "settings": []}}
        case = {"documentId": rule["documentId"], "assertions": [
            {"moduleId": host, "moduleSuffix": "app[0]",
             "scalar": scalar, "operator": ">=", "expected": 2,
             "matches": 1, "actual": "3", "passed": True}
            for host in ("client", "server")
            for scalar in ("pingTxSeq:count", "pingRxSeq:count")
        ]}
        _assert_native_dual_source_case_contract(case, doc, rule)
        for attack in ("switch_endpoint", "single_probe", "inject_legacy",
                       "wrong_count", "wrong_seed", "wrong_model", "weaker_rx",
                       "fake_tx", "foreign_source", "drop_assertion"):
            source = copy.deepcopy(doc)
            result = copy.deepcopy(case)
            root = source["simulation"]["nativeRoot"]
            if attack == "switch_endpoint":
                root["applications"][1]["data"]["destinationModule"] = "server"
            elif attack == "single_probe":
                root["applications"].pop()
            elif attack == "inject_legacy":
                root["applications"][1]["id"] = root["applications"][0]["id"]
            elif attack == "wrong_count":
                root["applications"][0]["data"]["count"] = 1
            elif attack == "wrong_seed":
                source["simulation"]["seed"] = 18
            elif attack == "wrong_model":
                root["nedType"] = "inet.networks.ppp.LinearNetwork"
            elif attack == "weaker_rx":
                result["assertions"][1]["expected"] = 0
            elif attack == "fake_tx":
                result["assertions"][2]["scalar"] = "simTime"
            elif attack == "foreign_source":
                result["assertions"][0]["moduleId"] = "router"
            else:
                result["assertions"].pop()
            with self.subTest(attack=attack):
                with self.assertRaises(CoverageError):
                    _assert_native_dual_source_case_contract(result, source, rule)
        for attack in ("missing", "extra_source", "overlap_observation",
                       "wrong_seed", "wrong_endpoints"):
            contract = copy.deepcopy(MANIFEST)
            general = next(s for s in contract["suites"]
                           if s["id"] == "v3-general-model-evidence")
            identity = rule["documentId"]
            if attack == "missing":
                del general["requiredNativeMultiProbeByCase"]
            elif attack == "extra_source":
                general["requiredNativeMultiProbeByCase"][identity]["probes"].append(
                    copy.deepcopy(rule["probes"][0]))
            elif attack == "overlap_observation":
                general["observationOnlyIds"].append(identity)
            elif attack == "wrong_seed":
                general["requiredNativeMultiProbeByCase"][identity]["seed"] = 18
            else:
                general["requiredNativeMultiProbeByCase"][identity]["probes"][1]["source"] = "client"
            with self.subTest(contract_attack=attack):
                with self.assertRaises(CoverageError):
                    validate_contract(contract)

    def test_timed_fault_proof_contract_requires_all_fifteen_native_cases(self):
        # The real >400 SendHop stress is a mandatory source-bound test,
        # not an unreported sidecar. The existing fourteen controls stay.
        # All named positive, negative and source-bound cases are mandatory.
        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-fault-evidence")
        self.assertEqual(entry["format"], "results")
        self.assertEqual(entry["expectedCases"], 15)
        expected_positive = {
            "direct-link-high-volume-405plus",
            "link-down-at-39s",
            "direct-link-down-at-39s", "link-up-direct-at-41s",
            "parallel-secondary-down-at-39s", "parallel-secondary-up-at-41s",
            "cross-pod-local-down-at-39s", "cross-pod-local-up-at-41s",
            "directed-physical-down-at-39s", "directed-physical-up-at-41s",
        }
        expected_negative = {
            "link-intact-baseline", "direct-link-intact-baseline",
            "parallel-intact-baseline", "cross-pod-local-intact-baseline",
            "directed-physical-intact-baseline",
        }
        self.assertEqual(set(entry["requiredCaseIds"]), expected_positive)
        self.assertEqual(set(entry["requiredNegativeIds"]), expected_negative)
        self.assertFalse(expected_positive & expected_negative)
        self.assertEqual(
            len(entry["requiredCaseIds"]) + len(entry["requiredNegativeIds"]),
            entry["expectedCases"],
        )
        self.assertIn(entry, validate_contract(MANIFEST))
        # A report with the wrong number of rows is refused even when
        # all earlier controls are reported as "passed".
        for wrong_count in (8, 11, 13, 14, 16):
            with self.subTest(wrong_count=wrong_count):
                fake_report = {
                    "cases": 15,
                    "results": [{"id": str(i)} for i in range(wrong_count)],
                }
                with self.assertRaises(CoverageError):
                    _extract_suite_cases(fake_report, "results", entry["id"])


    def test_exact_native_fault_case_source_mapping(self):
        entry = next(s for s in MANIFEST["suites"] if s["id"] == "v3-fault-evidence")
        rules = entry["requiredSourceByCase"]
        sources = {
            "link-intact-baseline": timed_link_failure_document(broken=False),
            "link-down-at-39s": timed_link_failure_document(),
            "direct-link-intact-baseline": direct_link_document(broken=False),
            "direct-link-high-volume-405plus": high_volume_direct_link_document(),
            "direct-link-down-at-39s": direct_link_document(),
            "link-up-direct-at-41s": direct_link_document(recovered=True),
            "parallel-intact-baseline": parallel_link_document(broken=False),
            "parallel-secondary-down-at-39s": parallel_link_document(),
            "parallel-secondary-up-at-41s": parallel_link_document(recovered=True),
            "cross-pod-local-intact-baseline": cross_pod_local_ethernet_fault_document(broken=False),
            "cross-pod-local-down-at-39s": cross_pod_local_ethernet_fault_document(),
            "cross-pod-local-up-at-41s": cross_pod_local_ethernet_fault_document(recovered=True),
            "directed-physical-intact-baseline": directed_arc_and_physical_fault_document(broken=False),
            "directed-physical-down-at-39s": directed_arc_and_physical_fault_document(),
            "directed-physical-up-at-41s": directed_arc_and_physical_fault_document(recovered=True),
        }
        self.assertEqual(set(rules), set(sources))
        for label, document in sources.items():
            with self.subTest(case=label):
                checked = validate_document(document, INV)
                _assert_source_case_contract(
                    {"id": label, "documentId": checked["id"]}, checked, rules[label],
                )
        label = "link-up-direct-at-41s"
        expected = rules[label]
        down = validate_document(direct_link_document(), INV)
        with self.assertRaisesRegex(CoverageError, "link events"):
            _assert_source_case_contract(
                {"id": label, "documentId": down["id"]}, down, expected)
        correct = validate_document(direct_link_document(recovered=True), INV)
        for attack in ("retime", "retarget", "extra", "seed", "time_axis",
                       "source_id", "report_id"):
            with self.subTest(attack=attack):
                doc = copy.deepcopy(correct)
                row = {"id": label, "documentId": doc["id"]}
                if attack == "retime":
                    doc["facts"][-1]["data"]["at"] = "42s"
                elif attack == "retarget":
                    doc["facts"][-1]["ownerId"] = "wrong-cable"
                elif attack == "extra":
                    extra = copy.deepcopy(doc["facts"][-1])
                    extra["id"] = "injected-extra-reconnect"
                    doc["facts"].append(extra)
                elif attack == "seed":
                    doc["simulation"]["seed"] = 18
                elif attack == "time_axis":
                    doc["simulation"]["simTimeLimit"] = "111s"
                elif attack == "source_id":
                    doc["id"] = "another-network"
                else:
                    row["documentId"] = "another-network"
                with self.assertRaises(CoverageError):
                    _assert_source_case_contract(row, doc, expected)


    def test_native_over_400_hop_case_cannot_drop_authored_ping_apps(self):
        from sim.compiler import compile_document
        from sim.inet_icmp_traffic_binding import source_icmp_app_contract

        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-fault-evidence")
        rule = entry["requiredSourceByCase"]["direct-link-high-volume-405plus"]
        doc = validate_document(high_volume_direct_link_document(), INV)
        apps = source_icmp_app_contract(doc)
        self.assertEqual(len(apps["host-a"]), 6)
        self.assertEqual(len(high_volume_direct_link_expectations()["assertions"]), 12)
        compiled = compile_document(doc, INV, record_eventlog=True)
        self.assertIn("app[5].typename", compiled.ini_source)
        self.assertIn("PingApp", compiled.ini_source)
        _assert_source_case_contract(
            {"id": "direct-link-high-volume-405plus", "documentId": doc["id"]},
            doc, rule,
        )

        for attack in ("drop", "duplicate_owner", "wrong_version", "fake_rule"):
            with self.subTest(attack=attack):
                altered = copy.deepcopy(doc)
                altered_rule = copy.deepcopy(rule)
                if attack == "drop":
                    altered["facts"].pop()
                elif attack == "duplicate_owner":
                    for fact in altered["facts"]:
                        if fact["id"] == "direct-link-ping-05":
                            fact["ownerId"] = "host-b"
                elif attack == "wrong_version":
                    for fact in altered["facts"]:
                        if fact["id"] == "direct-link-ping-05":
                            fact["kindVersion"] = 1
                else:
                    altered_rule["requiredFactCounts"][0]["count"] = 7
                with self.assertRaisesRegex(CoverageError, "multiplicity"):
                    _assert_source_case_contract(
                        {"id": "direct-link-high-volume-405plus", "documentId": altered["id"]},
                        altered, altered_rule,
                    )

    def test_native_fault_control_sources_must_have_identical_non_event_graphs(self):
        # Even two individually SHA-bound, real engine PASS cases are not a
        # controlled intervention acceptance case if their other sources differ.
        entry = next(s for s in MANIFEST["suites"] if s["id"] == "v3-fault-evidence")
        rules = entry["requiredSourceByCase"]
        groups = (
            (timed_link_failure_document(broken=False), timed_link_failure_document()),
            (direct_link_document(broken=False), direct_link_document(),
             direct_link_document(recovered=True)),
            (parallel_link_document(broken=False), parallel_link_document(),
             parallel_link_document(recovered=True)),
            (cross_pod_local_ethernet_fault_document(broken=False),
             cross_pod_local_ethernet_fault_document(),
             cross_pod_local_ethernet_fault_document(recovered=True)),
            (directed_arc_and_physical_fault_document(broken=False),
             directed_arc_and_physical_fault_document(),
             directed_arc_and_physical_fault_document(recovered=True)),
        )
        families: dict[str, tuple[str, str]] = {}
        for group in groups:
            for doc in group:
                checked = validate_document(doc, INV)
                case = {"id": checked["id"], "documentId": checked["id"]}
                _assert_same_control_family(case, checked, families)
        self.assertEqual(len(families), 5)
        for family in families:
            self.assertIn(family, {r["documentId"] for r in rules.values()})

        base = validate_document(direct_link_document(broken=False), INV)
        compared = validate_document(direct_link_document(recovered=True), INV)
        for attack in ("new_traffic", "changed_non_event_fact", "removed_fact",
                       "element", "relation", "simulation_extra", "inet_override",
                       "revision", "metadata"):
            with self.subTest(attack=attack):
                altered = copy.deepcopy(compared)
                if attack == "new_traffic":
                    duplicate = copy.deepcopy(altered["facts"][0])
                    duplicate["id"] = "injected-extra-nonfault-fact"
                    altered["facts"].append(duplicate)
                elif attack == "changed_non_event_fact":
                    altered["facts"][0]["id"] = "renamed-real-nonfault"
                elif attack == "removed_fact":
                    altered["facts"].pop(0)
                elif attack == "element":
                    altered["elements"][0]["id"] = "different-device-id"
                elif attack == "relation":
                    altered["relations"][0]["id"] = "different-physical-link"
                elif attack == "simulation_extra":
                    altered["simulation"]["unrelatedOverride"] = "changed"
                elif attack == "inet_override":
                    altered["inetOverrides"]["settings"].append(
                        {"scope": "pattern", "pattern": "**",
                         "path": "unrelatedParameter",
                         "value": {"type": "string", "value": "changed"}})
                elif attack == "revision":
                    altered["revision"] += 1
                else:
                    altered["unrelatedMetadata"] = "changed"
                state: dict[str, tuple[str, str]] = {}
                _assert_same_control_family(
                    {"id": "intact", "documentId": base["id"]}, base, state)
                with self.assertRaisesRegex(CoverageError, "non-event source graph"):
                    _assert_same_control_family(
                        {"id": "recovered", "documentId": altered["id"]}, altered, state)

        # Only fault transitions and nonsemantic ordering of regular facts
        # may change. The normal three controls must not be rejected.
        reordered = copy.deepcopy(compared)
        reordered["facts"].reverse()
        state: dict[str, tuple[str, str]] = {}
        _assert_same_control_family({"id": "intact"}, base, state)
        _assert_same_control_family({"id": "reordered-recovery"}, reordered, state)

    def test_fault_contract_missing_or_spoofed_cases_fail_closed(self):
        for attack in ("remove_mapping", "missing_case", "extra_case",
                       "wrong_kind", "string_seed", "duplicate_event"):
            with self.subTest(attack=attack):
                contract = copy.deepcopy(MANIFEST)
                entry = next(s for s in contract["suites"] if s["id"] == "v3-fault-evidence")
                rules = entry["requiredSourceByCase"]
                if attack == "remove_mapping":
                    del entry["requiredSourceByCase"]
                elif attack == "missing_case":
                    del rules["link-up-direct-at-41s"]
                elif attack == "extra_case":
                    rules["invented"] = copy.deepcopy(rules["link-down-at-39s"])
                elif attack == "wrong_kind":
                    rules["link-up-direct-at-41s"]["events"][-1]["kindVersion"] = 99
                elif attack == "string_seed":
                    rules["link-up-direct-at-41s"]["seed"] = "17"
                else:
                    rules["link-up-direct-at-41s"]["events"].append(
                        copy.deepcopy(rules["link-up-direct-at-41s"]["events"][0]))
                with self.assertRaises(CoverageError):
                    validate_contract(contract)

    def test_nested_ospf_native_scenario_cannot_be_an_unaudited_sidecar(self):
        entry = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-ospf-evidence")
        self.assertEqual(entry["format"], "primary-negative-nested")
        self.assertEqual(entry["expectedCases"], 3)
        self.assertEqual(set(entry["requiredCaseIds"]), {
            "typed-v3-ospfv2-path", "typed-v3-ospfv2-nested-routers"})
        self.assertEqual(entry["requiredNegativeIds"],
                         ["typed-v3-ospfv2-area-mismatch"])
        report = {
            "cases": 3, "documentId": "typed-v3-ospfv2-path",
            "independentReplay": {"status": "CUSTOM_ASSERTIONS_PASSED"},
            "negativeControl": {"documentId": "typed-v3-ospfv2-area-mismatch"},
            "nestedPositive": {"documentId": "typed-v3-ospfv2-nested-routers"},
        }
        cases = _extract_suite_cases(report, entry["format"], entry["id"])
        self.assertEqual(len(cases), 3)
        self.assertEqual(
            [x["documentId"] for x in cases],
            ["typed-v3-ospfv2-path", "typed-v3-ospfv2-area-mismatch",
             "typed-v3-ospfv2-nested-routers"])
        # Before the change this nested scenario was merely an
        # unverified report sidecar: the global audit still claimed
        # 74/74 and ignored the third original native OSPF run.
        for change in ("omit_nested", "list_nested", "omit_negative", "lie_count"):
            with self.subTest(change=change):
                malformed = copy.deepcopy(report)
                if change == "omit_nested":
                    del malformed["nestedPositive"]
                elif change == "list_nested":
                    malformed["nestedPositive"] = []
                elif change == "omit_negative":
                    del malformed["negativeControl"]
                else:
                    malformed["cases"] = 2
                with self.assertRaises(CoverageError):
                    _extract_suite_cases(malformed, entry["format"], entry["id"])

    def test_observation_only_or_negative_cannot_claim_positive_protocol_fact_coverage(self):
        from tools.audit_engine_coverage import _can_prove_fact_kind

        scale = next(s for s in MANIFEST["suites"]
                     if s["id"] == "v3-scale-evidence")
        idle = "one-switch-25-idle"
        # This is deliberately mandatory AND observation-only. It is not
        # evidence of packet delivery, regardless of registered fact kinds.
        self.assertIn(idle, scale["requiredCaseIds"])
        self.assertIn(idle, scale["observationOnlyIds"])
        self.assertFalse(_can_prove_fact_kind(
            idle, set(scale.get("requiredNegativeIds", [])),
            set(scale["observationOnlyIds"]),
        ))
        general = next(s for s in MANIFEST["suites"]
                       if s["id"] == "v3-general-model-evidence")
        observer = general["observationOnlyIds"][0]
        self.assertFalse(_can_prove_fact_kind(
            observer, set(general.get("requiredNegativeIds", [])),
            set(general["observationOnlyIds"]),
        ))
        self.assertTrue(_can_prove_fact_kind(
            "general-linear-native-icmp-positive", set(),
            set(general["observationOnlyIds"]),
        ))
        self.assertFalse(_can_prove_fact_kind("any-negative", {"any-negative"}, set()))
        self.assertFalse(_can_prove_fact_kind(
            "double-labeled", {"double-labeled"}, {"double-labeled"},
        ))

    def test_missing_registered_fact_kind_is_not_ignored(self):
        contract = copy.deepcopy(MANIFEST)
        contract["requiredBoundFactKinds"].pop()
        with self.assertRaisesRegex(CoverageError, "registry/engine-proof"):
            validate_contract(contract)

    def test_duplicate_or_untrusted_suite_is_rejected(self):
        for changed in ("duplicate", "traversal", "wrong_format"):
            with self.subTest(changed=changed):
                contract = copy.deepcopy(MANIFEST)
                if changed == "duplicate":
                    contract["suites"].append(copy.deepcopy(contract["suites"][0]))
                elif changed == "traversal":
                    contract["suites"][0]["id"] = "../../tampered"
                else:
                    contract["suites"][0]["format"] = "mock-success"
                with self.assertRaises(CoverageError):
                    validate_contract(contract)

    def test_replay_checks_reject_ambiguous_failed_and_fake_assertions(self):
        case = {
            "id": "test-evidence", "commitSha": COMMIT,
            "status": "CUSTOM_ASSERTIONS_PASSED",
            "assertions": [{"scalar": "packetReceived:count",
                            "passed": True, "matches": 1}],
            "independentReplay": {
                "verified": True, "commitSha": COMMIT,
                "status": "CUSTOM_ASSERTIONS_PASSED",
                "rawFiles": 10, "assertions": 1,
                "oppRunSha256": "0"*64, "inetLibrarySha256": "1"*64,
            },
            "manifestSha256": "2"*64,
            "rawFilesSha256": {"document.json": "3"*64},
        }
        _check_case(case, COMMIT)
        for method in ("lied_about_replay", "ambiguous_match", "wrong_source",
                       "pretend_idle", "missing_binary_hash", "spoof_clean_string"):
            with self.subTest(case=method):
                bad = copy.deepcopy(case)
                if method == "lied_about_replay":
                    bad["independentReplay"]["verified"] = False
                elif method == "ambiguous_match":
                    bad["assertions"][0]["matches"] = 2
                elif method == "wrong_source":
                    bad["independentReplay"]["commitSha"] = "b"*40
                elif method == "pretend_idle":
                    bad["status"] = "ENGINE_TESTED"
                elif method == "missing_binary_hash":
                    bad["independentReplay"]["oppRunSha256"] = ""
                else:
                    bad["workingTreeClean"] = "true"
                with self.assertRaises(CoverageError):
                    _check_case(bad, COMMIT)



    def test_mixed_50_host_native_case_is_mandatory_not_a_report_extra(self):
        scale = next(item for item in MANIFEST["suites"]
                     if item["id"] == "v3-scale-evidence")
        identity = "two-switch-50-mixed-icmp-udp-tcp"
        self.assertEqual(scale["expectedCases"], 10)
        self.assertEqual(len(scale["allCaseIds"]), 10)
        self.assertIn(identity, scale["requiredCaseIds"])
        self.assertIn(identity, scale["allCaseIds"])
        self.assertNotIn(identity, scale.get("observationOnlyIds", []))
        # Neither deleting the case nor swapping in an unverified label
        # can satisfy the exact native coverage manifest.
        with self.assertRaises(CoverageError):
            _assert_exact_suite_case_ids(
                scale["id"],
                [case for case in scale["allCaseIds"] if case != identity],
                scale["allCaseIds"],
            )
        with self.assertRaises(CoverageError):
            _assert_exact_suite_case_ids(
                scale["id"],
                [("forged-case" if case == identity else case)
                 for case in scale["allCaseIds"]],
                scale["allCaseIds"],
            )

    def test_all_native_case_identities_are_immutable_acceptance_obligations(self):
        # A summary can match the expected count and have all original raw
        # manifests, yet still quietly replace an *unnamed* protocol case.
        # Pin every scenario label, not only selected positives/negatives.
        self.assertEqual(sum(s["expectedCases"] for s in MANIFEST["suites"]), 176)
        self.assertEqual(len(MANIFEST["suites"]), 39)
        for suite in MANIFEST["suites"]:
            with self.subTest(suite=suite["id"]):
                expected = suite["allCaseIds"]
                self.assertEqual(len(expected), suite["expectedCases"])
                self.assertEqual(len(expected), len(set(expected)))
                _assert_exact_suite_case_ids(suite["id"], list(reversed(expected)), expected)
                substituted = list(expected)
                substituted[-1] = "forged-other-native-case"
                with self.assertRaisesRegex(CoverageError, "exact mandatory"):
                    _assert_exact_suite_case_ids(suite["id"], substituted, expected)
                with self.assertRaisesRegex(CoverageError, "exact mandatory"):
                    _assert_exact_suite_case_ids(suite["id"], expected[:-1], expected)

        for attack in ("remove_all_cases", "erase_case", "insert_case",
                       "duplicate_case", "non_string", "positive_negative_overlap",
                       "unlisted_negative", "unlisted_observation"):
            with self.subTest(attack=attack):
                contract = copy.deepcopy(MANIFEST)
                suite = next(x for x in contract["suites"] if x["id"] == "v3-fault-evidence")
                if attack == "remove_all_cases":
                    del suite["allCaseIds"]
                elif attack == "erase_case":
                    suite["allCaseIds"].pop()
                elif attack == "insert_case":
                    suite["allCaseIds"][0] = "unknown-native-test"
                elif attack == "duplicate_case":
                    suite["allCaseIds"][0] = suite["allCaseIds"][1]
                elif attack == "non_string":
                    suite["allCaseIds"][0] = 123
                elif attack == "positive_negative_overlap":
                    suite["requiredNegativeIds"].append(suite["requiredCaseIds"][0])
                elif attack == "unlisted_negative":
                    suite["requiredNegativeIds"].append("invented-negative")
                else:
                    suite["observationOnlyIds"] = ["invented-observation"]
                with self.assertRaises(CoverageError):
                    validate_contract(contract)

    def test_native_suite_cannot_hide_or_reuse_any_original_engine_run(self):
        # A summary claiming two green replayed cases is not exhaustive if
        # the source archive actually contains a third, perhaps failed, run.
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            for name, status in (
                ("positive", "CUSTOM_ASSERTIONS_PASSED"),
                ("negative", "CUSTOM_ASSERTIONS_PASSED"),
                ("unreported-failure", "ENGINE_FAILED"),
            ):
                run = directory / ("scenario-" + name)
                run.mkdir()
                (run / "manifest.json").write_text(
                    json.dumps({"scenario": name, "status": status}) + "\n",
                    encoding="utf-8",
                )
            originals = _index_original_raw_manifests(directory)
            cases = [
                {"id": path.parent.name,
                 "manifestSha256": digest}
                for digest, path in originals.items()
            ]
            self.assertEqual(len(cases), 3)
            _assert_original_run_inventory_complete("synthetic-native", cases, originals)

            # An unattested failed acceptance case may not be omitted even when
            # every reported successful case has a correct SHA and replay.
            retained = [row for row in cases
                        if "unreported-failure" not in row["id"]]
            self.assertEqual(len(retained), 2)
            with self.assertRaisesRegex(CoverageError, "unreported original"):
                _assert_original_run_inventory_complete(
                    "synthetic-native", retained, originals)

            for attack in ("reuse_sha", "invented_sha", "invalid_digest",
                           "missing_digest"):
                with self.subTest(attack=attack):
                    falsified = copy.deepcopy(cases)
                    if attack == "reuse_sha":
                        falsified[1]["manifestSha256"] = falsified[0]["manifestSha256"]
                    elif attack == "invented_sha":
                        falsified[1]["manifestSha256"] = "f" * 64
                    elif attack == "invalid_digest":
                        falsified[1]["manifestSha256"] = "f" * 63
                    else:
                        del falsified[1]["manifestSha256"]
                    with self.assertRaises(CoverageError):
                        _assert_original_run_inventory_complete(
                            "synthetic-native", falsified, originals)

    def test_raw_manifest_and_all_claimed_file_hashes_are_rechecked(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            run = directory / "scenario-hash-proof"
            run.mkdir()
            source = run / "document.json"
            source.write_text('{"schemaVersion":3}\n', encoding="utf-8")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            observations = [{"scalar": "packetReceived:count",
                             "passed": True, "matches": 1}]
            manifest = {
                "commitSha": COMMIT, "seed": 17,
                "status": "CUSTOM_ASSERTIONS_PASSED",
                "assertions": observations,
                "oppRunSha256": "0"*64,
                "inetLibrarySha256": "1"*64,
                "rawFilesSha256": {"document.json": digest},
                "workingTreeClean": True, "scenarioId": "test-evidence-document",
            }
            path = run / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            case = {
                "id": "test-evidence", "documentId": "test-evidence-document",
                "status": "CUSTOM_ASSERTIONS_PASSED",
                "seed": 17, "assertions": observations,
                "manifestSha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "rawFilesSha256": {"document.json": digest},
                "independentReplay": {
                    "oppRunSha256": "0"*64, "inetLibrarySha256": "1"*64,
                },
            }
            indexed = _index_original_raw_manifests(directory)
            _check_original_raw(case, COMMIT, indexed)
            swapped = copy.deepcopy(case)
            swapped["documentId"] = "substituted-source-document"
            with self.assertRaisesRegex(CoverageError, "document identity"):
                _check_original_raw(swapped, COMMIT, indexed)
            # Omitting the report marker must not hide an unclean original.
            for untrusted in (False, None, "true"):
                with self.subTest(untrusted=untrusted):
                    altered = copy.deepcopy(manifest)
                    if untrusted is None:
                        altered.pop("workingTreeClean")
                    else:
                        altered["workingTreeClean"] = untrusted
                    path.write_text(json.dumps(altered), encoding="utf-8")
                    suspect = copy.deepcopy(case)
                    suspect["manifestSha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
                    with self.assertRaisesRegex(CoverageError, "clean source tree"):
                        _check_original_raw(suspect, COMMIT,
                                            _index_original_raw_manifests(directory))
            path.write_text(json.dumps(manifest), encoding="utf-8")
            source.write_text('{"schemaVersion":2}\n', encoding="utf-8")
            with self.assertRaisesRegex(CoverageError, "SHA-256 mismatch"):
                _check_original_raw(case, COMMIT, indexed)

    def test_raw_manifest_path_traversal_is_refused_even_when_declared(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            run = directory / "scenario-test"
            run.mkdir()
            manifest = {
                "commitSha": COMMIT, "status": "CUSTOM_ASSERTIONS_PASSED",
                "seed": 17, "assertions": [],
                "oppRunSha256": "0"*64, "inetLibrarySha256": "1"*64,
                "rawFilesSha256": {"../../forbidden": "0"*64},
                "workingTreeClean": True,
            }
            path = run / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            case = {
                "id": "test-evidence", "status": "CUSTOM_ASSERTIONS_PASSED",
                "seed": 17, "assertions": [],
                "manifestSha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "rawFilesSha256": manifest["rawFilesSha256"],
                "independentReplay": {
                    "oppRunSha256": "0"*64, "inetLibrarySha256": "1"*64,
                },
            }
            with self.assertRaisesRegex(CoverageError, "outside the engine run"):
                _check_original_raw(
                    case, COMMIT, _index_original_raw_manifests(directory),
                )

    def test_native_raw_hashing_does_not_read_entire_file_into_memory(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "raw-packet-observations.vec"
            path.write_bytes(b"INET native vector sample\\n" * 131072)
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            with mock.patch.object(Path, "read_bytes",
                                   side_effect=AssertionError("unbounded read")):
                self.assertEqual(_sha(path), expected)

    def test_raw_manifest_symlink_inside_evidence_suite_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            true_run = folder / "scenario-true"
            alias_run = folder / "scenario-alias"
            true_run.mkdir()
            alias_run.mkdir()
            (true_run / "manifest.json").write_text(
                '{"workingTreeClean":true}', encoding="utf-8")
            (alias_run / "manifest.json").symlink_to(
                true_run / "manifest.json")
            with self.assertRaisesRegex(CoverageError, "symlink"):
                _index_original_raw_manifests(folder)

    def test_native_manifest_uses_publisher_and_verifier_size_limit(self):
        from sim.runner_protocol import MAX_MANIFEST_BYTES
        from tools.verify_evidence import MAX_MANIFEST_BYTES as VERIFY_LIMIT
        self.assertEqual(MAX_MANIFEST_BYTES, 32 * 1024 * 1024)
        self.assertEqual(MAX_MANIFEST_BYTES, VERIFY_LIMIT)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            run = directory / "scenario-500-host"
            run.mkdir()
            path = run / "manifest.json"
            # Native 500-host runs can legitimately exceed 16 MiB,
            # but the raw ledger remains capped at the same limit as
            # publisher and independent verifier.
            for payload_bytes in (5 * 1024 * 1024, 20 * 1024 * 1024):
                with self.subTest(payload_bytes=payload_bytes):
                    path.write_text(json.dumps({"padding": "x" * payload_bytes}),
                                    encoding="utf-8")
                    indexed = _index_original_raw_manifests(directory)
                    self.assertEqual(len(indexed), 1)
                    self.assertIn(hashlib.sha256(path.read_bytes()).hexdigest(), indexed)
            path.write_bytes(b"x" * (MAX_MANIFEST_BYTES + 1))
            with self.assertRaisesRegex(CoverageError, "bounded limit"):
                _index_original_raw_manifests(directory)

    def test_ci_uploads_complete_raw_archive_not_json_only_evidence(self):
        workflow = (ROOT / ".github/workflows/pinned-v3-engine.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("v3-pinned-raw-evidence.tar.gz", workflow)
        self.assertIn('tar --sort=name', workflow)
        self.assertIn('if: always()', workflow)
        self.assertIn('v3-*-evidence', workflow)
        self.assertNotIn("$" + "{{ runner.temp }}/v3-*/**/*.json", workflow)

    def test_missing_real_evidence_cannot_be_substituted_by_a_static_success(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises((CoverageError, OSError)):
                audit_engine(MANIFEST, Path(root), COMMIT)

    def test_every_registered_fact_kind_has_a_named_positive_source_fixture(self):
        from tools.typed_v3_acl_fixture import ipv4_acl_document
        from tools.typed_v3_wireless_fixture import infrastructure_wlan_document
        from tools.typed_v3_ipv6_fixture import ipv6_document, ipv6_routed_document, ipv6_slaac_document
        from tools.typed_v3_dhcpv6_fixture import dhcpv6_document, dhcpv6_na_document, dhcpv6_lease_document
        from tools.typed_v3_tftp_fixture import tftp_document
        from tools.typed_v3_snmp_fixture import snmp_document
        from tools.typed_v3_syslog_fixture import syslog_document
        from tools.typed_v3_ntp_fixture import ntp_document
        from tools.typed_v3_dns_fixture import dns_document
        from tools.typed_v3_bgp_fixture import bgp_direct_pair_document
        from tools.typed_v3_ripv2_fixture import ripv2_direct_pair_document
        from tools.typed_v3_ripng_fixture import ripng_direct_pair_document
        from tools.run_v3_control_integration import cases as control_cases
        from tools.typed_v3_arp_fixture import arp_document
        from tools.typed_v3_sctp_fixture import sctp_document
        from tools.typed_v3_eigrp_fixture import eigrp_document
        from tools.typed_v3_igmp_fixture import igmp_document
        from tools.typed_v3_pim_fixture import pim_document
        from tools.typed_v3_pim_forwarding_fixture import CASE_IDS as PIM_FORWARD_CASES, forwarding_document
        from tools.typed_v3_mrp_fixture import mrp_document
        from tools.typed_v3_manet_fixture import CASE_IDS, manet_document
        from tools.typed_v3_aodv_fixture import aodv_document

        catalogue = json.loads((ROOT / "capabilities/scenarios.json").read_text())["scenarios"]
        product_cases = [
            json.loads((ROOT / scenario["repairDocument"]).read_text())
            for scenario in catalogue
            if scenario["id"] in {"bfd-peer-silent", "ipfix-missing-template", "vxlan-vni-mismatch"}
        ]
        self.assertEqual(len(product_cases), 3)
        control_documents = [doc for label, doc, _ in control_cases(False)]

        documents = (
            ospf_icmp_document(area_mismatch=False),
            ospf_v2_instance_icmp_document(),
            vlan_rstp_icmp_document(bad_tag=False),
            three_family_document(),
            typed_tcp_vlan_document(bad_tag=False),
            timed_link_failure_document(broken=True),
            direct_link_document(recovered=True),
            typed_v3_dhcp_document(),
            infrastructure_wlan_document(),
            ipv6_document(),
            ipv6_routed_document(),
            ipv6_slaac_document(),
            dhcpv6_document(),
            dhcpv6_na_document(),
            dhcpv6_lease_document(),
            dns_document(),
            snmp_document(),
            syslog_document(),
            ntp_document(),
            tftp_document(),
            bgp_direct_pair_document(),
            ripv2_direct_pair_document(),
            ripng_direct_pair_document(),
            mrp_document(),
            aodv_document(),
            *(manet_document(c) for c in CASE_IDS),
            ospfv3_document(),
            ipv4_nat_document(),
            ipv4_acl_document("permit"),
            arp_document(True),
            igmp_document(member=True),
            eigrp_document(),
            pim_document(mode="dm", enabled_pair=True),
            pim_document(mode="sm", enabled_pair=True),
            *(forwarding_document(case) for case in PIM_FORWARD_CASES),
            sctp_document(),
            *product_cases,
            *control_documents,
        )
        observed = set()
        for doc in documents:
            validated = validate_document(doc, INV)
            self.assertEqual(validated["schemaVersion"], 3)
            observed.update(
                fact["kind"] + "@" + str(fact["kindVersion"])
                for fact in validated["facts"]
            )
        required = {kind for adapter in GRAPH_BINDINGS for kind in adapter.kinds}
        self.assertEqual(observed, required)


if __name__ == "__main__":
    unittest.main()
