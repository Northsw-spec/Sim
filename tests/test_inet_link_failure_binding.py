"""Time-varying physical link faults are explicit and fail closed."""
from __future__ import annotations

import copy
import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.binding_registry import GRAPH_BINDINGS, _assert_adapter_effects
from sim.engine_ir import EngineIR, EngineSetting
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from tools.typed_v3_fault_fixture import (timed_link_failure_document, direct_link_document,
                                          parallel_link_document, parallel_link_expectations,
                                          cross_pod_local_ethernet_fault_document,
                                          directed_arc_and_physical_fault_document,
                                          directed_arc_and_physical_fault_expectations)
from tools.typed_v3_compound_fixture import cross_pod_physical_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class TimedLinkFailureBindingTests(unittest.TestCase):
    def _render(self, doc):
        return compile_document(validate_document(doc, INV), INV)

    def test_explicit_scenario_manager_compiles_a_timed_disconnection(self):
        doc = timed_link_failure_document()
        output = self._render(doc)
        self.assertIn("inet.common.scenario.ScenarioManager", output.ned_source)
        self.assertIn("scenarioManager: ScenarioManager", output.ned_source)
        self.assertIn("*.scenarioManager.script = xml(", output.ini_source)
        self.assertIn("disconnect", output.ini_source)
        self.assertIn("39s", output.ini_source)
        self.assertNotIn("{{module:", output.ini_source)
        self.assertEqual(len([s for s in doc["inetOverrides"]["settings"]
                              if s["path"] == "script"]), 0)

    def test_link_failure_binding_is_scoped_to_the_actual_scenario_controller(self):
        doc = validate_document(timed_link_failure_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(
            item for item in GRAPH_BINDINGS if "network.fault.link-down@2" in item.kinds
        )
        self.assertEqual(binding.allowed_setting_node_types,
                         frozenset({"inet.common.scenario.ScenarioManager"}))
        for setting in (
            EngineSetting("module", "script", {"type": "xml", "value": "<scenario/>"},
                          module_id="host-a"),
            EngineSetting("pattern", "script", {"type": "xml", "value": "<scenario/>"},
                          pattern="**"),
        ):
            with self.subTest(setting=setting):
                evil = replace(plan, settings=plan.settings + (setting,))
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, plan, evil, doc)

    def test_existing_ned_controller_script_is_not_overridden(self):
        doc = timed_link_failure_document()
        scenario = next(e for e in doc["elements"] if e["id"] == "scenario-manager")
        # NED parameters accept only scalar source values. This deliberately
        # assigns a valid (though unsupported for the NED XML type) string so
        # the *typed authority* check, rather than the JSON shape gate, is tested.
        scenario["properties"]["binding"]["parameters"]["script"] = "<scenario/>"
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self._render(doc)

    def test_baseline_has_same_physical_topology_without_failing_link(self):
        broken = timed_link_failure_document(broken=True)
        baseline = timed_link_failure_document(broken=False)
        self.assertEqual(broken["elements"], baseline["elements"])
        self.assertEqual(broken["relations"], baseline["relations"])
        self.assertEqual(broken["simulation"], baseline["simulation"])
        self.assertFalse(any(f["kind"] == "network.fault.link-down"
                             for f in baseline["facts"]))
        result = self._render(baseline)
        self.assertNotIn("scenarioManager.script", result.ini_source)

    def test_no_controller_is_not_silently_invented(self):
        doc = timed_link_failure_document()
        doc["elements"] = [e for e in doc["elements"] if e["id"] != "scenario-manager"]
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            self._render(doc)

    def test_duplicate_controller_is_not_silently_selected(self):
        doc = timed_link_failure_document()
        other = copy.deepcopy(next(e for e in doc["elements"]
                                   if e["id"] == "scenario-manager"))
        other["id"] = "scenario-manager-other"
        other["properties"]["binding"]["nedName"] = "scenarioManagerOther"
        doc["elements"].append(other)
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            self._render(doc)

    def test_duplicate_link_failures_are_not_implicitly_a_recovery_schedule(self):
        doc = timed_link_failure_document()
        extra = copy.deepcopy(doc["facts"][-1])
        extra["id"] = "second-break-on-same-link"
        extra["data"]["at"] = "42s"
        doc["facts"].append(extra)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self._render(doc)

    def test_event_outside_time_limit_fails_closed(self):
        for at in ("0s", "110s", "111s"):
            with self.subTest(at=at):
                doc = timed_link_failure_document()
                doc["facts"][-1]["data"]["at"] = at
                with self.assertRaisesRegex(DocumentError, "INVALID_DURATION"):
                    self._render(doc)

    def test_malformed_event_time_is_a_schema_error(self):
        doc = timed_link_failure_document()
        doc["facts"][-1]["data"]["at"] = "when ready"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
            validate_document(doc, INV)

    def test_wrong_owner_kind_is_rejected_by_graph_contract(self):
        doc = timed_link_failure_document()
        doc["facts"][-1]["ownerId"] = "host-a"
        with self.assertRaisesRegex(DocumentError, "INVALID_FACT_OWNER"):
            validate_document(doc, INV)

    def test_manual_scenario_xml_cannot_override_typed_link_event(self):
        for scope in ("module", "pattern"):
            doc = timed_link_failure_document()
            doc["inetOverrides"]["settings"].append(
                {"scope": scope, "moduleId": "scenario-manager", "path": "script",
                 "value": {"type": "xml", "value": "<scenario/>"}}
                if scope == "module" else
                {"scope": "pattern", "pattern": "**", "path": "script",
                 "value": {"type": "xml", "value": "<scenario/>"}}
            )
            with self.subTest(scope=scope), self.assertRaisesRegex(
                    DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
                self._render(doc)

    def test_native_cross_pod_fault_controls_change_only_link_events(self):
        # The real native suite should have matched source, seed and
        # topology controls. Its additional 110s PingApp acceptance case
        # exercises a local Ethernet transition with unrelated PPP
        # boundary links present but never modified.
        baseline = cross_pod_local_ethernet_fault_document(broken=False)
        broken = cross_pod_local_ethernet_fault_document(broken=True)
        recovered = cross_pod_local_ethernet_fault_document(recovered=True)
        for field in ("id", "elements", "relations", "simulation"):
            with self.subTest(field=field):
                self.assertEqual(baseline[field], broken[field])
                self.assertEqual(broken[field], recovered[field])
        self.assertEqual(baseline["facts"], broken["facts"][:-1])
        self.assertEqual(broken["facts"], recovered["facts"][:-1])
        self.assertEqual(broken["facts"][-1]["ownerId"], "ethernet-cable")
        self.assertEqual(recovered["facts"][-1]["ownerId"], "ethernet-cable")
        self.assertIn("cross-pod-ppp-cable",
                      {link["id"] for link in baseline["relations"]})
        for case in (baseline, broken, recovered):
            with self.subTest(case=case["facts"][-1]["id"]):
                generated = self._render(case)
                self.assertIn("scenarioManager: ScenarioManager",
                              generated.ned_source)
                if len(case["facts"]) > len(baseline["facts"]):
                    self.assertIn("src-gate", generated.ini_source)
                    self.assertNotIn("{{module:", generated.ini_source)

    def test_unrelated_directed_arc_must_not_block_physical_fault(self):
        # Real directed source/sink in the same NED graph as a timed Ethernet.
        controls = (
            directed_arc_and_physical_fault_document(broken=False),
            directed_arc_and_physical_fault_document(),
            directed_arc_and_physical_fault_document(recovered=True),
        )
        baseline, broken, recovered = controls
        for field in ("id", "elements", "relations", "simulation"):
            self.assertEqual(baseline[field], broken[field])
            self.assertEqual(broken[field], recovered[field])
        self.assertEqual(baseline["facts"], broken["facts"][:-1])
        self.assertEqual(broken["facts"], recovered["facts"][:-1])
        self.assertEqual(
            {r["id"] for r in baseline["relations"] if r["kind"] == "network.physical-link"},
            {"access-cable"})
        self.assertEqual(
            {r["id"] for r in baseline["relations"] if r["kind"] == "network.directed-connection"},
            {"packet-processing-arc"})
        for broken_state, recovered_state, doc in (
            (False, False, baseline), (True, False, broken), (True, True, recovered)
        ):
            with self.subTest(broken=broken_state, recovered=recovered_state):
                snapshot = copy.deepcopy(doc)
                generated = self._render(doc)
                self.assertEqual(doc, snapshot)
                self.assertIn(" --> ", generated.ned_source)
                self.assertIn("PingApp", generated.ini_source)
                self.assertIn("packet-producer", generated.module_names)
                if broken_state:
                    self.assertIn("disconnect", generated.ini_source)
                    self.assertIn("ethg[0]", generated.ini_source)
                    self.assertNotIn("packet-processing-arc", generated.ini_source)
                if recovered_state:
                    self.assertIn("connect", generated.ini_source)
                    self.assertIn("41s", generated.ini_source)
                checks = directed_arc_and_physical_fault_expectations(
                    broken=broken_state, recovered=recovered_state)
                self.assertTrue(any(x["moduleId"] == "packet-consumer" and
                                    x["scalar"] == "packets:count" for x in checks["assertions"]))

    def test_physical_gate_mismatch_still_fails_with_directed_arc_present(self):
        from sim.inet_link_failure_binding import project_v3_link_failure_to_ir
        doc = validate_document(directed_arc_and_physical_fault_document(), INV)
        plan = EngineIR.from_graph(doc)
        bad = replace(plan, connections=tuple(
            c for c in plan.connections if c.direction != "bidirectional"))
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            project_v3_link_failure_to_ir(doc, bad, INV)

    def test_unrelated_compound_boundary_must_not_block_local_link_fault(self):
        # The same topology has both cross-pod PPP connections through
        # generated group gates and a conventional *local* Ethernet cable.
        # A fault on the local cable must not be rejected merely because
        # another physical relation happens to cross a compound boundary.
        for recovered in (False, True):
            doc = cross_pod_physical_document(mixed=True)
            doc["elements"].append({
                "id": "scenario-manager", "kind": "network.device",
                "properties": {"binding": {
                    "engine": "inet",
                    "nedType": "inet.common.scenario.ScenarioManager",
                    "nedName": "scenarioManager",
                    "gateSizes": {}, "parameters": {},
                }},
            })
            doc["facts"].append({
                "id": "break-local-ethernet", "kind": "network.fault.link-down",
                "kindVersion": 2, "ownerId": "ethernet-cable",
                "data": {"at": "2s"}, "references": [],
            })
            if recovered:
                doc["facts"].append({
                    "id": "recover-local-ethernet",
                    "kind": "network.fault.link-up", "kindVersion": 1,
                    "ownerId": "ethernet-cable", "data": {"at": "3s"},
                    "references": [],
                })
            snapshot = copy.deepcopy(doc)
            with self.subTest(recovered=recovered):
                generated = self._render(doc)
                self.assertEqual(doc, snapshot)
                self.assertIn("scenarioManager.script", generated.ini_source)
                self.assertIn("disconnect", generated.ini_source)
                self.assertIn("2s", generated.ini_source)
                self.assertIn("src-gate", generated.ini_source)
                # The affected local host is nested in an actual NED pod;
                # no module ID or unresolved template is allowed in INI.
                self.assertIn(generated.module_names["host-a"],
                              generated.ini_source)
                self.assertNotIn("{{module:", generated.ini_source)
                if recovered:
                    self.assertIn("connect", generated.ini_source)
                    self.assertIn("3s", generated.ini_source)
                    self.assertIn("inet.node.ethernet.Eth100M",
                                  generated.ini_source)

    def test_compound_boundary_itself_remains_an_unsupported_fault_target(self):
        # No source contract claims a gate-addressable link transition for
        # generated scalar group boundaries; they must still fail closed.
        doc = cross_pod_physical_document(mixed=True)
        doc["elements"].append({
            "id": "scenario-manager", "kind": "network.device",
            "properties": {"binding": {
                "engine": "inet",
                "nedType": "inet.common.scenario.ScenarioManager",
                "nedName": "scenarioManager",
                "gateSizes": {}, "parameters": {},
            }},
        })
        doc["facts"].append({
            "id": "unsupported-boundary-break", "kind": "network.fault.link-down",
            "kindVersion": 2, "ownerId": "cross-pod-ppp-cable",
            "data": {"at": "2s"}, "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self._render(doc)

    def test_parallel_links_cannot_be_disconnected_by_ambiguous_pair(self):
        doc = timed_link_failure_document()
        # A second physical relation between the same two nodes must be
        # rejected even if the script could otherwise guess the first one.
        old = next(r for r in doc["relations"] if r["id"] == doc["facts"][-1]["ownerId"])
        extra = copy.deepcopy(old)
        extra["id"] = "parallel-cable"
        extra["sourceIdentity"] = {"id": "parallel-cable"}
        doc["relations"].append(extra)
        # Reusing already-bound gates is illegal, so first the graph rejects
        # that resource collision rather than allowing a ScenarioManager guess.
        with self.assertRaises(DocumentError):
            self._render(doc)

    def test_parallel_cables_compile_with_exact_source_gate_not_module_pair(self):
        doc = parallel_link_document(recovered=True)
        self.assertEqual(len([r for r in doc["relations"]
                              if r["kind"] == "network.physical-link"]), 2)
        output = self._render(doc)
        import re
        self.assertRegex(output.ini_source, r'disconnect[^>]*src-gate')
        self.assertIn("ethg[1]", output.ini_source)
        self.assertIn("connect", output.ini_source)
        self.assertIn("ethg[0]", output.ned_source)
        self.assertNotIn("{{module:", output.ini_source)

    def test_parallel_failing_link_does_not_change_other_cable_in_source(self):
        baseline = parallel_link_document(broken=False)
        broken = parallel_link_document(broken=True)
        restored = parallel_link_document(recovered=True)
        for key in ("elements", "relations", "simulation"):
            self.assertEqual(baseline[key], broken[key])
            self.assertEqual(broken[key], restored[key])
        self.assertEqual(baseline["facts"], broken["facts"][:-1])
        self.assertEqual(broken["facts"], restored["facts"][:-1])
        self.assertEqual(broken["facts"][-1]["ownerId"], "secondary-cable")
        output = self._render(restored)
        self.assertIn("*.cfgConfigurator.addStaticRoutes = false", output.ini_source)
        self.assertIn("*.cfgConfigurator.addSubnetRoutes = false", output.ini_source)
        self.assertIn("*.cfgConfigurator.addDefaultRoutes = false", output.ini_source)
        check = parallel_link_expectations(recovered=True)
        self.assertTrue(any(x["moduleSuffix"] == "eth[1].mac"
                            and x["scalar"] == "txPk:count" for x in check["assertions"]))
        self.assertTrue(any(x["moduleSuffix"] == "eth[1].mac"
                            and x["scalar"] == "rxPkOk:count" for x in check["assertions"]))
        self.assertTrue(any(x["moduleSuffix"] == "app[0]"
                            and x["scalar"] == "ping loss rate (%)"
                            and x["operator"] == "=" for x in check["assertions"]))
        self.assertTrue(any(x["moduleSuffix"] == "app[1]"
                            and x["scalar"] == "pingRxSeq:count"
                            and x["operator"] == ">="
                            and x["value"] == 20 for x in check["assertions"]))

    def test_duplicate_physical_gate_remains_fail_closed_in_parallel_graph(self):
        doc = parallel_link_document(recovered=True)
        second = next(r for r in doc["relations"] if r["id"] == "secondary-cable")
        second["sourceId"] = "if-host-a-eth0"
        # The canonical source graph catches this earlier than EngineIR.
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_INTERFACE_LINK"):
            self._render(doc)

    def test_document_only_legacy_link_fault_is_not_marked_executable(self):
        doc = timed_link_failure_document()
        doc["facts"][-1]["kindVersion"] = 1
        doc["facts"][-1]["data"] = {}
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self._render(doc)


    def test_extended_window_requires_post_reconnection_packet_delivery(self):
        baseline = timed_link_failure_document(broken=False)
        recovered = timed_link_failure_document(recovered=True)
        self.assertEqual(baseline["simulation"]["simTimeLimit"], "110s")
        self.assertEqual(baseline["simulation"], recovered["simulation"])
        ping = next(f for f in recovered["facts"]
                    if f["kind"] == "network.traffic.icmp" and f["kindVersion"] == 2)
        self.assertEqual(ping["data"]["stopTime"], "95s")
        from tools.typed_v3_fault_fixture import timed_link_failure_expectations
        expected = timed_link_failure_expectations(recovered=True)
        self.assertTrue(any(x["scalar"] == "pingRxSeq:count" and x["operator"] == ">"
                            and x["value"] == 4 for x in expected["assertions"]))

    def test_direct_host_recovery_has_same_source_graph_and_seed(self):
        from tools.typed_v3_fault_fixture import direct_link_document, direct_link_expectations
        baseline = direct_link_document(broken=False)
        broken = direct_link_document(broken=True)
        recovered = direct_link_document(recovered=True)
        for key in ("elements", "relations", "simulation"):
            self.assertEqual(baseline[key], broken[key])
            self.assertEqual(baseline[key], recovered[key])
        self.assertEqual(baseline["facts"], broken["facts"][:-1])
        self.assertEqual(broken["facts"], recovered["facts"][:-1])
        self.assertEqual(len([r for r in recovered["relations"]
                              if r["kind"] == "network.physical-link"]), 1)
        ini = self._render(recovered).ini_source
        self.assertIn("connect", ini)
        self.assertIn("disconnect", ini)
        proof = direct_link_expectations(recovered=True)
        self.assertTrue(any(x["scalar"] == "pingRxSeq:count" and x["operator"] == ">="
                            and x["value"] == 20 for x in proof["assertions"]))

    def test_recovered_ospf_link_is_explicitly_unverified_and_rejected(self):
        # The source document remains valid and editable; only engine
        # execution of this known-broken cross-family interaction is blocked.
        doc = timed_link_failure_document(recovered=True)
        validate_document(doc, INV)
        with self.assertRaisesRegex(DocumentError, "UNVERIFIED_PROTOCOL_COMPOSITION"):
            self._render(doc)
        self.assertIn("disconnect", self._render(timed_link_failure_document()).ini_source)

    def test_ospf_source_can_keep_unbound_link_up_without_silent_conversion(self):
        doc = timed_link_failure_document(recovered=True)
        self.assertEqual(doc["facts"][-1]["kindVersion"], 1)
        self.assertEqual(doc["facts"][-1]["kind"], "network.fault.link-up")
        self.assertEqual(validate_document(doc, INV)["facts"][-1]["data"], {"at": "41s"})

    def test_explicit_recovery_compiles_gate_and_channel_specific_connect(self):
        result = self._render(direct_link_document(recovered=True))
        for marker in ("disconnect", "connect", "41s", "src-gate",
                       "dest-gate", "ethg[0]", "inet.node.ethernet.Eth100M"):
            self.assertIn(marker, result.ini_source)
        self.assertNotIn("{{module:", result.ini_source)

    def test_recovery_without_down_is_rejected(self):
        doc = direct_link_document(recovered=True)
        doc["facts"] = [f for f in doc["facts"] if f["kind"] != "network.fault.link-down"]
        with self.assertRaisesRegex(DocumentError, "INVALID_FAULT_SEQUENCE"):
            self._render(doc)

    def test_recovery_before_or_at_same_time_is_rejected(self):
        for at in ("38s", "39s"):
            with self.subTest(at=at):
                doc = direct_link_document(recovered=True)
                doc["facts"][-1]["data"]["at"] = at
                with self.assertRaisesRegex(DocumentError, "INVALID_FAULT_SEQUENCE"):
                    self._render(doc)

    def test_double_recovery_is_rejected(self):
        doc = direct_link_document(recovered=True)
        extra = copy.deepcopy(doc["facts"][-1])
        extra["id"] = "duplicate-recovery"
        extra["data"]["at"] = "43s"
        doc["facts"].append(extra)
        with self.assertRaisesRegex(DocumentError, "INVALID_FAULT_SEQUENCE"):
            self._render(doc)

    def test_recovery_requires_explicit_channel(self):
        doc = direct_link_document(recovered=True)
        relation = next(r for r in doc["relations"] if r["id"] == doc["facts"][-1]["ownerId"])
        relation["properties"].pop("channelType", None)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            self._render(doc)

    def test_recovery_refuses_unrestorable_channel_parameters(self):
        doc = direct_link_document(recovered=True)
        relation = next(r for r in doc["relations"] if r["id"] == doc["facts"][-1]["ownerId"])
        relation["properties"]["channelParameters"] = {"delay": "1ms"}
        with self.assertRaises(DocumentError):
            self._render(doc)

    def test_recovery_timeline_is_independent_of_source_fact_order(self):
        doc = direct_link_document(recovered=True)
        original = self._render(doc).ini_source
        doc["facts"].reverse()
        self.assertEqual(self._render(doc).ini_source, original)

if __name__ == "__main__":
    unittest.main()
