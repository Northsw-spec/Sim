"""End-to-end contracts for typed physical EngineIR ingress and compilation."""
from __future__ import annotations

import hashlib
import json
import unittest
from dataclasses import replace
from unittest.mock import patch
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR, EngineSetting, validate_engine_ir
from sim.semantic_v3 import migrate_v1_to_v3

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class EngineIRBoundaryTests(unittest.TestCase):
    def _fixture(self):
        return json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))

    def _executable_graph(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        graph["inetOverrides"]["settings"] = [
            setting for setting in graph["inetOverrides"]["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        return graph

    def test_digest_compatible_with_prior_validated_v1_model(self):
        original = self._fixture()
        plan = EngineIR.from_legacy(original)
        self.assertEqual(plan.stable_fingerprint(), original)
        expected = hashlib.sha256(json.dumps(original, ensure_ascii=False, sort_keys=True,
                                              separators=(",", ":")).encode("utf-8")).hexdigest()[:12]
        generated = compile_document(original, INVENTORY)
        self.assertEqual(generated.network_type, "sim.generated.SimNetwork_" + expected)

    def test_final_engine_ir_rejects_source_reviewed_gate_forgery(self):
        # The final IR is checked after adapters. Neither user input nor an
        # adapter may treat a source-reviewed StandardHost input gate as an
        # Ethernet inout cable, or invent an unlisted inherited NED gate.
        original = EngineIR.from_legacy(self._fixture())
        self.assertIs(validate_engine_ir(original, INVENTORY), original)
        host = next(n for n in original.nodes if n.identity == "host-a")
        self.assertEqual(host.ned_type, "inet.node.inet.StandardHost")
        for changed, expected in (
            (replace(host, gate_sizes={**host.gate_sizes, "fakeEthg": 1}),
             "absent from complete"),
            (replace(host, gate_sizes={**host.gate_sizes, "radioIn": 1}),
             "contradicts"),
            (replace(host, scalar_gates={"ethg": "input"}),
             "contradicts"),
        ):
            with self.subTest(expected=expected,
                              gates=changed.gate_sizes,
                              scalar=changed.scalar_gates):
                corrupted = replace(
                    original, nodes=tuple(
                        changed if node.identity == host.identity else node
                        for node in original.nodes
                    ),
                )
                with self.assertRaisesRegex(DocumentError, expected):
                    validate_engine_ir(corrupted, INVENTORY)

    def test_final_ir_source_review_cannot_substitute_for_native_adapter(self):
        # A reviewed gate shape is necessary but never sufficient to grant
        # a physical cable binding: the precompiled model still has an
        # independent media-capable adapter whitelist.
        from sim.physical_bindings import resolve_port
        from sim.reviewed_ned_gate_shapes import (
            require_reviewed_ned_gate_shape, REVIEWED,
        )
        model = "inet.node.inet.AdhocHost"
        self.assertEqual(
            require_reviewed_ned_gate_shape(
                model, "ethg", "inout", indexed=True,
            ), REVIEWED,
        )
        with self.assertRaisesRegex(DocumentError, "no verified physical"):
            resolve_port(model, "ethg", "network.ethernet", INVENTORY)

    def test_conflicting_fixed_ned_and_explicit_module_ini_is_rejected(self):
        # The pinned 6.4 compiler must reject a contradictory module value,
        # not source-compatible agreeing NED/INI assignments.
        for schema, plan in (
            ("legacy", EngineIR.from_legacy(self._fixture())),
            ("graph", EngineIR.from_graph(self._executable_graph())),
        ):
            nodes = tuple(
                replace(n, parameters={**n.parameters, "numApps": 1})
                if n.identity == "host-a" else n for n in plan.nodes
            )
            clean_settings = tuple(
                setting for setting in plan.settings
                if not (setting.scope == "module"
                        and setting.module_id == "host-a"
                        and setting.path == "numApps")
            )
            clean = replace(plan, nodes=nodes, settings=clean_settings)
            self.assertIs(validate_engine_ir(clean, INVENTORY), clean)
            same_value = replace(clean, settings=clean.settings + (
                EngineSetting("module", "numApps", 1, module_id="host-a"),
            ))
            with self.subTest(schema=schema, case="agreeing"):
                self.assertIs(validate_engine_ir(same_value, INVENTORY),
                              same_value)
            for different in (3, True, 1.0, False):
                changed = replace(clean, settings=clean.settings + (
                    EngineSetting("module", "numApps", different,
                                  module_id="host-a"),
                ))
                with self.subTest(schema=schema, value=different):
                    with self.assertRaisesRegex(
                            DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
                        validate_engine_ir(changed, INVENTORY)

    def test_unambiguous_wildcards_reject_conflicting_fixed_ned_values(self):
        plan = EngineIR.from_legacy(self._fixture())
        prepared = replace(plan, nodes=tuple(
            replace(n, parameters={**n.parameters, "numApps": 1})
            if n.identity == "host-a" else n for n in plan.nodes
        ), settings=tuple(s for s in plan.settings
                          if not (s.scope == "module"
                                  and s.module_id == "host-a"
                                  and s.path == "numApps")))
        exact = "*." + prepared.resolved_ned_names()[2]["host-a"]
        for selector in ("**", exact):
            agreeing = replace(prepared, settings=prepared.settings + (
                EngineSetting("pattern", "numApps", 1, pattern=selector),
            ))
            with self.subTest(selector=selector, value="equal"):
                self.assertIs(validate_engine_ir(agreeing, INVENTORY), agreeing)
            for wrong in (0, True, 1.0):
                conflicting = replace(prepared, settings=prepared.settings + (
                    EngineSetting("pattern", "numApps", wrong, pattern=selector),
                ))
                with self.subTest(selector=selector, value=wrong):
                    with self.assertRaisesRegex(DocumentError,
                                                "DUPLICATE_SEMANTIC_AUTHORITY"):
                        validate_engine_ir(conflicting, INVENTORY)
        unrelated = replace(prepared, settings=prepared.settings + (
            EngineSetting("pattern", "numApps", 0, pattern="*.unrelated"),
        ))
        self.assertIs(validate_engine_ir(unrelated, INVENTORY), unrelated)

    def test_bounded_ini_matcher_obeys_dotted_path_star_semantics(self):
        from sim.ir_validation import _matches_ini_module_pattern as matches
        path = "SimNetwork_deadbeef12.g_pod.m_host"
        for pattern in ("**", "**.m_host", "*.g_pod.m_host",
                        "**.g_pod.m_host", "*.g_pod.*host"):
            with self.subTest(pattern=pattern):
                self.assertTrue(matches(pattern, path))
        for pattern in ("*", "*.m_host", "*.g_pod", "**.other",
                        "SimNetwork_deadbeef12.m_host"):
            with self.subTest(pattern=pattern):
                self.assertFalse(matches(pattern, path))

    def test_nested_and_partial_wildcards_reject_fixed_ned_conflicts(self):
        plan = EngineIR.from_legacy(self._fixture())
        host = next(n for n in plan.nodes if n.identity == "host-a")
        changed = replace(host, ned_name="hostPrimary",
                          parameters={**host.parameters, "numApps": 1})
        prepared = replace(plan, nodes=tuple(
            changed if node.identity == host.identity else node
            for node in plan.nodes
        ), settings=tuple(s for s in plan.settings if not (
            s.scope == "module" and s.module_id == "host-a" and s.path == "numApps"
        )))
        for selector in ("**.hostPrimary", "*.*Primary", "**.*Primary"):
            with self.subTest(selector=selector):
                conflicting = replace(prepared, settings=prepared.settings + (
                    EngineSetting("pattern", "numApps", 0, pattern=selector),
                ))
                with self.assertRaisesRegex(DocumentError,
                                            "DUPLICATE_SEMANTIC_AUTHORITY"):
                    validate_engine_ir(conflicting, INVENTORY)
                agreeing = replace(prepared, settings=prepared.settings + (
                    EngineSetting("pattern", "numApps", 1, pattern=selector),
                ))
                self.assertIs(validate_engine_ir(agreeing, INVENTORY), agreeing)

    def test_overlapping_narrow_ini_patterns_cannot_conflict_on_known_node(self):
        plan = EngineIR.from_legacy(self._fixture())
        host = plan.resolved_ned_names()[2]["host-b"]
        # Exclude fixed-NED parameter authority to test INI/INI precedence
        # independently; overlapping wildcard entries remain executable.
        # A direct host-b module binding wins over both wildcard entries.
        # Remove it to prove an actual ambiguous value would be selected
        # only by sorted same-priority wildcard patterns.
        no_fixed = replace(plan, nodes=tuple(
            replace(node, parameters={}) for node in plan.nodes
        ))
        base = replace(no_fixed, settings=tuple(
            s for s in no_fixed.settings
            if not (s.scope == "module" and s.module_id == "host-b"
                    and s.path == "numApps")
        ))
        narrow = (
            EngineSetting("pattern", "numApps", 3, pattern="*." + host),
            EngineSetting("pattern", "numApps", 4, pattern="**." + host),
        )
        direct_wins = replace(no_fixed, settings=no_fixed.settings + narrow)
        self.assertIs(validate_engine_ir(direct_wins, INVENTORY), direct_wins)
        for permutation in (narrow, tuple(reversed(narrow))):
            with self.subTest(order=[s.pattern for s in permutation]):
                ambiguous = replace(base, settings=base.settings + permutation)
                with self.assertRaisesRegex(DocumentError,
                                            "AMBIGUOUS_INI_AUTHORITY"):
                    validate_engine_ir(ambiguous, INVENTORY)
        agreeing = replace(base, settings=base.settings + (
            narrow[0], replace(narrow[1], value=3),
        ))
        self.assertIs(validate_engine_ir(agreeing, INVENTORY), agreeing)
        universal_fallback = replace(base, settings=base.settings + (
            narrow[0], EngineSetting("pattern", "numApps", 4, pattern="**"),
        ))
        self.assertIs(validate_engine_ir(universal_fallback, INVENTORY),
                      universal_fallback)
        nonoverlapping = replace(base, settings=base.settings + (
            narrow[0], EngineSetting("pattern", "numApps", 4,
                                     pattern="*.unrelatedNode"),
        ))
        self.assertIs(validate_engine_ir(nonoverlapping, INVENTORY),
                      nonoverlapping)

    def test_unrelated_ini_path_is_not_mistaken_for_direct_ned_parameter(self):
        plan = EngineIR.from_legacy(self._fixture())
        with_ned = replace(plan, nodes=tuple(
            replace(n, parameters={**n.parameters, "numApps": 1})
            if n.identity == "host-a" else n for n in plan.nodes
        ))
        # Nested settings and assignments to another module are not direct
        # fixed parameter collisions; only true same-node root keys match.
        settings = tuple(s for s in with_ned.settings
                         if not (s.scope == "module"
                                 and s.module_id == "host-a"
                                 and s.path == "numApps"))
        validated = replace(with_ned, settings=settings)
        self.assertIs(validate_engine_ir(validated, INVENTORY), validated)


    def test_auto_generated_ned_module_name_cannot_be_shadowed(self):
        # The previous gate checked only two explicit NED names. One
        # hash-derived m_<id> name + one explicit equal name escaped.
        original = EngineIR.from_legacy(self._fixture())
        self.assertIn("host-a", {n.identity for n in original.nodes})
        self.assertIn("host-b", {n.identity for n in original.nodes})
        implicit_alias = "m_" + hashlib.sha256(b"host-a").hexdigest()[:12]
        corrupted = replace(original, nodes=tuple(
            replace(node, ned_name=None) if node.identity == "host-a" else
            replace(node, ned_name=implicit_alias) if node.identity == "host-b"
            else node for node in original.nodes
        ))
        self.assertEqual(
            [x for x in corrupted.nodes
             if x.ned_name == implicit_alias].__len__(), 1)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_NED_NAME"):
            validate_engine_ir(corrupted, INVENTORY)

    def test_generated_compound_names_share_local_module_namespace(self):
        # Within 'site', g_<west-pod> is a real NED group instance name.
        # An explicitly named module in 'site' cannot take that name.
        from sim.domain import validate_document
        from tools.typed_v3_compound_fixture import hierarchical_document
        from tools.typed_v3_directed_fixture import SINK

        def observer(identity, scope, name):
            return {
                "id": identity, "kind": "network.module", "parentId": scope,
                "properties": {"binding": {
                    "engine": "inet", "nedType": SINK, "nedName": name,
                    "gateSizes": {}, "parameters": {},
                }},
            }

        base = hierarchical_document()
        group_alias = "g_" + hashlib.sha256(b"west-pod").hexdigest()[:12]
        conflicting = hierarchical_document()
        conflicting["elements"].append(
            observer("site-shadowing-group", "site", group_alias))
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_NED_NAME"):
            validate_document(conflicting, INVENTORY)

        module_alias = "m_" + hashlib.sha256(b"west-source").hexdigest()[:12]
        same_scope = hierarchical_document()
        same_scope["elements"].append(
            observer("west-shadowing-source", "west-pod", module_alias))
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_NED_NAME"):
            validate_document(same_scope, INVENTORY)

        # The *same* local name is valid in another generated scope.
        isolated = hierarchical_document()
        isolated["elements"].append(
            observer("east-distinct-scope", "east-pod", module_alias))
        self.assertEqual(validate_document(isolated, INVENTORY), isolated)
        self.assertEqual(len(base["elements"]) + 1, len(isolated["elements"]))

    def test_graph_lowers_without_a_legacy_network_document(self):
        original = self._fixture()
        graph = self._executable_graph()
        without_xml = dict(original)
        without_xml["settings"] = [
            setting for setting in original["settings"]
            if not (setting["scope"] == "module" and setting["path"] == "config")
        ]
        graph_plan = EngineIR.from_graph(graph)
        self.assertEqual(graph_plan.stable_fingerprint(), without_xml)
        self.assertEqual(compile_document(graph, INVENTORY).ned_source,
                         compile_document(without_xml, INVENTORY).ned_source)
        self.assertEqual(compile_document(graph, INVENTORY).ini_source,
                         compile_document(without_xml, INVENTORY).ini_source)

    def test_v3_validation_and_execution_never_use_legacy_projection(self):
        from sim.domain import validate_document
        graph = self._executable_graph()
        with patch("sim.semantic_v3._legacy_topology",
                   side_effect=AssertionError("v1 projection reached")):
            validate_document(graph, INVENTORY)
            compile_document(graph, INVENTORY)

    def test_malformed_v3_properties_are_controlled_document_errors(self):
        import copy
        from sim.domain import validate_document
        valid = self._executable_graph()
        first_device = next(x for x in valid["elements"] if x["kind"] == "network.device")
        first_link = valid["relations"][0]
        mutations = [
            ("bad-model", lambda d: d["elements"][0]["properties"]["binding"].__setitem__("nedType", 123)),
            ("bad-parameters", lambda d: d["elements"][0]["properties"]["binding"].__setitem__("parameters", [1, 2])),
            ("bad-channel", lambda d: d["relations"][0]["properties"].__setitem__("channelParameters", [1])),
            ("bad-override", lambda d: d["inetOverrides"]["settings"].append({"scope": "module", "path": "foo", "value": 1})),
            ("bad-override-type", lambda d: d["inetOverrides"]["settings"].append([1])),
        ]
        for label, change in mutations:
            with self.subTest(case=label):
                graph = copy.deepcopy(valid)
                change(graph)
                with self.assertRaises(DocumentError):
                    validate_document(graph, INVENTORY)

    def test_graph_rejects_noncanonical_physical_binding(self):
        from sim.domain import validate_document
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        device = next(x for x in graph["elements"] if x["kind"] == "network.device")
        device["properties"]["binding"]["mysteryGate"] = "unverified"
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING"):
            validate_document(graph, INVENTORY)

    def test_graph_physical_gate_budget_is_bounded_before_materializing_ports(self):
        from sim.domain import validate_document
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        devices = [
            x for x in graph["elements"] if x["kind"] == "network.device"
            and x["properties"]["binding"].get("gateSizes", {}).get("ethg")
        ]
        for device in devices:
            device["properties"]["binding"]["gateSizes"]["ethg"] = 5000
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            validate_document(graph, INVENTORY)

    def test_v3_cannot_execute_unknown_versioned_fact(self):
        graph = migrate_v1_to_v3(self._fixture(), INVENTORY)
        owner = next(x["id"] for x in graph["elements"] if x["kind"] == "network.device")
        graph["facts"].append({"id": "future", "kind": "network.routing.bgp", "kindVersion": 1,
                               "ownerId": owner, "data": {"asn": 64512}, "references": []})
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(graph, INVENTORY)


    def test_nested_bound_device_is_documentation_only_not_silently_flattened(self):
        import copy
        from sim.domain import validate_document
        from sim.semantic import engine_binding_readiness

        graph = self._executable_graph()
        devices = [item for item in graph["elements"]
                   if item["kind"] == "network.device"
                   and item["properties"].get("binding", {}).get("gateSizes", {}).get("ethg")]
        self.assertGreaterEqual(len(devices), 2)
        child, parent = devices[:2]
        child["parentId"] = parent["id"]
        original = copy.deepcopy(graph)
        # The source document must retain legitimate nested ownership without
        # pretending that current NED generation can preserve that hierarchy.
        self.assertEqual(validate_document(graph, INVENTORY), original)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND.*nested"):
            compile_document(graph, INVENTORY)
        readiness = engine_binding_readiness(graph, INVENTORY)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(readiness["engineBlocker"]["code"], "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(graph, original)

    def test_explicit_zero_gate_vector_is_valid_but_has_no_connectable_endpoint(self):
        from sim.domain import validate_document
        from sim.engine_ir import EngineNode, EngineConnection, EngineEndpoint, validate_engine_ir
        from dataclasses import replace

        graph = {
            "schemaVersion": 3, "id": "zero-gate-vector", "revision": 0,
            "elements": [{
                "id": "isolated-node", "kind": "network.device",
                "properties": {"binding": {
                    "engine": "inet", "nedType": "inet.node.inet.StandardHost",
                    "gateSizes": {"ethg": 0}, "parameters": {},
                }},
            }],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
        }
        self.assertEqual(validate_document(graph, INVENTORY), graph)
        result = compile_document(graph, INVENTORY)
        self.assertIn("ethg[0];", result.ned_source)
        self.assertEqual(result.status, "GENERATED_NOT_RUN")

        ir = EngineIR.from_graph(graph)
        self.assertEqual(validate_engine_ir(ir, INVENTORY), ir)
        node = ir.nodes[0]
        bad = replace(ir, nodes=(replace(node, gate_sizes={"ethg": -1}),))
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE_SIZE"):
            validate_engine_ir(bad, INVENTORY)
        invalid_connection = EngineConnection(
            "unbound-gate", EngineEndpoint("isolated-node", "ethg", 0),
            EngineEndpoint("isolated-node", "ethg", 1), None, {},
        )
        with self.assertRaisesRegex(DocumentError, "GATE_OUT_OF_RANGE"):
            validate_engine_ir(replace(ir, connections=(invalid_connection,)), INVENTORY)


    def test_distinct_pinned_inet_types_with_same_short_name_compile_without_aliasing(self):
        """NED fully qualified names resolve cross-package collisions.

        The verified INET inventory contains both of these simple modules.
        This is a compiler contract, not evidence that these module types can
        be usefully simulated without their own interface/parameter bindings.
        """
        from sim.domain import validate_document

        types = (
            "inet.networklayer.diffserv.TokenBucketMeter",
            "inet.queueing.meter.TokenBucketMeter",
        )
        self.assertTrue(all(
            any(d["type"] == name and d["kind"] == "simple"
                for d in INVENTORY["declarations"])
            for name in types
        ))
        source = {
            "schemaVersion": 1, "id": "ned-qualified-types",
            "revision": 0, "seed": 1, "simTimeLimit": "1s",
            "modules": [
                {"id": f"meter-{index}", "nedType": name,
                 "gateSizes": {}, "parameters": {}}
                for index, name in enumerate(types)
            ],
            "links": [], "settings": [],
        }
        original = json.loads(json.dumps(source))
        self.assertEqual(validate_document(source, INVENTORY), original)
        legacy = compile_document(source, INVENTORY)
        for name in types:
            self.assertIn(f": {name} {{", legacy.ned_source)
            self.assertNotIn(f"import {name};", legacy.ned_source)
        self.assertEqual(source, original)

        native = {
            "schemaVersion": 3, "id": "ned-qualified-types",
            "revision": 0,
            "elements": [
                {"id": f"meter-{index}", "kind": "network.device",
                 "properties": {"binding": {
                     "engine": "inet", "nedType": name,
                     "gateSizes": {}, "parameters": {},
                 }}}
                for index, name in enumerate(types)
            ],
            "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "1s", "seed": 1},
            "inetOverrides": {"settings": [], "status": "NO_OVERRIDES"},
        }
        native_original = json.loads(json.dumps(native))
        self.assertEqual(validate_document(native, INVENTORY), native_original)
        model = compile_document(native, INVENTORY)
        self.assertEqual(legacy.ned_source.split("    submodules:")[1],
                         model.ned_source.split("    submodules:")[1])
        self.assertEqual(model.ned_source.count("TokenBucketMeter {"), 2)
        self.assertEqual(native, native_original)

    def test_single_ned_type_keeps_previous_short_import_contract(self):
        source = {
            "schemaVersion": 1, "id": "ned-no-collision",
            "revision": 0, "seed": 1, "simTimeLimit": "1s",
            "modules": [{"id": "meter-a",
                         "nedType": "inet.queueing.meter.TokenBucketMeter",
                         "gateSizes": {}, "parameters": {}}],
            "links": [], "settings": [],
        }
        model = compile_document(source, INVENTORY)
        self.assertIn("import inet.queueing.meter.TokenBucketMeter;", model.ned_source)
        self.assertIn(": TokenBucketMeter {", model.ned_source)
        self.assertNotIn(": inet.queueing.meter.TokenBucketMeter {", model.ned_source)

    def test_runner_owns_vector_memory_options_in_v3(self):
        graph = self._executable_graph()
        graph["inetOverrides"]["settings"].append(
            {"scope": "global", "path": "output-vectors-memory-limit", "value": 9000000})
        graph["inetOverrides"]["status"] = "NOT_SEMANTICALLY_BOUND"
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            compile_document(graph, INVENTORY)


if __name__ == "__main__":
    unittest.main()
