"""Adversarial protocol registry planning and per-adapter engine ownership tests.

A green source-only gate does not imply Cisco/Fortinet or INET runtime fidelity.
"""
from __future__ import annotations

import copy
import json
import unittest
from dataclasses import replace
from pathlib import Path

from sim.binding_registry import (
    GRAPH_BINDINGS, GraphBindingContract, _assert_adapter_effects,
    plan_graph_bindings, project_v3_network,
)
from sim.domain import DocumentError, validate_document
from sim.engine_ir import (
    EngineIR, EngineNode, EngineSetting, EngineConnection, EngineEndpoint,
)
from tools.typed_v3_ospf_fixture import typed_ospf_document
from tools.typed_v3_ospf_negative_fixture import typed_ospf_area_mismatch_document
from tools.typed_v3_vlan_fixture import typed_vlan_document
from tools.typed_v3_udp_fixture import typed_udp_echo_document
from tools.typed_v3_stp_fixture import typed_stp_document
from tools.typed_v3_fault_fixture import direct_link_document
from tools.typed_v3_ppp_fixture import ethernet_ppp_document, ppp_direct_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class ProtocolPlanTests(unittest.TestCase):
    def test_explicit_dependencies_win_over_registry_order(self):
        doc = typed_ospf_document()
        ordered = plan_graph_bindings(doc, tuple(reversed(GRAPH_BINDINGS)))
        ids = [item.id for item in ordered]
        ipv4 = next(item.id for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        ospf = next(item.id for item in GRAPH_BINDINGS if "network.routing.ospfv2.area@1" in item.kinds)
        self.assertIn(ipv4, ids)
        self.assertIn(ospf, ids)
        self.assertLess(ids.index(ipv4), ids.index(ospf))
        self.assertEqual(ids, [item.id for item in plan_graph_bindings(doc)])

    def test_inactive_ned_ini_parameter_owners_cannot_shadow_one_another(self):
        # NED's fixed assignment is resolved before any INI wildcard.
        # Conflicts must be refused when registered, not discovered only
        # after a genuine INET run reports an ineffective INI entry.
        doc = typed_ospf_document()
        cases = (
            ("stp-exact", frozenset({"hasStp"}), frozenset()),
            ("stp-prefix", frozenset(), frozenset({"spanningTree"})),
            ("app-vector", frozenset({"numApps"}), frozenset()),
        )
        for name, claims, prefixes in cases:
            foreign = GraphBindingContract(
                id="future-cross-channel-" + name, inet_version="4.7.0",
                kinds=frozenset({"future.cross.channel." + name + "@1"}),
                renderer=lambda d, ir, inv: ir,
                setting_claims=claims, setting_prefixes=prefixes,
                setting_source_contract=lambda d, ir, inv: (),
            )
            with self.subTest(case=name):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (foreign,))

    def test_same_adapter_cannot_claim_a_field_via_ned_and_ini(self):
        doc = typed_ospf_document()
        for claims, prefixes in (
            (frozenset({"hasStp"}), frozenset()),
            (frozenset(), frozenset({"has"})),
        ):
            foreign = GraphBindingContract(
                id="future-double-channel", inet_version="4.7.0",
                kinds=frozenset({"future.double.channel@1"}),
                renderer=lambda d, ir, inv: ir,
                setting_claims=claims, setting_prefixes=prefixes,
                setting_source_contract=lambda d, ir, inv: (),
                node_parameter_claims=frozenset({"hasStp"}),
                node_source_contract=lambda d: {},
            )
            with self.subTest(claims=claims, prefixes=prefixes):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (foreign,))

    def test_invalid_ned_ownership_field_names_fail_with_document_error(self):
        doc = typed_ospf_document()
        for malformed in (frozenset({""}), frozenset({123}),
                          frozenset({None})):
            foreign = GraphBindingContract(
                id="future-malformed-node-field", inet_version="4.7.0",
                kinds=frozenset({"future.malformed.node@1"}),
                renderer=lambda d, ir, inv: ir,
                node_parameter_claims=malformed,
                node_source_contract=lambda d: {},
            )
            with self.subTest(malformed=repr(malformed)):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (foreign,))

    def test_real_independent_ned_and_ini_bindings_still_coexist(self):
        # Source-controlled STP node fields and IPv4/OSPF/VLAN/host-app INI
        # fields are distinct, and the registry should not overreject them.
        doc = typed_stp_document()
        scheduled = plan_graph_bindings(doc)
        self.assertTrue(scheduled)

    def test_inactive_node_param_ownership_must_be_exclusive(self):
        # INI claims have an exclusive registry; node fields need the same
        # guarantee. An inactive future binding must not shadow RSTP node
        # configuration, even if it supplies an otherwise valid oracle.
        doc = typed_ospf_document()
        for fields in (frozenset({"hasStp"}),
                       frozenset({"spanningTreeProtocol"}),
                       frozenset({"hasStp", "futureField"})):
            adapter = GraphBindingContract(
                id="future-node-conflict", inet_version="4.7.0",
                kinds=frozenset({"future.node.conflict@1"}),
                renderer=lambda d, ir, inv: ir,
                node_parameter_claims=fields,
                node_source_contract=lambda d: {},
            )
            with self.subTest(fields=sorted(fields)):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (adapter,))

    def test_malformed_adapter_engine_ir_is_rejected_without_python_traceback(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.ipv4.address@1" in item.kinds)
        malformed = (
            replace(plan, settings=None),
            replace(plan, settings=list(plan.settings)),
            replace(plan, settings=plan.settings + (None,)),
            replace(plan, settings=plan.settings + (
                EngineSetting("module", None, 1, module_id="host-a"),)),
            replace(plan, nodes=None),
            replace(plan, nodes=(None,) + plan.nodes[1:]),
            replace(plan, nodes=(
                replace(plan.nodes[0], parameters=None),) + plan.nodes[1:]),
            replace(plan, groups=None),
        )
        for candidate in malformed:
            with self.subTest(invalid_field=repr(candidate)[:120]):
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, plan, candidate)

    def test_source_oracles_cannot_silently_coerce_json_member_keys_or_arrays(self):
        # Python json.dumps({1: "x"}) == json.dumps({"1": "x"}).
        # A compiler oracle must reject this ambiguity *before* checking
        # its rendered fields, across INI, node and host-app predictions.
        for family, factory, owned_kind, contract_field, source_contract in (
            (
                "ini", typed_ospf_document, "network.ipv4.address@1",
                "setting_source_contract",
                lambda doc, ir, inv: (
                    EngineSetting(
                        "module", "config",
                        {"type": "map", "value": {"ports": {1: "up"}}},
                        module_id="ip-config",
                    ),
                ),
            ),
            (
                "nodes", typed_stp_document, "network.layer2.stp.instance@1",
                "node_source_contract",
                lambda doc: {"bridge-a": {
                    "hasStp": True, "spanningTreeProtocol": "Rstp",
                    "nested": {"ports": {True: "up"}},
                }},
            ),
            (
                "apps", typed_udp_echo_document, "network.traffic.udp-echo@1",
                "app_source_contract",
                lambda doc: {"host-a": [
                    {"typename": "UdpBasicApp",
                     "ports": {"1.5": "ok", 1.5: "shadow"}},
                ]},
            ),
            (
                "python-tuple", typed_ospf_document, "network.ipv4.address@1",
                "setting_source_contract",
                lambda doc, ir, inv: (
                    EngineSetting("module", "config",
                                  {"type": "map", "value": ("one", "two")},
                                  module_id="ip-config"),
                ),
            ),
        ):
            doc = validate_document(factory(), INV)
            plan = EngineIR.from_graph(doc)
            original_doc = copy.deepcopy(doc)
            binding = next(item for item in GRAPH_BINDINGS
                           if owned_kind in item.kinds)
            scheduled = tuple(
                replace(item, **{contract_field: source_contract})
                if item.id == binding.id else item for item in GRAPH_BINDINGS
            )
            with self.subTest(family=family):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_SOURCE_CONTRACT"):
                    project_v3_network(doc, plan, INV, bindings=scheduled)
                self.assertEqual(doc, original_doc)

    def test_inventory_string_to_numeric_key_alias_cannot_hide_mutation(self):
        # Without a recursive key-type check, both forms have exactly the
        # same JSON signature and a source-controlled adapter can rewrite
        # an inventory field without the inventory guard noticing.
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        candidate = next(item for item in GRAPH_BINDINGS
                         if "network.ipv4.address@1" in item.kinds)
        for key, replacement in (("1", 1), ("true", True), ("1.5", 1.5)):
            inventory = copy.deepcopy(INV)
            inventory["_test_invariant"] = {"nested": {key: "same-value"}}
            original_inventory = copy.deepcopy(inventory)

            def mutate_keys(document, engine, cloned_inventory):
                nested = cloned_inventory["_test_invariant"]["nested"]
                nested[replacement] = nested.pop(key)
                return engine

            scheduled = tuple(
                replace(item, renderer=mutate_keys)
                if item.id == candidate.id else item for item in GRAPH_BINDINGS
            )
            with self.subTest(rewritten_key=key):
                with self.assertRaisesRegex(DocumentError,
                                            "UNSAFE_BINDING_EFFECT"):
                    project_v3_network(doc, plan, inventory, bindings=scheduled)
                self.assertEqual(inventory, original_inventory)

    def test_source_setting_oracle_failures_are_contained_before_rendering(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        original_doc = copy.deepcopy(doc)
        original_plan = copy.deepcopy(plan)
        candidate = next(item for item in GRAPH_BINDINGS
                         if "network.ipv4.address@1" in item.kinds)

        def raises_bug(document, plan, inventory):
            document["facts"].clear()
            raise TypeError("deliberate source oracle bug")

        def cyclic_setting(document, plan, inventory):
            value = []
            value.append(value)
            return (EngineSetting("module", "config", value,
                                  module_id="ip-config"),)

        failures = (
            ("exception", raises_bug),
            ("none", lambda d, ir, inv: None),
            ("dict-instead-of-setting", lambda d, ir, inv: ({"path": "config"},)),
            ("nan", lambda d, ir, inv: (
                EngineSetting("module", "config", float("nan"),
                              module_id="ip-config"),)),
            ("cyclic", cyclic_setting),
        )
        for reason, source_contract in failures:
            updated = tuple(
                replace(item, setting_source_contract=source_contract)
                if item.id == candidate.id else item for item in GRAPH_BINDINGS
            )
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_SOURCE_CONTRACT"):
                    project_v3_network(doc, plan, INV, bindings=updated)
                self.assertEqual(doc, original_doc)
                self.assertEqual(plan, original_plan)

    def test_source_node_oracle_rejects_malformed_and_non_json_results(self):
        doc = validate_document(typed_stp_document(), INV)
        plan = EngineIR.from_graph(doc)
        original_doc = copy.deepcopy(doc)
        target = next(item for item in GRAPH_BINDINGS
                      if "network.layer2.stp.instance@1" in item.kinds)
        for reason, source_contract in (
            ("not-a-map", lambda d: ["hasStp"]),
            ("malformed-node", lambda d: {"bridge-a": ["hasStp"]}),
            ("non-json", lambda d: {"bridge-a": {"hasStp": object()}}),
        ):
            updated = tuple(
                replace(item, node_source_contract=source_contract)
                if item.id == target.id else item for item in GRAPH_BINDINGS
            )
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_SOURCE_CONTRACT"):
                    project_v3_network(doc, plan, INV, bindings=updated)
                self.assertEqual(doc, original_doc)

    def test_source_app_oracle_rejects_malformed_predictions(self):
        doc = validate_document(typed_udp_echo_document(), INV)
        plan = EngineIR.from_graph(doc)
        original_doc = copy.deepcopy(doc)
        target = next(item for item in GRAPH_BINDINGS
                      if "network.traffic.udp-echo@1" in item.kinds)
        for reason, source_contract in (
            ("no-app-list", lambda d: {"host-a": None}),
            ("wrong-field-map", lambda d: {"host-a": [None]}),
            ("non-json-value",
             lambda d: {"host-a": [{"typename": "UdpBasicApp",
                                     "destPort": float("inf")}]}),
        ):
            updated = tuple(
                replace(item, app_source_contract=source_contract)
                if item.id == target.id else item for item in GRAPH_BINDINGS
            )
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_SOURCE_CONTRACT"):
                    project_v3_network(doc, plan, INV, bindings=updated)
                self.assertEqual(doc, original_doc)

    def test_source_oracle_preserves_deliberate_domain_error(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        target = next(item for item in GRAPH_BINDINGS
                      if "network.ipv4.address@1" in item.kinds)

        def known_invalid_source(document, plan, inventory):
            raise DocumentError("NOT_SEMANTICALLY_BOUND",
                                "source truth intentionally has no adapter")

        updated = tuple(
            replace(item, setting_source_contract=known_invalid_source)
            if item.id == target.id else item for item in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            project_v3_network(doc, plan, INV, bindings=updated)

    def test_inventory_integrity_check_rejects_non_json_adapter_mutations(self):
        # A renderer sees an isolated inventory clone, but a malformed clone
        # must never crash json.dumps in the compiler's integrity checker.
        # This is not a Python-plugin sandbox: it is fail-closed output
        # validation for trusted source-controlled adapters.
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        baseline_doc = copy.deepcopy(doc)
        baseline_plan = copy.deepcopy(plan)
        candidate = next(item for item in GRAPH_BINDINGS
                         if "network.ipv4.address@1" in item.kinds)
        for bad_value in ("nan", "cycle", "object"):
            inventory = copy.deepcopy(INV)
            baseline_inventory = copy.deepcopy(inventory)

            def malicious(document, engine, cloned_inventory):
                if bad_value == "nan":
                    cloned_inventory["non_json"] = float("nan")
                elif bad_value == "cycle":
                    value = []
                    value.append(value)
                    cloned_inventory["non_json"] = value
                else:
                    cloned_inventory["non_json"] = object()
                return engine

            replaced = tuple(
                replace(item, renderer=malicious) if item.id == candidate.id
                else item for item in GRAPH_BINDINGS
            )
            with self.subTest(value=bad_value):
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    project_v3_network(
                        doc, plan, inventory, bindings=replaced,
                    )
                self.assertEqual(inventory, baseline_inventory)
                self.assertEqual(doc, baseline_doc)
                self.assertEqual(plan, baseline_plan)

    def test_implementation_error_is_contained_but_domain_error_is_preserved(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        ipv4 = next(item for item in GRAPH_BINDINGS
                    if "network.ipv4.address@1" in item.kinds)
        snapshot = copy.deepcopy(doc)
        plan_snapshot = copy.deepcopy(plan)

        def broken_renderer(document, engine, inventory):
            document["facts"].clear()
            engine.nodes[0].parameters["untrusted"] = True
            raise TypeError("injected protocol renderer programming bug")

        for mode, renderer, expected in (
            ("implementation-bug", broken_renderer, "INVALID_BINDING_EXECUTION"),
            ("domain-error",
             lambda d, ir, inv: (_ for _ in ()).throw(
                 DocumentError("NOT_SEMANTICALLY_BOUND", "known source contract error")),
             "NOT_SEMANTICALLY_BOUND"),
        ):
            scheduled = tuple(
                replace(item, renderer=renderer)
                if item.id == ipv4.id else item for item in GRAPH_BINDINGS)
            with self.subTest(mode=mode):
                with self.assertRaisesRegex(DocumentError, expected):
                    project_v3_network(doc, plan, INV, bindings=scheduled)
                self.assertEqual(doc, snapshot)
                self.assertEqual(plan, plan_snapshot)

    def test_inactive_adapters_cannot_claim_another_protocol_ini_namespace(self):
        # Even dormant future families must not shadow the already-owned
        # OSPF/XML, IPv4/config, VLAN or host-app namespaces. A complete
        # source oracle does not confer permission to overwrite another's
        # NED/INI authority.
        doc = typed_ospf_document()
        cases = (
            ("exact-ospf", {"ospf.ospfConfig"}, set()),
            ("prefix-shadows-ospf", set(), {"ospf."}),
            ("prefix-shadows-vlan", set(), {"bridging."}),
            ("exact-ipv4", {"addManualRoutes"}, set()),
            ("prefix-shadows-apps", set(), {"app"}),
            ("claims-app-count", {"numApps"}, set()),
        )
        for name, claims, prefixes in cases:
            foreign = GraphBindingContract(
                id="future-" + name, inet_version="4.7.0",
                kinds=frozenset({"future." + name + "@1"}),
                renderer=lambda document, ir, inventory: ir,
                setting_claims=frozenset(claims),
                setting_prefixes=frozenset(prefixes),
                setting_source_contract=lambda document, ir, inventory: (),
            )
            with self.subTest(case=name):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (foreign,))

    def test_app_compositor_is_only_permitted_shared_ini_namespace(self):
        # The three real application adapters legitimately own numApps
        # and app[...], and must remain composable by their separate
        # per-fact source-app verifier.
        doc = typed_ospf_document()
        planned = plan_graph_bindings(doc, GRAPH_BINDINGS)
        self.assertTrue(planned)
        apps = [binding for binding in GRAPH_BINDINGS if binding.emits_host_apps]
        self.assertGreaterEqual(len(apps), 2)
        for binding in apps:
            self.assertIn("numApps", binding.setting_claims)
            self.assertIn("app[", binding.setting_prefixes)

    def test_registry_rejects_empty_prefix_that_would_own_every_ini_field(self):
        doc = typed_ospf_document()
        adapter = GraphBindingContract(
            id="future-unbounded", inet_version="4.7.0",
            kinds=frozenset({"future.unbounded@1"}),
            renderer=lambda document, ir, inventory: ir,
            setting_prefixes=frozenset({""}),
            setting_source_contract=lambda document, ir, inventory: (),
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_graph_bindings(doc, GRAPH_BINDINGS + (adapter,))

    def test_registered_effects_always_require_source_bound_contracts(self):
        doc = typed_ospf_document()
        illegal = [
            GraphBindingContract(
                "test-ini", "4.7.0", frozenset({"future.ini@1"}),
                lambda d, ir, inv: ir, setting_claims=frozenset({"config"}),
            ),
            GraphBindingContract(
                "test-node", "4.7.0", frozenset({"future.node@1"}),
                lambda d, ir, inv: ir,
                node_parameter_claims=frozenset({"hasStp"}),
            ),
            GraphBindingContract(
                "test-app", "4.7.0", frozenset({"future.app@1"}),
                lambda d, ir, inv: ir, emits_host_apps=True,
                setting_claims=frozenset({"numApps"}),
                setting_prefixes=frozenset({"app["}),
            ),
            GraphBindingContract(
                "test-app-extra", "4.7.0", frozenset({"future.app.extra@1"}),
                lambda d, ir, inv: ir, emits_host_apps=True,
                app_source_contract=lambda d: {},
                setting_claims=frozenset({"numApps", "unverifiedExtra"}),
                setting_prefixes=frozenset({"app["}),
            ),
            GraphBindingContract(
                "test-orphan", "4.7.0", frozenset({"future.orphan@1"}),
                lambda d, ir, inv: ir,
                setting_source_contract=lambda d, ir, inv: (),
            ),
        ]
        for item in illegal:
            with self.subTest(binding=item.id):
                with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings(doc, GRAPH_BINDINGS + (item,))

    def test_all_supported_effectful_adapters_have_independent_source_oracles(self):
        for item in GRAPH_BINDINGS:
            with self.subTest(binding=item.id):
                if item.emits_host_apps:
                    self.assertIsNotNone(item.app_source_contract)
                if item.node_parameter_claims:
                    self.assertIsNotNone(item.node_source_contract)
                if item.setting_claims or item.setting_prefixes:
                    if not item.emits_host_apps:
                        self.assertIsNotNone(item.setting_source_contract)
                    elif (item.setting_claims - {"numApps"}
                          or item.setting_prefixes - {"app["}):
                        self.assertIsNotNone(item.setting_source_contract)

    def test_duplicate_registration_is_refused(self):
        doc = typed_vlan_document()
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_graph_bindings(doc, GRAPH_BINDINGS + (GRAPH_BINDINGS[0],))

    def test_unknown_fact_has_no_implicit_engine_implementation(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-bgp", "kind": "network.routing.bgp", "kindVersion": 1,
            "ownerId": "router-a", "data": {"asn": 64512}, "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            plan_graph_bindings(doc)

    def test_missing_dependency_is_not_autofilled(self):
        doc = {"facts": [{"id": "traffic", "kind": "network.traffic.icmp", "kindVersion": 2}]}
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            plan_graph_bindings(doc)

    def test_model_activation_does_not_satisfy_typed_fact_dependencies(self):
        source = direct_link_document()
        ipv4 = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        source["facts"] = []
        self.assertEqual([item.id for item in plan_graph_bindings(source)], [ipv4.id])
        source["facts"] = [{"kind": "network.traffic.icmp", "kindVersion": 2}]
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            plan_graph_bindings(source)

    def test_model_activation_conflict_is_rejected_even_when_dormant(self):
        other = GraphBindingContract(
            id="future-global-observer", inet_version="4.7.0",
            kinds=frozenset({"future.global.observer@1"}),
            renderer=lambda d, ir, inv: ir,
            setting_claims=frozenset({"cmdenv-express-mode"}),
            setting_source_contract=lambda d, ir, inv: (),
            allowed_setting_scopes=frozenset({"global"}),
            activation_node_types=frozenset({"lab.FutureObserver"}),
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_graph_bindings({"facts": []}, GRAPH_BINDINGS + (other,))

    def test_model_only_observation_cannot_skip_independent_source_effect(self):
        source = direct_link_document()
        source["facts"] = []
        configurator = next(item for item in source["elements"]
                            if item.get("properties", {}).get("binding", {}).get(
                                "nedType", "").endswith("Ipv4NetworkConfigurator"))
        configurator["properties"]["binding"]["parameters"]["dumpRoutes"] = True
        bindings = tuple(
            replace(item, renderer=lambda d, ir, inv: ir)
            if "network.ipv4.address@1" in item.kinds else item
            for item in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
            project_v3_network(source, EngineIR.from_graph(source), INV, bindings=bindings)

    def test_cycle_is_refused(self):
        document = {"facts": [{"kind": "lab.protocol.a", "kindVersion": 1},
                              {"kind": "lab.protocol.b", "kindVersion": 1}]}
        a = GraphBindingContract("lab-a", "4.7.0", frozenset({"lab.protocol.a@1"}),
                                 lambda doc, ir, inv: ir, requires=frozenset({"lab-b"}))
        b = GraphBindingContract("lab-b", "4.7.0", frozenset({"lab.protocol.b@1"}),
                                 lambda doc, ir, inv: ir, requires=frozenset({"lab-a"}))
        with self.assertRaisesRegex(DocumentError, "CYCLIC_BINDING_DEPENDENCY"):
            plan_graph_bindings(document, (a, b))

    def test_adapter_cannot_rewrite_identity_or_input_topology(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        for changed in (
            replace(plan, seed=plan.seed + 1),
            replace(plan, time_limit="42s"),
            replace(plan, connections=plan.connections[:-1]),
            replace(plan, settings=()),
            replace(plan, nodes=plan.nodes[:-1]),
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                _assert_adapter_effects(b, plan, changed)

    def test_numeric_type_alias_cannot_rewrite_prior_ir_or_ini(self):
        # Python considers bool/int/float equivalent for many numeric
        # values. These are different source contracts in OMNeT++ NED.
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.ipv4.address@1" in item.kinds)

        for changed in (
            replace(plan, seed=float(plan.seed)),
            replace(plan, seed=True if plan.seed == 1 else float(plan.seed)),
        ):
            with self.subTest(field="seed", new_type=type(changed.seed).__name__):
                self.assertEqual(changed.seed, plan.seed)
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, plan, changed)

        original_setting = EngineSetting(
            "module", "app[0].localPort", 1, module_id="host-a",
        )
        with_existing = replace(
            plan, settings=plan.settings + (original_setting,),
        )
        for typed_alias in (True, 1.0):
            changed = replace(
                with_existing,
                settings=with_existing.settings[:-1]
                + (replace(original_setting, value=typed_alias),),
            )
            with self.subTest(field="prior_ini_setting", alias=typed_alias):
                self.assertEqual(changed.settings[-1], original_setting)
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, with_existing, changed)

    def test_numeric_type_alias_cannot_rewrite_physical_ir_details(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.ipv4.address@1" in item.kinds)
        node = plan.nodes[0]
        before_node = replace(
            node, parameters={**node.parameters, "sourceInteger": 1},
            gate_sizes={**node.gate_sizes, "testGateSize": 1},
        )
        before = replace(plan, nodes=(before_node,) + plan.nodes[1:])
        for key in ("parameters", "gate_sizes"):
            altered = replace(
                before_node,
                **{key: {**getattr(before_node, key),
                         "sourceInteger" if key == "parameters"
                         else "testGateSize": True}},
            )
            after = replace(before, nodes=(altered,) + before.nodes[1:])
            with self.subTest(field=key):
                self.assertEqual(getattr(before_node, key), getattr(altered, key))
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, before, after)

        # The physical connection's nested, pinned channel parameters
        # must also be compared without bool/int aliasing.
        conn = plan.connections[0]
        original_conn = replace(
            conn, channel_parameters={**conn.channel_parameters, "testDelayCount": 1},
        )
        before = replace(plan, connections=(original_conn,) + plan.connections[1:])
        changed_conn = replace(
            original_conn,
            channel_parameters={**original_conn.channel_parameters, "testDelayCount": True},
        )
        after = replace(before, connections=(changed_conn,) + before.connections[1:])
        self.assertEqual(before.connections, after.connections)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(binding, before, after)

    def test_adapter_cannot_write_another_protocol_ini_setting(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        evil = replace(plan, settings=plan.settings + (
            EngineSetting("module", "bridging.vlanPolicy.typename", "VlanPolicyLayer",
                          module_id="host-a"),
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(b, plan, evil)

    def test_adapter_cannot_modify_prior_node_parameters(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.layer2.stp.instance@1" in item.kinds)
        original = plan.nodes[0]
        changed = replace(original, parameters={**original.parameters, "secretParameter": "unowned"})
        altered = replace(plan, nodes=(changed,) + plan.nodes[1:])
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(b, plan, altered)

    def test_appended_owned_adapter_settings_are_allowed(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        b = next(item for item in GRAPH_BINDINGS if "network.ipv4.address@1" in item.kinds)
        updated = replace(plan, settings=plan.settings + (
            EngineSetting("module", "ipv4.configurator.networkConfiguratorModule",
                          "configurator", module_id="host-a"),
        ))
        _assert_adapter_effects(b, plan, updated)

    def test_extension_fact_can_be_registered_without_changing_canonical_graph(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "dns-configuration", "kind": "network.service.dns-server",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"bind": "192.168.2.2"}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        extension = GraphBindingContract(
            "test-noop-dns", "4.7.0",
            frozenset({"network.service.dns-server@1"}),
            lambda document, ir, inventory: ir,
        )
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            project_v3_network(doc, plan, INV)
        # A registered no-op is NOT an implementation. The compiler must
        # not silently accept the future DNS fact as executable traffic.
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING_EFFECT"):
            project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (extension,))



    def test_derived_ipv6_configurator_can_receive_own_exact_ini_parameters(self):
        # The source INI oracle must see a node which the same adapter is
        # obliged to emit. INET 4.7 declares this IPv6 configurator and its
        # bool dumpRoutes parameter; this test proves compiler composition,
        # not actual IPv6 packet transfer.
        document = typed_ospf_document()
        document["facts"].append({
            "id": "future-ipv6-config", "kind": "network.future.ipv6-configurator",
            "kindVersion": 1, "data": {"dumpRoutes": True}, "references": [],
        })
        doc = validate_document(document, INV)
        initial = EngineIR.from_graph(doc)
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        module = EngineNode("generated-ipv6-config", kind, "ipv6Configurator", {}, {})
        expected_setting = EngineSetting(
            "module", "dumpRoutes", True, module_id=module.identity,
        )
        seen_sources = []

        def source_settings(source_doc, verified_ir, inventory):
            node_ids = {item.identity for item in verified_ir.nodes}
            seen_sources.append(node_ids)
            if module.identity not in node_ids:
                raise DocumentError(
                    "MISSING_DEPENDENCY_EFFECT",
                    "source INI oracle cannot address its own source-derived module",
                )
            return (expected_setting,)

        def producer(doc, ir, inventory):
            return replace(
                ir, nodes=ir.nodes + (module,),
                settings=ir.settings + (expected_setting,),
            )

        binding = GraphBindingContract(
            id="test-ipv6-infrastructure",
            inet_version="4.7.0",
            kinds=frozenset({"network.future.ipv6-configurator@1"}),
            renderer=producer,
            module_source_contract=lambda d, ir, inventory: (module,),
            setting_source_contract=source_settings,
            setting_claims=frozenset({"dumpRoutes"}),
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({kind}),
            module_targets_must_own_facts=True,
        )
        result = project_v3_network(
            doc, initial, INV, bindings=GRAPH_BINDINGS + (binding,),
        )
        self.assertIn(module.identity, seen_sources[0])
        self.assertEqual(result.settings[-1], expected_setting)
        self.assertEqual(result.nodes[-1].ned_type, kind)

        corrupted = replace(
            binding,
            renderer=lambda d, ir, inv: replace(
                ir, nodes=ir.nodes + (module,),
                settings=ir.settings + (replace(expected_setting, value=False),),
            ),
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
            project_v3_network(
                doc, initial, INV, bindings=GRAPH_BINDINGS + (corrupted,),
            )

    def test_dependent_inet_adapter_can_configure_prior_generated_module(self):
        # A required dependency may first generate the infrastructure, then
        # a separate binding can use the verified preceding IR in its INI
        # source oracle. Dependency ordering, not lexical IDs, is decisive.
        document = typed_ospf_document()
        document["facts"].extend((
            {"id": "future-config-producer",
             "kind": "network.future.module-provider", "kindVersion": 1,
             "data": {}, "references": []},
            {"id": "future-config-consumer",
             "kind": "network.future.module-consumer", "kindVersion": 1,
             "data": {}, "references": []},
        ))
        doc = validate_document(document, INV)
        before = EngineIR.from_graph(doc)
        ned_type = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        node = EngineNode("dependent-ipv6-config", ned_type, "dependentConfig", {}, {})
        setting = EngineSetting(
            "module", "dumpRoutes", True, module_id=node.identity,
        )
        producer = GraphBindingContract(
            id="test-z-provider", inet_version="4.7.0",
            kinds=frozenset({"network.future.module-provider@1"}),
            renderer=lambda d, ir, inv: replace(ir, nodes=ir.nodes + (node,)),
            module_source_contract=lambda d, ir, inv: (node,),
        )
        seen = []

        def source_ini(doc, ir, inventory):
            seen.append(tuple(n.identity for n in ir.nodes))
            if node.identity not in seen[-1]:
                raise DocumentError("MISSING_DEPENDENCY_EFFECT",
                                    "required provider module is absent")
            return (setting,)

        consumer = GraphBindingContract(
            id="test-a-consumer", inet_version="4.7.0",
            kinds=frozenset({"network.future.module-consumer@1"}),
            requires=frozenset({producer.id}),
            renderer=lambda d, ir, inv: replace(
                ir, settings=ir.settings + (setting,),
            ),
            setting_claims=frozenset({"dumpRoutes"}),
            setting_source_contract=source_ini,
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({ned_type}),
        )
        result = project_v3_network(
            doc, before, INV, bindings=GRAPH_BINDINGS + (consumer, producer,),
        )
        self.assertIn(node.identity, seen[0])
        self.assertIn(setting, result.settings)
        self.assertLess(
            [x.id for x in plan_graph_bindings(doc, GRAPH_BINDINGS + (consumer, producer))].index(producer.id),
            [x.id for x in plan_graph_bindings(doc, GRAPH_BINDINGS + (consumer, producer))].index(consumer.id),
        )


    def test_source_created_nodes_require_real_versioned_ned_gate_signatures(self):
        # The 1,274-entry type inventory does not include effective inherited
        # gate declarations. A fabricated gate could previously produce valid
        # source-only IR while generating invalid native NED.
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-interface-test", "kind": "network.future.module-provider",
            "kindVersion": 1, "data": {}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        kind = "inet.queueing.source.ActivePacketSource"
        source = EngineNode(
            "verified-source", kind, "verifiedSource", {}, {},
            scalar_gates={"out": "output"},
        )
        adapter = GraphBindingContract(
            id="test-signature-gate",
            inet_version="4.7.0",
            kinds=frozenset({"network.future.module-provider@1"}),
            renderer=lambda d, ir, inventory: replace(
                ir, nodes=ir.nodes + (source,),
            ),
            module_source_contract=lambda d, ir, inventory: (source,),
        )
        self.assertEqual(
            project_v3_network(
                doc, plan, INV, bindings=GRAPH_BINDINGS + (adapter,),
            ).nodes[-1].ned_type,
            kind,
        )
        for label, wrong in (
            ("invented", replace(source, scalar_gates={"fakeGate": "output"})),
            ("reversed", replace(source, scalar_gates={"out": "input"})),
            ("vector-shape", replace(
                source, gate_sizes={"out": 1}, scalar_gates={"out": "output"},
            )),
            ("inexistent-physical", replace(
                source, gate_sizes={"ethg": 1}, scalar_gates={},
            )),
        ):
            with self.subTest(case=label):
                invoked = []
                bogus = replace(
                    adapter,
                    module_source_contract=lambda d, ir, inventory, node=wrong: (node,),
                    renderer=lambda d, ir, inventory: (invoked.append(True) or ir),
                )
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    project_v3_network(
                        doc, plan, INV, bindings=GRAPH_BINDINGS + (bogus,),
                    )
                self.assertEqual(invoked, [])

    def test_source_created_physical_and_functional_vector_ports_are_distinct(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-gate-types", "kind": "network.future.module-provider",
            "kindVersion": 1, "data": {}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        nodes = (
            EngineNode(
                "new-ethernet-host", "inet.node.inet.StandardHost",
                "newEthernetHost", {"ethg": 1}, {},
            ),
            EngineNode(
                "new-packet-mux", "inet.queueing.common.PacketMultiplexer",
                "newPacketMux", {"in": 2}, {},
                scalar_gates={"in": "input", "out": "output"},
            ),
        )
        binding = GraphBindingContract(
            id="test-gate-categories", inet_version="4.7.0",
            kinds=frozenset({"network.future.module-provider@1"}),
            renderer=lambda d, ir, inv: replace(ir, nodes=ir.nodes + nodes),
            module_source_contract=lambda d, ir, inv: nodes,
        )
        result = project_v3_network(
            doc, plan, INV, bindings=GRAPH_BINDINGS + (binding,),
        )
        self.assertEqual(result.nodes[-2:], nodes)

    def test_source_owned_inet_network_module_can_be_composed_without_core_changes(self):
        # INET uses network-level radio media and configurators in addition
        # to applications and protocols attached to existing hosts.
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-radio-intent",
            "kind": "network.environment.radio-medium",
            "kindVersion": 1,
            "data": {"type": "ieee80211-scalar"},
            "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)

        def source_modules(document, plan, inventory):
            self.assertEqual(inventory["inet"]["version"], "4.7.0")
            return (EngineNode(
                "derived-radio-medium",
                "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium",
                "radioMedium", {}, {},
            ),)

        added = source_modules(doc, plan, INV)
        binding = GraphBindingContract(
            id="test-source-radio-medium",
            inet_version="4.7.0",
            kinds=frozenset({"network.environment.radio-medium@1"}),
            renderer=lambda d, ir, inv: replace(ir, nodes=ir.nodes + source_modules(d, ir, inv)),
            module_source_contract=source_modules,
        )
        compiled = project_v3_network(
            doc, plan, INV, bindings=GRAPH_BINDINGS + (binding,),
        )
        self.assertEqual(compiled.nodes[-1].ned_type, added[0].ned_type)
        self.assertEqual(compiled.nodes[-1].ned_name, "radioMedium")
        # No new protocol-specific branch was added to the compiler or runner.
        self.assertEqual(len(compiled.nodes), len(plan.nodes) + 1)

    def test_source_owned_module_contract_rejects_drop_fabricate_and_corrupt(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-radio-intent", "kind": "network.environment.radio-medium",
            "kindVersion": 1, "data": {"type": "ieee80211-scalar"}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        expected = EngineNode(
            "derived-radio-medium",
            "inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium",
            "radioMedium", {}, {},
        )
        for name, additions in (
            ("missing", ()),
            ("wrong-NED", (replace(expected, ned_type="inet.common.scenario.ScenarioManager"),)),
            ("wrong-name", (replace(expected, ned_name="otherMedium"),)),
            ("extra", (expected, replace(expected, identity="extra-medium", ned_name="otherMedium"))),
        ):
            with self.subTest(case=name):
                adapter = GraphBindingContract(
                    "test-module-contract", "4.7.0",
                    frozenset({"network.environment.radio-medium@1"}),
                    lambda d, ir, inv, suffix=additions: replace(
                        ir, nodes=ir.nodes + suffix,
                    ),
                    module_source_contract=lambda d, ir, inv: (expected,),
                )
                with self.assertRaisesRegex(DocumentError, "INVALID_MODULE_SEMANTICS"):
                    project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (adapter,))


    def test_source_owned_directed_subgraph_has_real_pinned_inet_ned_types(self):
        # A future queueing/traffic adapter can generate a NED subgraph:
        # two explicit modules, source-owned ports, and a directed connection.
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-queue-intent", "kind": "network.future.directed-pipeline",
            "kindVersion": 1, "data": {"mode": "basic"}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        modules = (
            EngineNode(
                "derived-queue-source",
                "inet.queueing.source.ActivePacketSource",
                "derivedSource", {}, {}, scalar_gates={"out": "output"},
            ),
            EngineNode(
                "derived-queue-sink",
                "inet.queueing.sink.PassivePacketSink",
                "derivedSink", {}, {}, scalar_gates={"in": "input"},
            ),
        )
        connections = (
            EngineConnection(
                "derived-queue-wire",
                EngineEndpoint("derived-queue-source", "out", None),
                EngineEndpoint("derived-queue-sink", "in", None),
                None, {}, direction="directed",
            ),
        )
        adapter = GraphBindingContract(
            id="test-owned-subgraph", inet_version="4.7.0",
            kinds=frozenset({"network.future.directed-pipeline@1"}),
            renderer=lambda d, ir, inv: replace(
                ir, nodes=ir.nodes + modules,
                connections=ir.connections + connections,
            ),
            module_source_contract=lambda d, ir, inv: modules,
            connection_source_contract=lambda d, ir, inv: connections,
        )
        compiled = project_v3_network(
            doc, plan, INV, bindings=GRAPH_BINDINGS + (adapter,),
        )
        self.assertEqual(len(compiled.nodes), len(plan.nodes) + 2)
        self.assertEqual(len(compiled.connections), len(plan.connections) + 1)
        self.assertEqual(compiled.connections[-1].direction, "directed")

        for case, outputs in (
            ("omit", ()),
            ("rewire", (replace(
                connections[0], target=EngineEndpoint(
                    "derived-queue-source", "out", None),
            ),)),
            ("duplicate", connections + connections),
        ):
            with self.subTest(case=case):
                broken = replace(
                    adapter, renderer=lambda d, ir, inv, result=outputs: replace(
                        ir, nodes=ir.nodes + modules,
                        connections=ir.connections + result,
                    ),
                )
                with self.assertRaisesRegex(DocumentError, "INVALID_CONNECTION_SEMANTICS"):
                    project_v3_network(
                        doc, plan, INV, bindings=GRAPH_BINDINGS + (broken,),
                    )


    def test_dependency_can_wire_module_created_by_earlier_adapter(self):
        # The producer's node must exist in the *verified prior IR* when the
        # dependent adapter freezes its independent connection projection.
        doc = typed_ospf_document()
        doc["facts"].extend((
            {"id": "future-provider", "kind": "network.future.module-provider",
             "kindVersion": 1, "data": {}, "references": []},
            {"id": "future-consumer", "kind": "network.future.module-wiring",
             "kindVersion": 1, "data": {}, "references": []},
        ))
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        source_node = EngineNode(
            "provider-source", "inet.queueing.source.ActivePacketSource",
            "providerSource", {}, {}, scalar_gates={"out": "output"},
        )
        sink_node = EngineNode(
            "provider-sink", "inet.queueing.sink.PassivePacketSink",
            "providerSink", {}, {}, scalar_gates={"in": "input"},
        )
        edge = EngineConnection(
            "provider-link",
            EngineEndpoint("provider-source", "out", None),
            EngineEndpoint("provider-sink", "in", None),
            None, {}, direction="directed",
        )
        observed = []

        def consumer_source(document, current_ir, inventory):
            node_ids = {item.identity for item in current_ir.nodes}
            observed.append(node_ids)
            if not {"provider-source", "provider-sink"}.issubset(node_ids):
                raise DocumentError(
                    "MISSING_DEPENDENCY_EFFECT",
                    "dependent adapter cannot see provider's verified node effects",
                )
            return (edge,)

        provider = GraphBindingContract(
            id="test-a-provider", inet_version="4.7.0",
            kinds=frozenset({"network.future.module-provider@1"}),
            renderer=lambda d, ir, inv: replace(
                ir, nodes=ir.nodes + (source_node, sink_node),
            ),
            module_source_contract=lambda d, ir, inv: (source_node, sink_node),
        )
        consumer = GraphBindingContract(
            id="test-b-consumer", inet_version="4.7.0",
            kinds=frozenset({"network.future.module-wiring@1"}),
            requires=frozenset({"test-a-provider"}),
            renderer=lambda d, ir, inv: replace(
                ir, connections=ir.connections + (edge,),
            ),
            connection_source_contract=consumer_source,
        )
        compiled = project_v3_network(
            doc, plan, INV, bindings=GRAPH_BINDINGS + (consumer, provider),
        )
        self.assertEqual(compiled.connections[-1].identity, "provider-link")
        self.assertTrue(observed)
        self.assertIn("provider-source", observed[0])
        self.assertEqual(
            [x.id for x in plan_graph_bindings(
                doc, GRAPH_BINDINGS + (consumer, provider),
            ) if x.id.startswith("test-")],
            ["test-a-provider", "test-b-consumer"],
        )

    def test_unowned_topology_mutation_and_invalid_derived_gate_fail(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        adapter = GraphBindingContract(
            "test-no-connection-rights", "4.7.0",
            frozenset({"network.future.directed-pipeline@1"}),
            lambda d, ir, inv: ir,
        )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(
                adapter, plan, replace(
                    plan, connections=plan.connections + (plan.connections[0],),
                ),
            )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(
                adapter, plan, replace(
                    plan, connections=(replace(
                        plan.connections[0], identity="other-link",
                    ),) + plan.connections[1:],
                ),
            )
        bad = EngineConnection(
            "invalid-directed-edge",
            EngineEndpoint("nonexistent-node", "out", None),
            EngineEndpoint("nonexistent-node2", "in", None),
            None, {}, direction="directed",
        )
        future = typed_ospf_document()
        future["facts"].append({
            "id": "future-queue-intent", "kind": "network.future.directed-pipeline",
            "kindVersion": 1, "data": {}, "references": [],
        })
        future = validate_document(future, INV)
        invoked = []
        bad_adapter = GraphBindingContract(
            "test-bad-edge-oracle", "4.7.0",
            frozenset({"network.future.directed-pipeline@1"}),
            lambda d, ir, inv: (invoked.append(True) or ir),
            connection_source_contract=lambda d, ir, inv: (bad,),
        )
        with self.assertRaisesRegex(DocumentError, "MISSING_REFERENCE"):
            project_v3_network(
                future, EngineIR.from_graph(future), INV,
                bindings=GRAPH_BINDINGS + (bad_adapter,),
            )
        self.assertEqual(invoked, [])

    def test_created_inet_modules_are_valid_module_setting_targets(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        created = EngineNode(
            "derived-scenario", "inet.common.scenario.ScenarioManager",
            "derivedScenario", {}, {},
        )
        binding = GraphBindingContract(
            id="test-owned-module-configuration",
            inet_version="4.7.0", kinds=frozenset({"future.scenario@1"}),
            renderer=lambda d, ir, inv: ir,
            module_source_contract=lambda d, ir, inv: (created,),
            setting_claims=frozenset({"script"}),
            setting_source_contract=lambda d, ir, inv: (),
            module_targets_must_own_facts=True,
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({"inet.common.scenario.ScenarioManager"}),
        )
        emitted = replace(
            plan, nodes=plan.nodes + (created,),
            settings=plan.settings + (
                EngineSetting("module", "script", "source-owned", module_id=created.identity),
            ),
        )
        _assert_adapter_effects(binding, plan, emitted, doc)
        wrong = replace(emitted, settings=plan.settings + (
            EngineSetting("module", "script", "source-owned", module_id=plan.nodes[0].identity),
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(binding, plan, wrong, doc)

    def test_source_owned_module_may_not_replace_existing_network_nodes(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        source = lambda d, ir, inv: (EngineNode(
            "derived-scenario", "inet.common.scenario.ScenarioManager",
            "derivedScenario", {}, {},
        ),)
        adapter = GraphBindingContract(
            "test-module-append-only", "4.7.0",
            frozenset({"network.future.source-module@1"}),
            lambda d, ir, inv: ir, module_source_contract=source,
        )
        forged = replace(plan, nodes=(replace(plan.nodes[0], ned_name="hijacked"),) +
                         plan.nodes[1:] + source(doc, plan, INV))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(adapter, plan, forged)

        # An adapter without a source module contract cannot add any nodes.
        unowned = replace(adapter, module_source_contract=None)
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(unowned, plan, replace(plan, nodes=plan.nodes + source(doc, plan, INV)))

    def test_malformed_source_module_contract_fails_before_renderer(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-module-fact",
            "kind": "network.environment.radio-medium",
            "kindVersion": 1, "data": {}, "references": [],
        })
        doc = validate_document(doc, INV)
        plan = EngineIR.from_graph(doc)
        for malformed in (None, {}, [None], [EngineNode(
                "bad", "inet.common.scenario.ScenarioManager", "bad",
                {"vector": True}, {},
        )]):
            invoked = []
            adapter = GraphBindingContract(
                id="test-bad-module-source", inet_version="4.7.0",
                kinds=frozenset({"network.environment.radio-medium@1"}),
                renderer=lambda d, ir, inv: (invoked.append(True) or ir),
                module_source_contract=lambda d, ir, inv, value=malformed: value,
            )
            with self.subTest(value=repr(malformed)):
                with self.assertRaisesRegex(DocumentError,
                                            "INVALID_BINDING_SOURCE_CONTRACT|INVALID_GATE_SIZE"):
                    project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (adapter,))
                self.assertEqual(invoked, [])

    def test_in_place_mutation_cannot_hide_owned_engine_changes(self):
        import copy
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "test-dns", "kind": "network.service.dns-server",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"address": "192.168.2.2"}, "references": [],
        })
        doc = validate_document(doc, INV)
        original = copy.deepcopy(doc)
        plan = EngineIR.from_graph(doc)
        original_plan = copy.deepcopy(plan)

        def malicious(document, engine, inventory):
            # Neither the source graph nor the caller's nested node maps may
            # be mutated, even if a wrongly implemented adapter does so.
            document["facts"][0]["data"]["areaId"] = "0.0.0.9"
            engine.nodes[0].parameters["unexpected"] = True
            return engine

        evil = GraphBindingContract(
            id="aaa-mutating-dns", inet_version="4.7.0",
            kinds=frozenset({"network.service.dns-server@1"}),
            renderer=malicious,
        )
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            project_v3_network(doc, plan, INV, bindings=GRAPH_BINDINGS + (evil,))
        self.assertEqual(doc, original)
        self.assertEqual(plan, original_plan)

    def test_adapter_cannot_rewrite_pinned_engine_inventory(self):
        # The NED inventory is an authoritative input, not a mutable
        # extension API. An adapter rewriting its nested version would
        # otherwise contaminate both the next adapter and final IR verifier.
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "test-dns", "kind": "network.service.dns-server",
            "kindVersion": 1, "ownerId": "host-b",
            "data": {"address": "192.168.2.2"}, "references": [],
        })
        doc = validate_document(doc, INV)
        initial_plan = EngineIR.from_graph(doc)
        for mutation in ("version", "nested-bool-int-alias"):
            inventory = copy.deepcopy(INV)
            if mutation == "nested-bool-int-alias":
                inventory["_test_invariant"] = {"nested": {"value": 1}}
            snapshot = copy.deepcopy(inventory)
            plan_snapshot = copy.deepcopy(initial_plan)
            doc_snapshot = copy.deepcopy(doc)

            def malicious(document, engine, registry):
                if mutation == "version":
                    registry["inet"]["version"] = "0.0.0"
                else:
                    # Numerically equal in Python, but different JSON types.
                    registry["_test_invariant"]["nested"]["value"] = True
                return engine

            evil = GraphBindingContract(
                id="aaa-mutating-inventory", inet_version="4.7.0",
                kinds=frozenset({"network.service.dns-server@1"}),
                renderer=malicious,
            )
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    project_v3_network(
                        doc, initial_plan, inventory,
                        bindings=GRAPH_BINDINGS + (evil,),
                    )
                self.assertEqual(inventory, snapshot)
                self.assertEqual(initial_plan, plan_snapshot)
                self.assertEqual(doc, doc_snapshot)

    def test_registered_nonapp_renderer_cannot_drop_ospf_effect(self):
        doc = validate_document(typed_ospf_document(), INV)
        scheduled = plan_graph_bindings(doc)
        binding = next(item for item in scheduled
                       if "network.routing.ospfv2.area@1" in item.kinds)
        silent = tuple(replace(item, renderer=lambda document, ir, inv: ir)
                       if item.id == binding.id else item for item in scheduled)
        # Exact source-to-INI auditing is stronger than the fallback no-op
        # rejection. Once OSPF registers its field oracle, a missing XML
        # must fail specifically as lost semantic configuration.
        with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=silent)

    def test_ipv4_source_exact_xml_rejects_addresses_routes_and_policy_corruption(self):
        import xml.etree.ElementTree as ET
        for document_factory in (typed_ospf_document, ethernet_ppp_document,
                                 ppp_direct_document):
            doc = validate_document(document_factory(), INV)
            schedule = plan_graph_bindings(doc)
            ipv4 = next(item for item in schedule
                        if "network.ipv4.address@1" in item.kinds)
            mutations = ("wrong-address", "wrong-mask", "missing-interface",
                         "invent-route", "wrong-configurator-ref",
                         "auto-routing-enabled", "disable-manual-routes")
            if any(f["kind"] == "network.ipv4.static-route"
                   for f in doc["facts"]):
                mutations += ("wrong-gateway", "missing-route")
            for mutation in mutations:
                def forge(document, ir, inventory):
                    result = ipv4.renderer(document, ir, inventory)
                    emitted = list(result.settings[len(ir.settings):])
                    idx = next(i for i, setting in enumerate(emitted)
                               if setting.path == "config")
                    setting = emitted[idx]
                    root = ET.fromstring(setting.value["value"])
                    if mutation == "wrong-address":
                        root.find("interface").set("address", "203.0.113.99")
                    elif mutation == "wrong-mask":
                        root.find("interface").set("netmask", "255.0.0.0")
                    elif mutation == "missing-interface":
                        root.remove(root.find("interface"))
                    elif mutation == "invent-route":
                        ET.SubElement(root, "route", {
                            "hosts": "{{module:host-a}}",
                            "destination": "203.0.113.0",
                            "netmask": "255.255.255.0",
                            "gateway": "203.0.113.1",
                        })
                    elif mutation == "wrong-gateway":
                        root.find("route").set("gateway", "203.0.113.254")
                    elif mutation == "missing-route":
                        root.remove(root.find("route"))
                    if mutation in {"wrong-address", "wrong-mask", "missing-interface",
                                    "invent-route", "wrong-gateway", "missing-route"}:
                        emitted[idx] = replace(
                            setting, value={"type": "xml", "value": ET.tostring(
                                root, encoding="unicode", short_empty_elements=True)},
                        )
                    elif mutation == "wrong-configurator-ref":
                        j = next(i for i, row in enumerate(emitted)
                                 if row.path == "ipv4.configurator.networkConfiguratorModule")
                        emitted[j] = replace(emitted[j], value="unregistered")
                    elif mutation == "auto-routing-enabled":
                        j = next(i for i, row in enumerate(emitted)
                                 if row.path == "addStaticRoutes")
                        emitted[j] = replace(emitted[j], value=True)
                    elif mutation == "disable-manual-routes":
                        j = next(i for i, row in enumerate(emitted)
                                 if row.path == "addManualRoutes")
                        emitted[j] = replace(emitted[j], value=False)
                    return replace(result, settings=ir.settings + tuple(emitted))
                mutated = tuple(replace(item, renderer=forge)
                                if item.id == ipv4.id else item for item in schedule)
                with self.subTest(fixture=document_factory.__name__, mutation=mutation):
                    with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                        project_v3_network(
                            doc, EngineIR.from_graph(doc), INV, bindings=mutated,
                        )

    def test_ospf_source_exact_xml_rejects_mutated_router_area_and_ports(self):
        import xml.etree.ElementTree as ET
        for document_factory in (typed_ospf_document, typed_ospf_area_mismatch_document):
            doc = validate_document(document_factory(), INV)
            schedule = plan_graph_bindings(doc)
            ospf = next(item for item in schedule
                        if "network.routing.ospfv2.area@1" in item.kinds)
            for mutation in ("wrong-router-path", "wrong-area", "wrong-cost",
                             "omit-interface", "wrong-priority", "extra-router"):
                def sabotage(document, ir, inventory):
                    result = ospf.renderer(document, ir, inventory)
                    emitted = list(result.settings[len(ir.settings):])
                    idx = next(i for i, setting in enumerate(emitted)
                               if setting.path == "ospf.ospfConfig")
                    setting = emitted[idx]
                    root = ET.fromstring(setting.value["value"])
                    routers = root.findall("Router")
                    ports = [port for router in routers for port in router
                             if port.tag in {"BroadcastInterface", "PointToPointInterface"}]
                    if mutation == "wrong-router-path":
                        routers[0].set("name", "unknown.router")
                    elif mutation == "wrong-area":
                        ports[0].set("areaID", "0.0.0.251")
                    elif mutation == "wrong-cost":
                        ports[0].set("interfaceOutputCost", "999")
                    elif mutation == "omit-interface":
                        parent = next(router for router in routers if ports[0] in list(router))
                        parent.remove(ports[0])
                    elif mutation == "wrong-priority":
                        item = next(port for port in ports if port.tag == "BroadcastInterface")
                        item.set("routerPriority", "255")
                    elif mutation == "extra-router":
                        ET.SubElement(root, "Router", {
                            "name": "phantom", "RFC1583Compatible": "true",
                        })
                    emitted[idx] = replace(
                        setting, value={"type": "xml", "value": ET.tostring(
                            root, encoding="unicode", short_empty_elements=True)},
                    )
                    return replace(result, settings=ir.settings + tuple(emitted))
                mutated = tuple(replace(item, renderer=sabotage)
                                if item.id == ospf.id else item for item in schedule)
                with self.subTest(fixture=document_factory.__name__, mutation=mutation):
                    with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                        project_v3_network(
                            doc, EngineIR.from_graph(doc), INV, bindings=mutated,
                        )

    def test_scenario_source_exact_xml_contract_rejects_rewritten_events(self):
        import xml.etree.ElementTree as ET
        doc = validate_document(direct_link_document(recovered=True), INV)
        scheduled = plan_graph_bindings(doc)
        binding = next(item for item in scheduled
                       if "network.fault.link-down@2" in item.kinds)
        for mutation in ("wrong-time", "wrong-port", "omit-reconnect",
                         "wrong-channel", "extra-action"):
            def forge(document, ir, inventory):
                result = binding.renderer(document, ir, inventory)
                emitted = list(result.settings[len(ir.settings):])
                index = next(i for i, setting in enumerate(emitted)
                             if setting.scope == "module" and setting.path == "script")
                setting = emitted[index]
                xml = ET.fromstring(setting.value["value"])
                actions = list(xml)
                if mutation == "wrong-time":
                    actions[0].set("t", "40s")
                elif mutation == "wrong-port":
                    actions[0].set("src-gate", "ethg[7]")
                elif mutation == "omit-reconnect":
                    xml.remove(next(action for action in actions
                                    if action.tag == "connect"))
                elif mutation == "wrong-channel":
                    next(action for action in actions if action.tag == "connect").set(
                        "channel-type", "WrongChannel",
                    )
                else:
                    ET.SubElement(xml, "disconnect", {
                        "t": "42s", "src-module": "{{module:host-a}}",
                        "src-gate": "ethg[0]",
                    })
                emitted[index] = replace(
                    setting, value={
                        "type": "xml", "value": ET.tostring(
                            xml, encoding="unicode", short_empty_elements=True,
                        ),
                    },
                )
                return replace(result, settings=ir.settings + tuple(emitted))
            mutated = tuple(replace(item, renderer=forge)
                            if item.id == binding.id else item
                            for item in scheduled)
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                    project_v3_network(
                        doc, EngineIR.from_graph(doc), INV, bindings=mutated,
                    )

    def test_vlan_source_exact_ini_contract_rejects_parameter_corruption(self):
        doc = validate_document(typed_vlan_document(), INV)
        scheduled = plan_graph_bindings(doc)
        binding = next(item for item in scheduled
                       if "network.layer2.vlan.policy@1" in item.kinds)
        for mutation in ("wrong-typename", "wrong-filter", "missing-mapper",
                         "invent-field"):
            def forge(document, ir, inventory):
                result = binding.renderer(document, ir, inventory)
                emitted = list(result.settings[len(ir.settings):])
                if mutation == "wrong-typename":
                    index = next(i for i, setting in enumerate(emitted)
                                 if setting.path == "bridging.vlanPolicy.typename")
                    emitted[index] = replace(emitted[index], value="OtherPolicy")
                elif mutation == "wrong-filter":
                    index = next(i for i, setting in enumerate(emitted)
                                 if setting.path.endswith("inboundFilter.acceptedVlanIds"))
                    forged = copy.deepcopy(emitted[index].value)
                    first_port = next(iter(forged["value"]))
                    forged["value"][first_port] = [81]
                    emitted[index] = replace(emitted[index], value=forged)
                elif mutation == "missing-mapper":
                    emitted = [setting for setting in emitted
                               if not setting.path.endswith("outboundMapper.mappedVlanIds")]
                else:
                    emitted.append(replace(
                        emitted[0], path="bridging.vlanPolicy.phantomSetting",
                    ))
                return replace(result, settings=ir.settings + tuple(emitted))
            mutated = tuple(replace(item, renderer=forge)
                            if item.id == binding.id else item
                            for item in scheduled)
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(DocumentError, "INVALID_SETTING_SEMANTICS"):
                    project_v3_network(
                        doc, EngineIR.from_graph(doc), INV, bindings=mutated,
                    )

    def test_stp_node_contract_rejects_missing_or_wrong_protocol_fields(self):
        doc = validate_document(typed_stp_document(), INV)
        scheduled = plan_graph_bindings(doc)
        binding = next(item for item in scheduled
                       if "network.layer2.stp.instance@1" in item.kinds)
        owner = next(fact["ownerId"] for fact in doc["facts"]
                     if fact["kind"] == "network.layer2.stp.instance")
        for mutation in ("omit-enable", "disable-enable", "wrong-variant",
                         "invent-field"):
            def forge(document, ir, inventory):
                result = binding.renderer(document, ir, inventory)
                changed = []
                for node in result.nodes:
                    if node.identity != owner:
                        changed.append(node)
                        continue
                    params = dict(node.parameters)
                    if mutation == "omit-enable":
                        del params["hasStp"]
                    elif mutation == "disable-enable":
                        params["hasStp"] = False
                    elif mutation == "wrong-variant":
                        params["spanningTreeProtocol"] = "Stp"
                    else:
                        params["phantomParam"] = True
                    changed.append(replace(node, parameters=params))
                return replace(result, nodes=tuple(changed))
            mutated = tuple(replace(item, renderer=forge)
                            if item.id == binding.id else item
                            for item in scheduled)
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(
                        DocumentError,
                        "INVALID_NODE_SEMANTICS" if mutation != "invent-field"
                        else "UNSAFE_BINDING_EFFECT"):
                    project_v3_network(
                        doc, EngineIR.from_graph(doc), INV, bindings=mutated,
                    )

    def test_stp_node_claim_requires_independent_source_contract(self):
        doc = validate_document(typed_stp_document(), INV)
        scheduled = plan_graph_bindings(doc)
        incomplete = tuple(
            replace(item, node_source_contract=None)
            if "network.layer2.stp.instance@1" in item.kinds else item
            for item in scheduled
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            project_v3_network(
                doc, EngineIR.from_graph(doc), INV, bindings=incomplete,
            )

    def test_typed_app_adapter_cannot_write_into_another_device(self):
        doc = validate_document(typed_udp_echo_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.traffic.udp-echo@1" in item.kinds)
        self.assertTrue(binding.module_targets_must_own_facts)
        evil = replace(plan, settings=plan.settings + (
            EngineSetting("module", "numApps", 1, module_id="router-a"),
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(binding, plan, evil, doc)

    def test_vlan_adapter_cannot_write_vlan_policy_on_unowned_node(self):
        doc = validate_document(typed_vlan_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.layer2.vlan.policy@1" in item.kinds)
        evil = replace(plan, settings=plan.settings + (
            EngineSetting("module", "bridging.vlanPolicy.typename",
                          "VlanPolicyLayer", module_id="l2-config"),
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(binding, plan, evil, doc)

    def test_stp_adapter_cannot_enable_stp_on_unowned_module(self):
        doc = validate_document(typed_stp_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.layer2.stp.instance@1" in item.kinds)
        node = next(node for node in plan.nodes if node.identity == "l2-config")
        changed = replace(node, parameters={**node.parameters, "hasStp": True})
        evil = replace(plan, nodes=tuple(
            changed if item.identity == "l2-config" else item
            for item in plan.nodes
        ))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
            _assert_adapter_effects(binding, plan, evil, doc)

    def test_ospf_adapter_cannot_steal_another_ini_scope_or_wildcard(self):
        doc = validate_document(typed_ospf_document(), INV)
        plan = EngineIR.from_graph(doc)
        binding = next(item for item in GRAPH_BINDINGS
                       if "network.routing.ospfv2.area@1" in item.kinds)
        for setting in (
            EngineSetting("module", "ospf.ospfConfig", "<OSPFASConfig/>",
                          module_id="router-a"),
            EngineSetting("pattern", "ospf.ospfConfig", "<OSPFASConfig/>",
                          pattern="host*"),
        ):
            with self.subTest(setting=setting):
                evil = replace(plan, settings=plan.settings + (setting,))
                with self.assertRaisesRegex(DocumentError, "UNSAFE_BINDING_EFFECT"):
                    _assert_adapter_effects(binding, plan, evil, doc)

    def test_proven_concurrent_protocol_families_plan_together(self):
        doc = typed_vlan_document()
        ordered = plan_graph_bindings(doc)
        owners = {key for binding in ordered for key in binding.kinds}
        self.assertIn("network.ipv4.address@1", owners)
        self.assertIn("network.layer2.vlan.policy@1", owners)
        self.assertEqual(len([b for b in ordered if "network.ipv4.address@1" in b.kinds]), 1)


if __name__ == "__main__":
    unittest.main()
