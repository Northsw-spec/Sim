"""Adversarial multi-application composition of independently registered protocols.

These tests prove deterministic *configuration*, not packet delivery; the
pinned OMNeT++/INET replay suite supplies actual behavior evidence.
"""
from __future__ import annotations

import copy
import json
from types import SimpleNamespace
import unittest
from dataclasses import replace
from pathlib import Path

from sim.binding_registry import project_v3_network
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineSetting
from sim.host_app_composition import (
    MAX_TYPED_APPS_PER_HOST, _strict_app_values_equal, capture_host_app_bundles,
    compose_host_app_bundles, host_app_expectations, multiplexed_hosts,
    validate_composed_host_app_vectors,
)
from tools.typed_v3_multiapp_fixture import (multiapp_document, three_family_document,
                                             repeated_icmp_document)
from tools.typed_v3_udp_fixture import typed_udp_echo_document
from sim.binding_registry import plan_graph_bindings

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


class HostApplicationCompositionTests(unittest.TestCase):
    def _plan(self, doc):
        validated = validate_document(doc, INV)
        return project_v3_network(validated, EngineIR.from_graph(validated), INV)


    def test_one_capture_audits_singletons_and_only_strips_multi_hosts(self):
        source = EngineIR.from_graph(validate_document(multiapp_document(), INV))
        rows = (
            EngineSetting("module", "numApps", 2, module_id="host-a"),
            EngineSetting("module", "app[0].typename", "PingApp", module_id="host-a"),
            EngineSetting("module", "numApps", 1, module_id="host-b"),
            EngineSetting("module", "app[0].typename", "UdpEchoApp", module_id="host-b"),
            EngineSetting("module", "app[1].typename", "UdpBasicApp", module_id="host-a"),
            EngineSetting("module", "foo", "bar", module_id="host-a"),
        )
        after = replace(source, settings=source.settings + rows)
        kept, bundles = capture_host_app_bundles(
            source, after, "checked-adapter",
            frozenset({"host-a", "host-b"}),
            strip_hosts=frozenset({"host-a"}),
        )
        self.assertEqual(kept.settings, source.settings + (rows[2], rows[3], rows[5]))
        self.assertEqual(
            {host: len(settings) for host, _, settings in bundles},
            {"host-a": 3, "host-b": 2},
        )
        stripped, original = capture_host_app_bundles(
            source, after, "checked-adapter",
            frozenset({"host-a", "host-b"}),
        )
        self.assertEqual(stripped.settings, source.settings + (rows[5],))
        self.assertEqual(bundles, original)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            capture_host_app_bundles(
                source, after, "checked-adapter", frozenset({"host-a"}),
                strip_hosts=frozenset({"host-b"}),
            )

    def test_large_protocol_catalogue_indexes_fact_kinds_in_one_pass(self):
        class CountingFacts(list):
            def __init__(self, items):
                super().__init__(items)
                self.scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

        adapters = tuple(
            SimpleNamespace(
                id=f"synthetic-app-{index:03d}",
                kinds=frozenset({f"network.synthetic.app-{index:03d}@1"}),
                emits_host_apps=True,
                host_app_fact_kinds=frozenset(),
            ) for index in range(250)
        )
        facts = CountingFacts([
            {
                "kind": f"network.synthetic.app-{number % 250:03d}",
                "kindVersion": 1,
                "ownerId": f"host-{number % 125:03d}",
            } for number in range(5000)
        ])
        result = host_app_expectations({"facts": facts}, adapters)
        self.assertEqual(facts.scans, 1)
        self.assertEqual(sum(sum(owners.values()) for owners in result.values()), 5000)
        self.assertEqual(len(result), 125)
        self.assertEqual(result["host-000"]["synthetic-app-000"], 20)
        self.assertEqual(result["host-000"]["synthetic-app-125"], 20)
        self.assertEqual(list(result), sorted(result))
        self.assertTrue(all(list(owners) == sorted(owners)
                            for owners in result.values()))

    def test_composed_native_app_vectors_have_reviewed_pinned_IApp_types(self):
        for factory, counts in (
            (multiapp_document, {"host-a": 2, "host-b": 1}),
            (three_family_document, {"host-a": 3, "host-b": 2}),
            (repeated_icmp_document, {"host-a": 3, "host-b": 1}),
            (typed_udp_echo_document, {"host-a": 1, "host-b": 1}),
        ):
            with self.subTest(factory=factory.__name__):
                document = validate_document(factory(), INV)
                schedule = plan_graph_bindings(document)
                expected = host_app_expectations(document, schedule)
                plan = project_v3_network(
                    document, EngineIR.from_graph(document), INV,
                )
                validate_composed_host_app_vectors(plan, expected, INV)
                for host, count in counts.items():
                    self.assertEqual(
                        next(s.value for s in plan.settings
                             if s.scope == "module" and s.module_id == host
                             and s.path == "numApps"),
                        count,
                    )

    def test_final_app_vector_rejects_unreviewed_candidate_without_reindexing(self):
        document = validate_document(three_family_document(), INV)
        expected = host_app_expectations(
            document, plan_graph_bindings(document),
        )
        plan = self._plan(three_family_document())
        original = next(
            setting for setting in plan.settings
            if setting.scope == "module" and setting.module_id == "host-a"
            and setting.path == "app[1].typename"
        )
        for candidate in ("inet.node.inet.StandardHost", "UnknownApp", ""):
            with self.subTest(candidate=candidate):
                forged = replace(
                    plan, settings=tuple(
                        replace(setting, value=candidate)
                        if setting is original else setting
                        for setting in plan.settings
                    ),
                )
                with self.assertRaisesRegex(
                        DocumentError,
                        "NOT_SEMANTICALLY_BOUND|INVALID_SUBMODULE_VECTOR"):
                    validate_composed_host_app_vectors(forged, expected, INV)

    def test_final_vector_detects_missing_repeated_slot_and_corrupt_inventory(self):
        document = validate_document(repeated_icmp_document(), INV)
        expected = host_app_expectations(
            document, plan_graph_bindings(document),
        )
        plan = project_v3_network(
            document, EngineIR.from_graph(document), INV,
        )
        for missing in ("app[1].typename", "numApps"):
            broken = replace(plan, settings=tuple(
                setting for setting in plan.settings
                if not (setting.module_id == "host-a"
                        and setting.path == missing)
            ))
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(
                        DocumentError,
                        "INVALID_APPLICATION_BUNDLE|INVALID_SUBMODULE_VECTOR"):
                    validate_composed_host_app_vectors(broken, expected, INV)

        inventory = copy.deepcopy(INV)
        declaration = next(
            entry for entry in inventory["declarations"]
            if entry["type"] == "inet.applications.pingapp.PingApp"
        )
        declaration["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            validate_composed_host_app_vectors(plan, expected, inventory)

    def test_final_vector_rejects_unpinned_ancestor_and_owner(self):
        document = validate_document(typed_udp_echo_document(), INV)
        expected = host_app_expectations(
            document, plan_graph_bindings(document),
        )
        plan = project_v3_network(
            document, EngineIR.from_graph(document), INV,
        )
        for ned_type in (
            "inet.node.inet.StandardHost",
            "inet.node.base.ApplicationLayerNodeBase",
            "inet.applications.contract.IApp",
        ):
            inventory = copy.deepcopy(INV)
            record = next(entry for entry in inventory["declarations"]
                          if entry["type"] == ned_type)
            record["sourceSha256"] = "0" * 64
            with self.subTest(declaration=ned_type):
                with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
                    validate_composed_host_app_vectors(plan, expected, inventory)

    def test_two_protocols_share_one_physical_host_without_duplicate_ini(self):
        plan = self._plan(multiapp_document())
        source = [s for s in plan.settings if s.scope == "module" and s.module_id == "host-a"]
        values = {s.path: s.value for s in source}
        self.assertEqual(values["numApps"], 2)
        self.assertEqual(values["app[0].typename"], "PingApp")
        self.assertEqual(values["app[1].typename"], "UdpBasicApp")
        self.assertEqual(values["app[1].destPort"], 1234)
        self.assertEqual(values["app[1].sendInterval"], {"type": "duration", "value": "1s"})
        listener = {s.path: s.value for s in plan.settings
                    if s.scope == "module" and s.module_id == "host-b"}
        self.assertEqual(listener["numApps"], 1)
        self.assertEqual(listener["app[0].typename"], "UdpEchoApp")
        self.assertEqual(len(values), len(source))

    def test_three_application_families_share_source_and_both_listeners_share_target(self):
        plan = self._plan(three_family_document())
        source = {s.path: s.value for s in plan.settings
                  if s.scope == "module" and s.module_id == "host-a"}
        target = {s.path: s.value for s in plan.settings
                  if s.scope == "module" and s.module_id == "host-b"}
        self.assertEqual(source["numApps"], 3)
        self.assertEqual([source[f"app[{index}].typename"] for index in range(3)],
                         ["PingApp", "TcpSessionApp", "UdpBasicApp"])
        self.assertEqual(target["numApps"], 2)
        self.assertEqual([target[f"app[{index}].typename"] for index in range(2)],
                         ["TcpEchoApp", "UdpEchoApp"])
        self.assertEqual(source["app[1].connectPort"], 1000)
        self.assertEqual(source["app[2].destPort"], 1234)
        self.assertEqual(target["app[0].localPort"], 1000)
        self.assertEqual(target["app[1].localPort"], 1234)

    def test_shared_target_rejects_competing_expert_application_settings(self):
        doc = three_family_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "host-b",
            "path": "app[7].typename", "value": "TcpEchoApp",
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self._plan(doc)

    def test_two_instances_of_same_ping_adapter_get_independent_slots(self):
        doc = repeated_icmp_document()
        # This is intentionally a *single* app-family owner for host-a.
        # It must still allocate two indexed instances, rather than silently
        # collapsing them or writing numApps twice.
        doc["facts"] = [
            fact for fact in doc["facts"]
            if fact["kind"] not in {"network.traffic.udp-echo",
                                   "network.service.udp-echo"}
        ]
        plan = self._plan(doc)
        fields = {s.path: s.value for s in plan.settings
                  if s.scope == "module" and s.module_id == "host-a"}
        self.assertEqual(fields["numApps"], 2)
        self.assertEqual(fields["app[0].typename"], "PingApp")
        self.assertEqual(fields["app[1].typename"], "PingApp")
        self.assertEqual(fields["app[0].startTime"], {"type": "duration", "value": "35s"})
        self.assertEqual(fields["app[1].startTime"], {"type": "duration", "value": "36s"})

    def test_two_ping_instances_and_udp_coexist_on_same_physical_host(self):
        plan = self._plan(repeated_icmp_document())
        fields = {s.path: s.value for s in plan.settings
                  if s.scope == "module" and s.module_id == "host-a"}
        self.assertEqual(fields["numApps"], 3)
        self.assertEqual([fields[f"app[{index}].typename"] for index in range(3)],
                         ["PingApp", "PingApp", "UdpBasicApp"])
        self.assertEqual(fields["app[2].destPort"], 1234)

    def test_more_than_sixteen_probes_on_one_host_fail_before_engine(self):
        doc = repeated_icmp_document()
        template = next(f for f in doc["facts"] if f["id"] == "shared-host-second-ping")
        for index in range(MAX_TYPED_APPS_PER_HOST - 1):
            fact = copy.deepcopy(template)
            fact["id"] = f"extra-probe-{index:02d}"
            doc["facts"].append(fact)
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            self._plan(doc)

    def test_provisional_app_indices_require_canonical_ascii_decimal(self):
        plan = self._plan(typed_udp_echo_document())
        for alias in ("app[00].destAddr", "app[٠].destAddr", "app[000].destAddr"):
            with self.subTest(alias=alias):
                forged = replace(plan, settings=plan.settings + (
                    EngineSetting("module", "numApps", 1, module_id="host-a"),
                    EngineSetting("module", "app[0].typename", "PingApp",
                                  module_id="host-a"),
                    EngineSetting("module", "app[0].destAddr", "192.0.2.10",
                                  module_id="host-a"),
                    EngineSetting("module", alias, "192.0.2.11",
                                  module_id="host-a"),
                ))
                with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
                    capture_host_app_bundles(
                        plan, forged, "injected-alias", frozenset({"host-a"}),
                    )

    def test_direct_multiapp_composition_rejects_reindexed_path_alias(self):
        doc = validate_document(typed_udp_echo_document(), INV)
        base = EngineIR.from_graph(doc)
        def bundle(owner, app_type, extra=()):
            return ("host-a", owner, (
                EngineSetting("module", "numApps", 1, module_id="host-a"),
                EngineSetting("module", "app[0].typename", app_type,
                              module_id="host-a"),
                *extra,
            ))
        # Both raw names are distinct, but app[00].destAddr would normalize
        # onto an existing app[0].destAddr when the first bundle is composed.
        first = bundle("alias-owner", "PingApp", (
            EngineSetting("module", "app[0].destAddr", "192.0.2.10",
                          module_id="host-a"),
            EngineSetting("module", "app[00].destAddr", "192.0.2.11",
                          module_id="host-a"),
        ))
        second = bundle("other-owner", "UdpBasicApp")
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            compose_host_app_bundles(
                base, frozenset({"host-a"}), (first, second),
                {"host-a": {"alias-owner": 1, "other-owner": 1}},
            )

    def test_invalid_multi_probe_app_bundle_is_not_silently_truncated(self):
        plan = self._plan(typed_udp_echo_document())
        bad = replace(plan, settings=plan.settings + (
            EngineSetting("module", "numApps", 2, module_id="host-a"),
            EngineSetting("module", "app[0].typename", "PingApp", module_id="host-a"),
            EngineSetting("module", "app[1].destAddr", "192.168.2.2",
                          module_id="host-a"),
        ))
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            capture_host_app_bundles(plan, bad, "invalid-two-probes",
                                     frozenset({"host-a"}))

    def test_duplicate_ping_facts_reversed_do_not_change_slot_identity(self):
        doc = repeated_icmp_document()
        reversed_doc = copy.deepcopy(doc)
        reversed_doc["facts"].reverse()
        def own_settings(item):
            return [(s.path, s.value) for s in self._plan(item).settings
                    if s.scope == "module" and s.module_id == "host-a"
                    and (s.path == "numApps" or s.path.startswith("app["))]
        self.assertEqual(own_settings(doc), own_settings(reversed_doc))

    def test_document_fact_order_cannot_reassign_host_app_indices(self):
        original = multiapp_document()
        shuffled = copy.deepcopy(original)
        shuffled["facts"].reverse()
        first = self._plan(original)
        second = self._plan(shuffled)
        def apps(plan):
            return tuple((s.module_id, s.path, s.value) for s in plan.settings
                         if s.scope == "module"
                         and (s.path == "numApps" or s.path.startswith("app[")))
        self.assertEqual(apps(first), apps(second))
        first_output = compile_document(original, INV).ini_source
        second_output = compile_document(shuffled, INV).ini_source
        self.assertIn('app[1].typename = "UdpBasicApp"', first_output)
        self.assertIn('app[1].typename = "UdpBasicApp"', second_output)

    def test_source_inventory_requires_all_three_protocol_owners_per_host(self):
        doc = three_family_document()
        obligations = host_app_expectations(doc, plan_graph_bindings(doc))
        self.assertEqual(set(obligations), {"host-a", "host-b"})
        self.assertEqual(sum(obligations["host-a"].values()), 3)
        self.assertEqual(len(obligations["host-a"]), 3)
        self.assertEqual(sum(obligations["host-b"].values()), 2)
        self.assertEqual(len(obligations["host-b"]), 2)
        reordered = copy.deepcopy(doc)
        reordered["facts"].reverse()
        self.assertEqual(obligations,
                         host_app_expectations(reordered, plan_graph_bindings(reordered)))

    def test_silent_omission_of_third_protocol_cannot_pass_two_surviving_apps(self):
        # This is a deliberate adversarial registered-renderer mutation.
        # The old compositor required total >= 2, therefore a 3-protocol
        # source could silently lose the third protocol without any error.
        from sim.inet_tcp_echo_binding import BINDING_ID as TCP_ID
        doc = validate_document(three_family_document(), INV)
        scheduled = plan_graph_bindings(doc)
        tcp = next(item for item in scheduled if item.id == TCP_ID)
        self.assertEqual(len(host_app_expectations(doc, scheduled)["host-a"]), 3)

        def omit_tcp_client(document, plan, inventory):
            after = tcp.renderer(document, plan, inventory)
            return replace(
                after,
                settings=plan.settings + tuple(
                    setting for setting in after.settings[len(plan.settings):]
                    if setting.module_id != "host-a"
                ),
            )

        mutated = tuple(replace(item, renderer=omit_tcp_client)
                        if item.id == TCP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError,
                                     "INVALID_APPLICATION_BUNDLE"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV,
                               bindings=mutated)

    def test_omitted_second_ping_cannot_hide_behind_udp_app(self):
        # Both PingApp facts are original and should produce two slots.
        # This forged renderer still emits a *syntactically valid* one-slot
        # PingApp bundle; old code accepted it with the surviving UDP slot.
        from sim.inet_icmp_traffic_binding import BINDING_ID as ICMP_ID
        doc = validate_document(repeated_icmp_document(), INV)
        scheduled = plan_graph_bindings(doc)
        icmp = next(item for item in scheduled if item.id == ICMP_ID)
        self.assertEqual(
            host_app_expectations(doc, scheduled)["host-a"][ICMP_ID], 2)

        def omit_second_probe(document, plan, inventory):
            after = icmp.renderer(document, plan, inventory)
            altered = []
            for setting in after.settings[len(plan.settings):]:
                if setting.module_id == "host-a":
                    if setting.path.startswith("app[1]."):
                        continue
                    if setting.path == "numApps":
                        setting = replace(setting, value=1)
                altered.append(setting)
            return replace(after, settings=plan.settings + tuple(altered))

        mutated = tuple(replace(item, renderer=omit_second_probe)
                        if item.id == ICMP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError,
                                     "INVALID_APPLICATION_BUNDLE"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV,
                               bindings=mutated)

    def test_two_valid_bundles_cannot_impersonate_wrong_adapter_id(self):
        doc = validate_document(three_family_document(), INV)
        requirements = host_app_expectations(doc, plan_graph_bindings(doc))
        source_expected = requirements["host-a"]
        adapters = sorted(source_expected)
        self.assertEqual(len(adapters), 3)
        original = self._plan(doc)
        base = EngineIR.from_graph(doc)
        def bundle(owner):
            return (
                "host-a", owner,
                (EngineSetting("module", "numApps", 1, module_id="host-a"),
                 EngineSetting("module", "app[0].typename",
                               "PingApp", module_id="host-a")),
            )
        # Two are syntactically complete, but neither a third missing
        # owner nor a fabricated adapter ID may satisfy source facts.
        forged = [bundle(adapters[0]), bundle("unregistered-adapter")]
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            compose_host_app_bundles(
                base, frozenset({"host-a"}), forged,
                {"host-a": source_expected},
            )
        self.assertTrue(any(x.path == "numApps" and x.value == 3
                            for x in original.settings
                            if x.module_id == "host-a"))

    def test_single_app_host_cannot_silently_lose_client_or_listener(self):
        # Both endpoints have one source-authored UDP app fact each.
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        scheduled = plan_graph_bindings(doc)
        udp = next(item for item in scheduled if item.id == UDP_ID)
        expected = host_app_expectations(doc, scheduled)
        self.assertEqual(expected["host-a"], {UDP_ID: 1})
        self.assertEqual(expected["host-b"], {UDP_ID: 1})
        self.assertEqual(multiplexed_hosts(doc, scheduled), frozenset())

        for missing_host in ("host-a", "host-b"):
            def omit_one_application(document, plan, inventory):
                after = udp.renderer(document, plan, inventory)
                return replace(
                    after,
                    settings=plan.settings + tuple(
                        setting for setting in after.settings[len(plan.settings):]
                        if setting.module_id != missing_host
                    ),
                )
            mutated = tuple(replace(item, renderer=omit_one_application)
                            if item.id == UDP_ID else item for item in scheduled)
            with self.subTest(missing_host=missing_host):
                with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
                    project_v3_network(doc, EngineIR.from_graph(doc), INV,
                                       bindings=mutated)

    def test_single_app_host_cannot_fabricate_second_application(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        scheduled = plan_graph_bindings(doc)
        udp = next(item for item in scheduled if item.id == UDP_ID)

        def invent_second_application(document, plan, inventory):
            after = udp.renderer(document, plan, inventory)
            emitted = []
            for setting in after.settings[len(plan.settings):]:
                if setting.module_id == "host-a" and setting.path == "numApps":
                    setting = replace(setting, value=2)
                emitted.append(setting)
            emitted.append(EngineSetting("module", "app[1].typename",
                                         "PingApp", module_id="host-a"))
            emitted.append(EngineSetting("module", "app[1].destAddr",
                                         "192.168.2.2", module_id="host-a"))
            return replace(after, settings=plan.settings + tuple(emitted))

        mutated = tuple(replace(item, renderer=invent_second_application)
                        if item.id == UDP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV,
                               bindings=mutated)

    def test_wrong_app_type_is_rejected_even_with_correct_count(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        scheduled = plan_graph_bindings(doc)
        udp = next(item for item in scheduled if item.id == UDP_ID)

        def forge_app_type(document, plan, inventory):
            after = udp.renderer(document, plan, inventory)
            return replace(after, settings=plan.settings + tuple(
                replace(setting, value="PingApp")
                if setting.module_id == "host-a" and setting.path == "app[0].typename"
                else setting
                for setting in after.settings[len(plan.settings):]
            ))
        mutated = tuple(replace(item, renderer=forge_app_type)
                        if item.id == UDP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=mutated)

    def test_udp_parameter_and_listener_port_corruption_is_rejected(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        schedule = plan_graph_bindings(doc)
        udp = next(item for item in schedule if item.id == UDP_ID)
        for host, path, value in (
            ("host-a", "app[0].destPort", 9999),
            ("host-a", "app[0].startTime", {"type": "duration", "value": "37s"}),
            ("host-a", "app[0].destAddresses", "192.0.2.99"),
            ("host-a", "app[0].sendInterval", {"type": "duration", "value": "2s"}),
            ("host-b", "app[0].localPort", 9999),
        ):
            def forge_parameter(document, plan, inventory):
                after = udp.renderer(document, plan, inventory)
                return replace(after, settings=plan.settings + tuple(
                    replace(setting, value=value)
                    if setting.module_id == host and setting.path == path else setting
                    for setting in after.settings[len(plan.settings):]
                ))
            mutated = tuple(replace(item, renderer=forge_parameter)
                            if item.id == UDP_ID else item for item in schedule)
            with self.subTest(host=host, path=path):
                with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
                    project_v3_network(doc, EngineIR.from_graph(doc), INV,
                                       bindings=mutated)

    def test_repeated_ping_fact_identity_cannot_be_swapped(self):
        from sim.inet_icmp_traffic_binding import BINDING_ID as ICMP_ID
        doc = validate_document(repeated_icmp_document(), INV)
        schedule = plan_graph_bindings(doc)
        icmp = next(item for item in schedule if item.id == ICMP_ID)

        def swap_ping_start_times(document, plan, inventory):
            after = icmp.renderer(document, plan, inventory)
            new_settings = list(after.settings[len(plan.settings):])
            slots = [i for i, setting in enumerate(new_settings)
                     if setting.module_id == "host-a"
                     and setting.path in ("app[0].startTime", "app[1].startTime")]
            if len(slots) != 2:
                raise AssertionError("test fixture must generate two ICMP app slots")
            first, second = slots
            new_settings[first] = replace(
                new_settings[first], value=new_settings[second].value
            )
            new_settings[second] = replace(
                new_settings[second], value=after.settings[len(plan.settings):][first].value
            )
            return replace(after, settings=plan.settings + tuple(new_settings))

        mutated = tuple(replace(item, renderer=swap_ping_start_times)
                        if item.id == ICMP_ID else item for item in schedule)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=mutated)

    def test_tcp_client_and_echo_parameter_corruption_is_rejected(self):
        from sim.inet_tcp_echo_binding import BINDING_ID as TCP_ID
        doc = validate_document(three_family_document(), INV)
        schedule = plan_graph_bindings(doc)
        tcp = next(item for item in schedule if item.id == TCP_ID)
        for host, path, value in (
            ("host-a", "app[0].typename", "PingApp"),
            ("host-a", "app[0].sendBytes", {"type": "quantity", "value": "8B"}),
            ("host-a", "app[0].tOpen", {"type": "duration", "value": "37s"}),
            ("host-b", "app[0].localPort", 2000),
        ):
            def corrupt(document, plan, inventory):
                after = tcp.renderer(document, plan, inventory)
                return replace(after, settings=plan.settings + tuple(
                    replace(setting, value=value)
                    if setting.module_id == host and setting.path == path else setting
                    for setting in after.settings[len(plan.settings):]
                ))
            mutated = tuple(replace(item, renderer=corrupt)
                            if item.id == TCP_ID else item for item in schedule)
            with self.subTest(host=host, path=path):
                with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
                    project_v3_network(doc, EngineIR.from_graph(doc), INV,
                                       bindings=mutated)

    def test_strict_source_semantics_compare_nested_json_types(self):
        # Python considers True == 1 and 1234.0 == 1234, but the
        # INET parameter types differ. This is a pure source-only guard.
        canonical = {"apps": [
            {"typename": "UdpBasicApp", "destPort": 1234,
             "timer": {"type": "duration", "value": "1s"}},
            {"typename": "TcpEchoApp", "enabled": True,
             "metadata": [1, {"nested": False}]},
        ]}
        self.assertTrue(_strict_app_values_equal(canonical, copy.deepcopy(canonical)))
        forged = copy.deepcopy(canonical)
        forged["apps"][0]["destPort"] = 1234.0
        self.assertFalse(_strict_app_values_equal(forged, canonical))
        forged = copy.deepcopy(canonical)
        forged["apps"][1]["metadata"][0] = True
        self.assertFalse(_strict_app_values_equal(forged, canonical))
        forged = copy.deepcopy(canonical)
        forged["apps"][1]["metadata"][1]["nested"] = 0
        self.assertFalse(_strict_app_values_equal(forged, canonical))
        forged = copy.deepcopy(canonical)
        forged["apps"][0]["timer"]["value"] = "1.0s"
        self.assertFalse(_strict_app_values_equal(forged, canonical))

    def test_udp_integer_port_cannot_be_replaced_by_equivalent_float(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        scheduled = plan_graph_bindings(doc)
        udp = next(item for item in scheduled if item.id == UDP_ID)

        def float_port(document, plan, inventory):
            after = udp.renderer(document, plan, inventory)
            return replace(after, settings=plan.settings + tuple(
                replace(setting, value=1234.0)
                if (setting.module_id == "host-b"
                    and setting.path == "app[0].localPort") else setting
                for setting in after.settings[len(plan.settings):]
            ))
        mutated = tuple(replace(item, renderer=float_port)
                        if item.id == UDP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=mutated)

    def test_udp_integer_port_cannot_be_replaced_by_boolean_true(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = typed_udp_echo_document()
        for fact in doc["facts"]:
            if fact["kind"] == "network.service.udp-echo":
                fact["data"]["listenPort"] = 1
            if fact["kind"] == "network.traffic.udp-echo":
                fact["data"]["destinationPort"] = 1
        doc = validate_document(doc, INV)
        schedule = plan_graph_bindings(doc)
        udp = next(item for item in schedule if item.id == UDP_ID)

        def bool_port(document, plan, inventory):
            after = udp.renderer(document, plan, inventory)
            return replace(after, settings=plan.settings + tuple(
                replace(setting, value=True)
                if (setting.module_id == "host-a"
                    and setting.path == "app[0].destPort") else setting
                for setting in after.settings[len(plan.settings):]
            ))
        mutated = tuple(replace(item, renderer=bool_port)
                        if item.id == UDP_ID else item for item in schedule)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=mutated)

    def test_tcp_integer_port_cannot_be_replaced_by_equivalent_float(self):
        from sim.inet_tcp_echo_binding import BINDING_ID as TCP_ID
        doc = validate_document(three_family_document(), INV)
        scheduled = plan_graph_bindings(doc)
        tcp = next(item for item in scheduled if item.id == TCP_ID)

        def float_port(document, plan, inventory):
            after = tcp.renderer(document, plan, inventory)
            return replace(after, settings=plan.settings + tuple(
                replace(setting, value=1000.0)
                if (setting.module_id == "host-a"
                    and setting.path == "app[0].connectPort") else setting
                for setting in after.settings[len(plan.settings):]
            ))
        mutated = tuple(replace(item, renderer=float_port)
                        if item.id == TCP_ID else item for item in scheduled)
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_SEMANTICS"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV, bindings=mutated)

    def test_missing_source_app_contract_fails_closed(self):
        from sim.inet_udp_echo_binding import BINDING_ID as UDP_ID
        doc = validate_document(typed_udp_echo_document(), INV)
        schedule = plan_graph_bindings(doc)
        no_contract = tuple(
            replace(item, app_source_contract=None)
            if item.id == UDP_ID else item for item in schedule
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            project_v3_network(doc, EngineIR.from_graph(doc), INV,
                               bindings=no_contract)

    def test_single_app_legacy_projection_is_unchanged(self):
        doc = typed_udp_echo_document()
        self.assertEqual(multiplexed_hosts(doc, plan_graph_bindings(doc)), frozenset())
        plan = self._plan(doc)
        client = {s.path: s.value for s in plan.settings
                  if s.scope == "module" and s.module_id == "host-a"}
        self.assertEqual(client["numApps"], 1)
        self.assertEqual(client["app[0].typename"], "UdpBasicApp")
        self.assertNotIn("app[1].typename", client)

    def test_raw_source_app_override_is_never_silently_reindexed(self):
        doc = multiapp_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "host-a",
            "path": "app[7].typename", "value": "UdpBasicApp",
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self._plan(doc)

    def test_raw_pattern_app_override_also_rejected(self):
        doc = multiapp_document()
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**",
            "path": "app[0].typename", "value": "PingApp",
        })
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            self._plan(doc)

    def test_invalid_or_partial_application_emission_is_rejected(self):
        before = self._plan(typed_udp_echo_document())
        for new_settings in (
            (EngineSetting("module", "app[0].typename", "PingApp", module_id="host-a"),),
            (EngineSetting("module", "numApps", 2, module_id="host-a"),
             EngineSetting("module", "app[0].typename", "PingApp", module_id="host-a")),
            (EngineSetting("module", "numApps", 1, module_id="host-a"),
             EngineSetting("module", "app[1].typename", "PingApp", module_id="host-a")),
        ):
            with self.subTest(settings=new_settings):
                corrupted = replace(before, settings=before.settings + new_settings)
                with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
                    capture_host_app_bundles(before, corrupted, "invalid-test",
                                             frozenset({"host-a"}))

    def test_missing_one_adapter_bundle_fails_closed(self):
        plan = self._plan(typed_udp_echo_document())
        entry = (
            "host-a", "one-adapter",
            (EngineSetting("module", "numApps", 1, module_id="host-a"),
             EngineSetting("module", "app[0].typename", "UdpBasicApp", module_id="host-a")),
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_APPLICATION_BUNDLE"):
            compose_host_app_bundles(
                plan, frozenset({"host-a"}), [entry],
                {"host-a": {"one-adapter": 1, "missing-adapter": 1}},
            )

    def test_bounded_host_app_count_is_enforced(self):
        plan = self._plan(typed_udp_echo_document())
        bundles = [
            ("host-a", "adapter-" + str(i),
             (EngineSetting("module", "numApps", 1, module_id="host-a"),
              EngineSetting("module", "app[0].typename", "PingApp", module_id="host-a")))
            for i in range(MAX_TYPED_APPS_PER_HOST + 1)
        ]
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            compose_host_app_bundles(
                plan, frozenset({"host-a"}), bundles,
                {"host-a": {f"adapter-{i}": 1
                            for i in range(MAX_TYPED_APPS_PER_HOST + 1)}},
            )


if __name__ == "__main__":
    unittest.main()
