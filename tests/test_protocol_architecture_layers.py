"""Architectural regression for scalable, protocol-neutral production adapters."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
import unittest

from sim.binding_registry import (
    GRAPH_BINDINGS, GraphBindingContract, describe_graph_capabilities,
    plan_graph_bindings,
)
from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.engine_ir import EngineIR, EngineNode
from sim.protocol_contracts import (
    GraphBindingContract as CanonicalContract,
    RuntimeCompositionGuard,
    describe_protocol_capabilities, plan_graph_bindings as plan_core,
    validate_registered_source_contracts,
)
from tools.typed_v3_mixed_fixture import ospf_icmp_document, vlan_rstp_icmp_document
from tools.typed_v3_dhcp_product_fixture import typed_v3_dhcp_dual_t1_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def foreign(*, identity="future-protocol", requires=frozenset(),
            renderer=None) -> GraphBindingContract:
    return GraphBindingContract(
        id=identity, inet_version="4.7.0",
        kinds=frozenset({"network.future.protocol@1"}),
        requires=requires,
        renderer=(lambda d, ir, inv: ir) if renderer is None else renderer,
    )


class ProductionProtocolArchitectureTests(unittest.TestCase):
    def test_core_layers_have_no_concrete_traffic_or_vendor_dependencies(self):
        for path in ("sim/protocol_contracts.py", "sim/protocol_projection.py"):
            code = (ROOT / path).read_text(encoding="utf-8")
            self.assertNotIn("from .inet_", code, path)
            self.assertNotIn("from .binding_registry", code, path)
            self.assertNotIn("GRAPH_BINDINGS", code, path)
        self.assertIs(GraphBindingContract, CanonicalContract)

    def test_shared_adapter_utilities_do_not_depend_on_concrete_protocol_adapters(self):
        for path in (
            "sim/duration_values.py", "sim/host_app_contracts.py",
            "sim/dhcpv6_topology.py",
        ):
            with self.subTest(path=path):
                source = (ROOT / path).read_text(encoding="utf-8")
                self.assertNotIn("from .inet_", source)
        for path in (
            "sim/inet_icmp_traffic_binding.py", "sim/inet_icmpv6_binding.py",
            "sim/inet_udp_echo_binding.py", "sim/inet_tcp_echo_binding.py",
            "sim/inet_dhcp_binding.py", "sim/inet_dhcpv6_binding.py",
            "sim/inet_dhcpv6_na_binding.py", "sim/inet_link_failure_binding.py",
            "sim/inet_bgpv4_binding.py",
        ):
            with self.subTest(path=path):
                source = (ROOT / path).read_text(encoding="utf-8")
                self.assertNotIn("from .inet_icmp_traffic_binding import _seconds", source)
        self.assertNotIn(
            "from .inet_udp_echo_binding import _assert_app_ownership",
            (ROOT / "sim/inet_tcp_echo_binding.py").read_text(encoding="utf-8"),
        )
        self.assertNotIn(
            "from .inet_dhcpv6_binding import _direct_profile",
            (ROOT / "sim/inet_dhcpv6_na_binding.py").read_text(encoding="utf-8"),
        )

    def test_compiler_dispatches_source_constraints_from_adapter_registry(self):
        compiler_source = (ROOT / "sim/compiler.py").read_text(encoding="utf-8")
        self.assertNotIn("inet_wireless_boundary", compiler_source)
        self.assertNotIn("validate_wireless_source", compiler_source)
        wireless = next(item for item in GRAPH_BINDINGS
                        if item.id.startswith("inet-4.7.0-wlan"))
        self.assertIn("inet.node.inet.WirelessHost", wireless.source_node_types)
        self.assertIsNotNone(wireless.source_validator)

        calls = []
        first = replace(
            foreign(identity="source-first"),
            source_node_types=frozenset({"lab.Node"}),
            source_validator=lambda plan: calls.append("first"),
        )
        second = replace(
            foreign(identity="source-second"),
            kinds=frozenset({"network.future.second@1"}),
            source_node_types=frozenset({"lab.Node"}),
            source_validator=lambda plan: calls.append("second"),
        )
        plan = EngineIR(
            "source-contract-test", 0, 1, "1s",
            (EngineNode("node", "lab.Node", None, {}, {}),), (), (),
        )
        validate_registered_source_contracts(plan, INV, (second, first))
        self.assertEqual(calls, ["first", "second"])

        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            validate_registered_source_contracts(
                plan, INV, (replace(first, inet_version="5.0.0"),),
            )
        malformed = replace(first, source_validator=None)
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            validate_registered_source_contracts(plan, INV, (malformed,))

    def test_runtime_composition_policy_is_owned_by_the_concrete_adapter(self):
        ospf = next(item for item in GRAPH_BINDINGS
                    if item.id == "inet-4.7.0-ospfv2-typed-config-v1")
        self.assertEqual(len(ospf.composition_guards), 1)
        guard = ospf.composition_guards[0]
        self.assertEqual(guard.event_kind, "network.fault.link-up@1")
        self.assertEqual(guard.endpoint_ned_types,
                         frozenset({"inet.node.ospfv2.OspfRouter"}))
        self.assertEqual(len(guard.permitted_library_sha256), 64)
        self.assertTrue(callable(guard.permitted_profile))

        generic_gate = (ROOT / "sim/runtime_interactions.py").read_text(encoding="utf-8")
        self.assertNotRegex(generic_gate.lower(), r"ospf|inet\.node|product_inet")
        self.assertIn("rule.permitted_profile", generic_gate)

        # Dormant registrations cannot inject malformed runtime policies.
        malformed = replace(
            foreign(identity="future-malformed-composition"),
            composition_guards=(RuntimeCompositionGuard(
                identity="future-guard", inet_version="4.7.0",
                event_kind="network.fault.link-up@1",
                endpoint_ned_types=frozenset({"lab.Router"}), reason="blocked",
                permitted_library_sha256="not-a-sha256",
                permitted_profile=lambda document, link, nodes, elements: True,
            ),),
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_COMPOSITION_REGISTRY"):
            plan_core({"facts": []}, GRAPH_BINDINGS + (malformed,))

        mismatched_guard = replace(guard, inet_version="4.8.0")
        mismatched_adapter = replace(ospf, composition_guards=(mismatched_guard,))
        mismatched_registry = tuple(
            mismatched_adapter if item is ospf else item for item in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_core({"facts": []}, mismatched_registry)

    def test_catalogue_is_reproducible_machine_readable_source_metadata(self):
        forward = describe_graph_capabilities()
        reversed_declaration = describe_protocol_capabilities(
            tuple(reversed(GRAPH_BINDINGS))
        )
        self.assertEqual(forward, reversed_declaration)
        self.assertEqual(len(forward), len(GRAPH_BINDINGS))
        owned = {
            kind for item in forward for kind in item["factKinds"]
        }
        self.assertEqual(len(owned), sum(len(x.kinds) for x in GRAPH_BINDINGS))
        proof = json.loads((ROOT / "capabilities/engine-proof-coverage-v1.json").read_text())
        self.assertEqual(owned, set(proof["requiredBoundFactKinds"]))
        self.assertIn("network.discovery.lldp@1", owned)
        self.assertIn("network.nat.ipv4.static-map@1", owned)
        self.assertTrue(all(
            row["status"] == "REGISTERED_SOURCE_ADAPTER_NATIVE_PROOF_REQUIRED"
            for row in forward
        ))
        self.assertTrue(all("effectOwnership" in row for row in forward))
        self.assertTrue(all(row["id"] for row in forward))

    def test_dependency_plan_is_order_independent_for_real_mixed_protocols(self):
        for source in (
            ospf_icmp_document(), vlan_rstp_icmp_document(),
            typed_v3_dhcp_dual_t1_document(),
        ):
            with self.subTest(document=source["id"]):
                direct = [x.id for x in plan_graph_bindings(source)]
                pure = [x.id for x in plan_core(source, tuple(reversed(GRAPH_BINDINGS)))]
                self.assertEqual(direct, pure)
                baseline = compile_document(source, INV)
                reordered = compile_document(
                    source, INV, bindings=tuple(reversed(GRAPH_BINDINGS))
                )
                self.assertEqual(baseline.ned_source, reordered.ned_source)
                self.assertEqual(baseline.ini_source, reordered.ini_source)
                self.assertEqual(baseline.network_type, reordered.network_type)

    def test_inactive_malformed_adapter_is_rejected_before_rendering(self):
        for bad in (
            replace(foreign(), renderer="not callable"),
            replace(foreign(), renderer=None),
            replace(foreign(), setting_source_contract="wrong"),
            replace(foreign(), module_source_contract="wrong"),
            replace(foreign(), app_source_contract="wrong"),
            replace(foreign(), kinds=frozenset({"network.future.no-version"})),
            replace(foreign(), inet_version="latest"),
            replace(foreign(), requires=frozenset({1})),
            replace(foreign(), requires_by_kind=(("network.future.protocol@1", frozenset({1})),)),
            replace(foreign(), requires_by_kind=(("network.future.unknown@1", frozenset()),)),
            replace(foreign(), allowed_setting_scopes=frozenset({"all"})),
            replace(foreign(), emits_host_apps="yes"),
        ):
            with self.subTest(bad=repr(bad)[:130]):
                with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
                    plan_graph_bindings({"facts": []}, GRAPH_BINDINGS + (bad,))

    def test_dormant_dangling_dependency_never_enters_registry(self):
        unused = foreign(requires=frozenset({"unregistered-provider"}))
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            plan_graph_bindings({"facts": []}, GRAPH_BINDINGS + (unused,))

    def test_dormant_cycle_is_rejected_before_any_protocol_fact_is_selected(self):
        left = foreign(identity="future-left", requires=frozenset({"future-right"}))
        right = replace(
            foreign(identity="future-right"),
            kinds=frozenset({"network.future.other@1"}),
            requires=frozenset({"future-left"}),
        )
        with self.assertRaisesRegex(DocumentError, "CYCLIC_BINDING_DEPENDENCY"):
            plan_graph_bindings({"facts": []}, GRAPH_BINDINGS + (left, right))

    def test_per_fact_dependencies_only_activate_for_the_authored_kind(self):
        provider4 = replace(
            foreign(identity="future-ipv4"),
            kinds=frozenset({"network.future.ipv4-address@1"}),
        )
        provider6 = replace(
            foreign(identity="future-ipv6"),
            kinds=frozenset({"network.future.ipv6-address@1"}),
        )
        dual = replace(
            foreign(identity="future-dual"),
            kinds=frozenset({"network.future.v4@1", "network.future.v6@1"}),
            requires_by_kind=(
                ("network.future.v4@1", frozenset({provider4.id})),
                ("network.future.v6@1", frozenset({provider6.id})),
            ),
        )
        registrations = (dual, provider6, provider4)
        only_v4 = plan_core(
            {"facts": [{"kind": "network.future.ipv4-address", "kindVersion": 1},
                       {"kind": "network.future.v4", "kindVersion": 1}]},
            registrations,
        )
        self.assertEqual([item.id for item in only_v4], [provider4.id, dual.id])
        only_v6 = plan_core(
            {"facts": [{"kind": "network.future.ipv6-address", "kindVersion": 1},
                       {"kind": "network.future.v6", "kindVersion": 1}]},
            registrations,
        )
        self.assertEqual([item.id for item in only_v6], [provider6.id, dual.id])

    def test_hundreds_of_registered_families_plan_stably_without_source_inference(self):
        # A broad future registry is a graph, not a series of hand-ordered
        # protocol-specific branches in the compiler. These are isolated
        # registration contracts, not implementations of those protocols.
        registrations = []
        facts = []
        for number in range(250):
            identity = f"synthetic-{number:03d}"
            kind = f"network.future.family-{number:03d}"
            deps = set()
            if number % 7:
                deps.add(f"synthetic-{number - 1:03d}")
            if number >= 2 and number % 11 == 0:
                deps.add(f"synthetic-{number - 2:03d}")
            registrations.append(GraphBindingContract(
                id=identity, inet_version="4.7.0",
                kinds=frozenset({kind + "@1"}),
                requires=frozenset(deps),
                renderer=lambda d, ir, inv: ir,
            ))
            facts.append({"kind": kind, "kindVersion": 1})
        authored = {"facts": facts}
        original = plan_core(authored, tuple(registrations))
        reversed_order = plan_core(authored, tuple(reversed(registrations)))
        self.assertEqual(
            [x.id for x in original],
            [x.id for x in reversed_order],
        )
        self.assertEqual(len(original), 250)
        positions = {item.id: index for index, item in enumerate(original)}
        for item in original:
            for requirement in item.requires:
                self.assertLess(positions[requirement], positions[item.id])
        # Each synthetic fact is still source-authored, not enabled by name.
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            plan_core(
                {"facts": [facts[-1]]},
                tuple(registrations),
            )


    def test_active_dependency_must_still_own_an_authored_fact(self):
        source = {
            "facts": [
                {"kind": "network.traffic.icmp", "kindVersion": 2}
            ]
        }
        with self.assertRaisesRegex(DocumentError, "MISSING_BINDING"):
            plan_graph_bindings(source)


if __name__ == "__main__":
    unittest.main()
