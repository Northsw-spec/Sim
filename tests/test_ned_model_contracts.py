"""Pinned effective NED inheritance and parametric submodule model tests."""
from __future__ import annotations

from dataclasses import replace
from contextlib import contextmanager
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sim.binding_registry import GRAPH_BINDINGS, GraphBindingContract, project_v3_network
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR, EngineNode, EngineSetting
from sim.compiler import compile_document
from sim.ned_model_contracts import (
    NED_CONTRACTS, effective_parameters, implements_interface,
    resolve_parametric_submodule, validate_profiled_module_effects,
)
from tools.typed_v3_ospf_fixture import typed_ospf_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())


@contextmanager
def temporary_source_schema(kind, fields):
    from sim import semantic_v3
    catalogue = json.loads(semantic_v3.FACT_SCHEMAS_PATH.read_text(encoding="utf-8"))
    catalogue["kinds"][kind] = {
        "ownerKinds": [], "fields": fields, "required": list(fields), "roles": {},
    }
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fact-model.json"
        path.write_text(json.dumps(catalogue), encoding="utf-8")
        with patch.object(semantic_v3, "FACT_SCHEMAS_PATH", path):
            yield


class EffectiveNedContractTests(unittest.TestCase):
    def test_inherited_ipv6_configurator_parameters_have_exact_types(self):
        params = effective_parameters(
            "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
            INVENTORY,
        )
        self.assertEqual(params["dumpRoutes"], "bool")
        self.assertEqual(params["minLinkWeight"], "double")
        self.assertEqual(params["configureIsolatedNetworksSeparatly"], "bool")
        self.assertEqual(params["displayStringTextFormat"], "string")
        self.assertEqual(params["config"], "xml")
        self.assertTrue(implements_interface(
            "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
            "inet.networklayer.configurator.contract.IL3NetworkConfigurator",
            INVENTORY,
        ))

    def test_reviewed_source_hash_and_engine_version_are_bound(self):
        wrong = copy.deepcopy(INVENTORY)
        decl = next(x for x in wrong["declarations"] if x["type"] ==
                    "inet.networklayer.configurator.base.L3NetworkConfiguratorBase")
        decl["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            effective_parameters(
                "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
                wrong,
            )
        wrong = copy.deepcopy(INVENTORY)
        wrong["inet"]["version"] = "4.8.0"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            effective_parameters(
                "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator",
                wrong,
            )

    def test_incomplete_ancestor_is_not_claimed_as_complete(self):
        with self.assertRaisesRegex(DocumentError, "INCOMPLETE_NED_CONTRACT"):
            effective_parameters(
                "inet.queueing.sink.PassivePacketSink", INVENTORY,
            )

    def test_parametric_slot_requires_implemented_module_interface(self):
        sink_app = "inet.applications.common.SinkApp"
        sink = "inet.queueing.sink.PassivePacketSink"
        self.assertTrue(implements_interface(
            sink, "inet.queueing.contract.IPassivePacketSink", INVENTORY))
        resolve_parametric_submodule(sink_app, "sink", sink, INVENTORY)
        for slot, candidate in (
            ("sink", "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"),
            ("source", sink),
            ("sink", "inet.node.inet.StandardHost"),
        ):
            with self.subTest(slot=slot, candidate=candidate):
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    resolve_parametric_submodule(
                        sink_app, slot, candidate, INVENTORY,
                    )

    def test_inherited_ini_parameter_type_checked_before_renderer(self):
        doc = typed_ospf_document()
        doc["facts"].append({
            "id": "future-curated-ipv6",
            "kind": "network.future.curated-ipv6", "kindVersion": 1,
            "data": {}, "references": [],
        })
        doc = validate_document(doc, INVENTORY)
        plan = EngineIR.from_graph(doc)
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        node = EngineNode("generated-curated-ipv6", kind, "curatedIpv6", {}, {})
        valid = EngineSetting("module", "minLinkWeight", 0.25, module_id=node.identity)
        def make_binding(setting, invoked):
            return GraphBindingContract(
                id="test-curated-ipv6", inet_version="4.7.0",
                kinds=frozenset({"network.future.curated-ipv6@1"}),
                renderer=lambda d, ir, inv: (
                    invoked.append(True) or replace(
                        ir, nodes=ir.nodes + (node,),
                        settings=ir.settings + (setting,),
                    )),
                module_source_contract=lambda d, ir, inv: (node,),
                setting_claims=frozenset({"minLinkWeight"}),
                setting_source_contract=lambda d, ir, inv: (setting,),
                allowed_setting_scopes=frozenset({"module"}),
                allowed_setting_node_types=frozenset({kind}),
                module_targets_must_own_facts=True,
            )
        observed = []
        result = project_v3_network(
            doc, plan, INVENTORY,
            bindings=GRAPH_BINDINGS + (make_binding(valid, observed),),
        )
        self.assertEqual(result.settings[-1], valid)
        self.assertEqual(observed, [True])
        for bad, expected_error in (
            (True, "INVALID_NED_PARAMETER"),
            ("wrong", "INVALID_NED_PARAMETER"),
            (10 ** 400, "INVALID_NED_PARAMETER"),
            # Non-finite JSON is rejected by the existing independent source
            # oracle before NED-specific parameter typing ever runs.
            (float("inf"), "INVALID_BINDING_SOURCE_CONTRACT"),
        ):
            invoked = []
            with self.subTest(value=bad):
                with self.assertRaisesRegex(DocumentError, expected_error):
                    project_v3_network(
                        doc, plan, INVENTORY,
                        bindings=GRAPH_BINDINGS + (
                            make_binding(replace(valid, value=bad), invoked),),
                    )
                self.assertEqual(invoked, [])

    def test_unknown_nested_and_nonexistent_parameters_do_not_pass(self):
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        node = EngineNode("curated-ipv6", kind, "curatedIpv6", {}, {})
        for path, value in (
            ("noSuchParameter", True),
            ("ipv6.configurator.noSuchParameter", True),
            ("sink.typename", "inet.queueing.sink.PassivePacketSink"),
        ):
            with self.subTest(path=path):
                with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
                    validate_profiled_module_effects(
                        (node,), (EngineSetting("module", path, value, module_id=node.identity),),
                        (node,), INVENTORY,
                    )

    def test_parametric_slot_checked_as_source_owned_ini(self):
        kind = "inet.applications.common.SinkApp"
        node = EngineNode("source-owned-sink-app", kind, "sourceOwnedSinkApp", {}, {})
        supported = EngineSetting(
            "module", "sink.typename",
            "inet.queueing.sink.PassivePacketSink", module_id=node.identity,
        )
        validate_profiled_module_effects((node,), (supported,), (node,), INVENTORY)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            validate_profiled_module_effects(
                (node,), (replace(supported, value=
                    "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"),),
                (node,), INVENTORY,
            )


    def test_sinkapp_default_and_explicit_submodule_type_resolution(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        owner = "inet.applications.common.SinkApp"
        default = resolve_effective_submodule(owner, "sink", INVENTORY)
        self.assertTrue(default.present)
        self.assertEqual(default.selected_type,
                         "inet.queueing.sink.PassivePacketSink")
        self.assertEqual(default.source, "default")
        explicitly_selected = resolve_effective_submodule(
            owner, "sink", INVENTORY,
            selected_type="inet.queueing.sink.PassivePacketSink",
        )
        self.assertEqual(explicitly_selected.source, "explicit")
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_effective_submodule(
                owner, "sink", INVENTORY, selected_type="",
            )

    def test_ipapp_conditional_source_and_sink_may_be_absent(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        owner = "inet.applications.ipapp.IpApp"
        for slot, expected_type in (
            ("source", "inet.queueing.source.ActivePacketSource"),
            ("sink", "inet.queueing.sink.PassivePacketSink"),
        ):
            with self.subTest(slot=slot):
                default = resolve_effective_submodule(owner, slot, INVENTORY)
                self.assertEqual(default.selected_type, expected_type)
                self.assertTrue(default.present)
                missing = resolve_effective_submodule(
                    owner, slot, INVENTORY, selected_type="",
                )
                self.assertIsNone(missing.selected_type)
                self.assertFalse(missing.present)
        # 'tagger' is now a source-reviewed @omittedTypename slot;
        # use a genuinely undeclared child as the negative control.
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_effective_submodule(owner, "unknownChild", INVENTORY)

    def test_source_authored_nested_sink_setting_can_use_default_type(self):
        owner = EngineNode(
            "parent-sink-app", "inet.applications.common.SinkApp",
            "parentSinkApp", {}, {},
        )
        setting = EngineSetting(
            "module", "sink.scheduleForAbsoluteTime", False,
            module_id=owner.identity,
        )
        validate_profiled_module_effects(
            (owner,), (setting,), (owner,), INVENTORY,
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_NED_PARAMETER"):
            validate_profiled_module_effects(
                (owner,), (replace(setting, value=1),), (owner,), INVENTORY,
            )
        with self.assertRaisesRegex(DocumentError, "INCOMPLETE_NED_CONTRACT"):
            validate_profiled_module_effects(
                (owner,), (replace(setting, path="sink.unsurveyedParameter"),),
                (owner,), INVENTORY,
            )

    def test_conditional_absence_blocks_nested_child_settings_before_renderer(self):
        owner = EngineNode(
            "parent-ip-app", "inet.applications.ipapp.IpApp",
            "parentIpApp", {}, {},
        )
        omit = EngineSetting(
            "module", "source.typename", "", module_id=owner.identity,
        )
        child = EngineSetting(
            "module", "source.clockModule", "someClock", module_id=owner.identity,
        )
        validate_profiled_module_effects(
            (owner,), (omit,), (owner,), INVENTORY,
        )
        with self.assertRaisesRegex(DocumentError, "ABSENT_NED_SUBMODULE"):
            validate_profiled_module_effects(
                (owner,), (omit, child), (owner,), INVENTORY,
            )
        with self.assertRaisesRegex(DocumentError, "ABSENT_NED_SUBMODULE"):
            validate_profiled_module_effects(
                (), (child,), (owner,), INVENTORY,
                prior_settings=(omit,),
            )

    def test_ipapp_static_io_child_supports_typed_configuration(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        kind = "inet.applications.ipapp.IpApp"
        parent = EngineNode("ip-app", kind, "ipApp", {}, {})
        io = resolve_effective_submodule(kind, "io", INVENTORY)
        self.assertTrue(io.present)
        self.assertEqual(io.source, "static")
        self.assertEqual(io.selected_type, "inet.applications.ipapp.IpSocketIo")
        settings = (
            EngineSetting("module", "io.protocol", "udp", module_id=parent.identity),
            EngineSetting("module", "io.stopOperationTimeout",
                          {"type": "duration", "value": "2s"},
                          module_id=parent.identity),
        )
        validate_profiled_module_effects((parent,), settings, (parent,), INVENTORY)
        for path, value, error in (
            ("io.typename", "inet.applications.ipapp.IpSocketIo",
             "NOT_SEMANTICALLY_BOUND"),
            ("io.protocol", True, "INVALID_NED_PARAMETER"),
            ("io.stopOperationTimeout", "2s", "INVALID_NED_PARAMETER"),
            ("io.missing", "not-a-parameter", "NOT_SEMANTICALLY_BOUND"),
        ):
            with self.subTest(path=path):
                with self.assertRaisesRegex(DocumentError, error):
                    validate_profiled_module_effects(
                        (parent,),
                        (EngineSetting("module", path, value,
                                       module_id=parent.identity),),
                        (parent,), INVENTORY,
                    )

    def test_fixed_submodule_is_not_overrideable_through_parametric_api(self):
        from sim.ned_model_contracts import resolve_parametric_submodule
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_parametric_submodule(
                "inet.applications.ipapp.IpApp", "io",
                "inet.applications.ipapp.IpSocketIo", INVENTORY,
            )

    def test_source_oracle_rejects_nested_child_fields_when_omitted(self):
        document = typed_ospf_document()
        document["facts"].append({
            "id": "future-optional-child",
            "kind": "network.future.optional-child", "kindVersion": 1,
            "data": {}, "references": [],
        })
        doc = validate_document(document, INVENTORY)
        plan = EngineIR.from_graph(doc)
        kind = "inet.applications.ipapp.IpApp"
        owner = EngineNode("generated-ip-app", kind, "generatedIpApp", {}, {})
        omit = EngineSetting("module", "source.typename", "", module_id=owner.identity)
        nested = EngineSetting(
            "module", "source.clockModule", "clock", module_id=owner.identity,
        )
        called = []
        adapter = GraphBindingContract(
            id="test-optional-parametric-child", inet_version="4.7.0",
            kinds=frozenset({"network.future.optional-child@1"}),
            renderer=lambda d, ir, inv: (
                called.append(True) or replace(
                    ir, nodes=ir.nodes + (owner,),
                    settings=ir.settings + (omit, nested),
                )
            ),
            module_source_contract=lambda d, ir, inv: (owner,),
            setting_source_contract=lambda d, ir, inv: (omit, nested),
            setting_claims=frozenset({"source.typename", "source.clockModule"}),
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({kind}),
            module_targets_must_own_facts=True,
        )
        with self.assertRaisesRegex(DocumentError, "ABSENT_NED_SUBMODULE"):
            project_v3_network(
                doc, plan, INVENTORY, bindings=GRAPH_BINDINGS + (adapter,),
            )
        self.assertEqual(called, [])

    def test_selection_of_wrong_candidate_is_not_implicit_permission(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        owner = "inet.applications.ipapp.IpApp"
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_effective_submodule(
                owner, "source", INVENTORY,
                selected_type="inet.node.inet.StandardHost",
            )

    def test_custom_source_bound_inet_adapter_reaches_real_ned_ini_compiler(self):
        # The previous extension point stopped at project_v3_network().
        # Exercise the normal, complete v3 compiler with an explicit adapter
        # and verify it writes real INET NED/INI constructs.
        document = typed_ospf_document()
        document["facts"].append({
            "id": "future-inet-app",
            "kind": "network.future.ipapp", "kindVersion": 1,
            "data": {"protocol": "udp"}, "references": [],
        })
        kind = "inet.applications.ipapp.IpApp"
        module = EngineNode(
            "custom-ipapp", kind, "customIpApp", {}, {},
        )
        protocol = EngineSetting(
            "module", "io.protocol", "udp", module_id=module.identity,
        )
        omit_source = EngineSetting(
            "module", "source.typename", "", module_id=module.identity,
        )
        added = (protocol, omit_source)
        adapter = GraphBindingContract(
            id="test-custom-inet-ipapp",
            inet_version="4.7.0",
            kinds=frozenset({"network.future.ipapp@1"}),
            renderer=lambda d, ir, inv: replace(
                ir, nodes=ir.nodes + (module,),
                settings=ir.settings + added,
            ),
            module_source_contract=lambda d, ir, inv: (module,),
            setting_source_contract=lambda d, ir, inv: added,
            setting_claims=frozenset({"io.protocol", "source.typename"}),
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({kind}),
            module_targets_must_own_facts=True,
        )
        with temporary_source_schema("network.future.ipapp@1", {"protocol": {"type": "string"}}):
            model = compile_document(
                document, INVENTORY, bindings=GRAPH_BINDINGS + (adapter,),
            )
        self.assertIn("inet.applications.ipapp.IpApp", model.ned_source)
        self.assertIn("customIpApp", model.ned_source)
        self.assertIn("customIpApp.io.protocol = ", model.ini_source)
        self.assertIn("customIpApp.source.typename = ", model.ini_source)
        self.assertIn('"udp"', model.ini_source)

        # The product default registry must still reject unimplemented
        # source facts instead of silently adopting this test-only adapter.
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(document, INVENTORY)

        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_SCHEMA"):
            compile_document(
                {"schemaVersion": 1}, INVENTORY, bindings=(adapter,),
            )

    def test_ipapp_reviewed_direct_hierarchy_distinguishes_omitted_module(self):
        from sim.ned_model_contracts import resolve_reviewed_submodules
        owner = "inet.applications.ipapp.IpApp"
        snapshot = resolve_reviewed_submodules(owner, INVENTORY)
        self.assertTrue(snapshot.complete)
        self.assertEqual(len(snapshot.children), 6)
        indexed = {child.slot: child for child in snapshot.children}
        self.assertEqual(indexed["io"].source, "static")
        self.assertEqual(indexed["source"].source, "default")
        for slot in ("tagger", "measurementStarter", "measurementRecorder"):
            with self.subTest(slot=slot):
                child = indexed[slot]
                self.assertTrue(child.present)
                self.assertEqual(child.source, "omitted-fallback")
                self.assertEqual(child.selected_type,
                                 "inet.queueing.common.OmittedPacketFlow")

        modified = resolve_reviewed_submodules(
            owner, INVENTORY,
            selections={"source": "", "sink": "", "tagger": ""},
        )
        children = {child.slot: child for child in modified.children}
        self.assertFalse(children["source"].present)
        self.assertFalse(children["sink"].present)
        self.assertTrue(children["tagger"].present)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_reviewed_submodules(
                owner, INVENTORY, selections={"unknownChild": ""},
            )

    def test_omitted_fallback_depends_on_hash_bound_interface_and_module(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        owner = "inet.applications.ipapp.IpApp"
        interface = "inet.queueing.contract.IPacketFlow"
        fallback = "inet.queueing.common.OmittedPacketFlow"
        for tampered in (interface, fallback):
            with self.subTest(tampered=tampered):
                inventory = copy.deepcopy(INVENTORY)
                declaration = next(
                    x for x in inventory["declarations"] if x["type"] == tampered
                )
                declaration["sourceSha256"] = "0" * 64
                with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
                    resolve_effective_submodule(
                        owner, "tagger", inventory, selected_type="",
                    )

    def test_omitted_typename_does_not_apply_to_conditional_ipapp_source(self):
        from sim.ned_model_contracts import resolve_effective_submodule
        owner = "inet.applications.ipapp.IpApp"
        self.assertFalse(resolve_effective_submodule(
            owner, "source", INVENTORY, selected_type="",
        ).present)
        self.assertTrue(resolve_effective_submodule(
            owner, "tagger", INVENTORY, selected_type="",
        ).present)
        parent = EngineNode("ipapp-omitted-flow", owner, "ipappOmittedFlow", {}, {})
        omit = EngineSetting("module", "tagger.typename", "", module_id=parent.identity)
        validate_profiled_module_effects(
            (parent,), (omit,), (parent,), INVENTORY,
        )
        # The fallback does not magically grant unreviewed NED parameters.
        nested = EngineSetting(
            "module", "tagger.unknownParameter", True, module_id=parent.identity,
        )
        with self.assertRaisesRegex(DocumentError, "INCOMPLETE_NED_CONTRACT"):
            validate_profiled_module_effects(
                (parent,), (omit, nested), (parent,), INVENTORY,
            )

    def test_omitted_flow_is_available_through_source_owned_compiler(self):
        document = typed_ospf_document()
        document["facts"].append({
            "id": "future-omitted-flow", "kind": "network.future.omitted-flow",
            "kindVersion": 1, "data": {}, "references": [],
        })
        node = EngineNode(
            "optional-flow-app", "inet.applications.ipapp.IpApp",
            "optionalFlowApp", {}, {},
        )
        setting = EngineSetting(
            "module", "tagger.typename", "", module_id=node.identity,
        )
        binding = GraphBindingContract(
            id="test-omitted-flow", inet_version="4.7.0",
            kinds=frozenset({"network.future.omitted-flow@1"}),
            renderer=lambda d, ir, inv: replace(
                ir, nodes=ir.nodes + (node,), settings=ir.settings + (setting,),
            ),
            module_source_contract=lambda d, ir, inv: (node,),
            setting_source_contract=lambda d, ir, inv: (setting,),
            setting_claims=frozenset({"tagger.typename"}),
            allowed_setting_scopes=frozenset({"module"}),
            allowed_setting_node_types=frozenset({node.ned_type}),
            module_targets_must_own_facts=True,
        )
        with temporary_source_schema("network.future.omitted-flow@1", {}):
            model = compile_document(
                document, INVENTORY, bindings=GRAPH_BINDINGS + (binding,),
            )
        self.assertIn("optionalFlowApp.tagger.typename", model.ini_source)
        self.assertIn('= ""', model.ini_source)


    def test_inherited_standardhost_app_vector_is_pinned_and_heterogeneous(self):
        from sim.ned_model_contracts import resolve_reviewed_vector_submodules
        resolved = resolve_reviewed_vector_submodules(
            "inet.node.inet.StandardHost", "app", 2,
            {0: "IpApp", 1: "inet.applications.common.SinkApp"}, INVENTORY,
        )
        self.assertEqual(
            [child.selected_type for child in resolved],
            ["inet.applications.ipapp.IpApp", "inet.applications.common.SinkApp"],
        )
        self.assertEqual(
            [(child.slot, child.index) for child in resolved],
            [("app", 0), ("app", 1)],
        )
        self.assertEqual(
            resolve_reviewed_vector_submodules(
                "inet.node.inet.StandardHost", "app", 0, {}, INVENTORY,
            ),
            (),
        )

    def test_vector_index_has_one_pass_and_no_cross_call_cache(self):
        from sim.ned_model_contracts import resolve_reviewed_vector_submodules

        class Counted(list):
            scans = 0

            def __iter__(self):
                self.scans += 1
                return super().__iter__()

        inventory = copy.deepcopy(INVENTORY)
        ping = next(item for item in inventory["declarations"]
                    if item["type"] == "inet.applications.pingapp.PingApp")
        declarations = Counted(inventory["declarations"])
        inventory["declarations"] = declarations
        args = ("inet.node.inet.StandardHost", "app", 256,
                dict.fromkeys(range(256), "PingApp"), inventory)
        self.assertEqual(len(resolve_reviewed_vector_submodules(*args)), 256)
        self.assertEqual(declarations.scans, 1)
        ping["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            resolve_reviewed_vector_submodules(*args)
        self.assertEqual(declarations.scans, 2)

    def test_inherited_vector_refuses_holes_bad_type_and_unknown_owner(self):
        from sim.ned_model_contracts import resolve_reviewed_vector_submodules
        cases = (
            (2, {0: "IpApp"}, "INVALID_SUBMODULE_VECTOR"),
            (1, {1: "IpApp"}, "INVALID_SUBMODULE_VECTOR"),
            (1, {True: "IpApp"}, "INVALID_SUBMODULE_VECTOR"),
            (1, {0: ""}, "INVALID_SUBMODULE_VECTOR"),
            (1, {0: "inet.node.inet.StandardHost"}, "NOT_SEMANTICALLY_BOUND"),
            (-1, {}, "INVALID_SUBMODULE_VECTOR"),
            (True, {}, "INVALID_SUBMODULE_VECTOR"),
            (257, {}, "INVALID_SUBMODULE_VECTOR"),
        )
        for size, names, error in cases:
            with self.subTest(size=size, names=names):
                with self.assertRaisesRegex(DocumentError, error):
                    resolve_reviewed_vector_submodules(
                        "inet.node.inet.StandardHost", "app",
                        size, names, INVENTORY,
                    )
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            resolve_reviewed_vector_submodules(
                "inet.applications.ipapp.IpApp", "app", 0, {}, INVENTORY,
            )

    def test_inherited_vector_source_chain_and_interface_hashes_must_match(self):
        from sim.ned_model_contracts import resolve_reviewed_vector_submodules
        for tampered in (
            "inet.node.inet.StandardHost",
            "inet.node.base.ApplicationLayerNodeBase",
            "inet.applications.contract.IApp",
        ):
            with self.subTest(tampered=tampered):
                changed = copy.deepcopy(INVENTORY)
                item = next(
                    x for x in changed["declarations"] if x["type"] == tampered
                )
                item["sourceSha256"] = "0" * 64
                with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
                    resolve_reviewed_vector_submodules(
                        "inet.node.inet.StandardHost", "app",
                        1, {0: "IpApp"}, changed,
                    )

    def test_typed_parameters_of_source_created_modules(self):
        kind = "inet.networklayer.configurator.ipv6.Ipv6NetworkConfigurator"
        valid = EngineNode("typed-ipv6", kind, "typedIpv6", {},
                           {"minLinkWeight": 0.1, "dumpRoutes": True})
        validate_profiled_module_effects((valid,), (), (valid,), INVENTORY)
        for bad_parameters in (
            {"dumpRoutes": 1}, {"unknown": 2},
            {"config": "<config/>"}, {"minLinkWeight": False},
        ):
            with self.subTest(parameters=bad_parameters):
                with self.assertRaisesRegex(
                        DocumentError, "INVALID_NED_PARAMETER|NOT_SEMANTICALLY_BOUND"):
                    changed = replace(valid, parameters=bad_parameters)
                    validate_profiled_module_effects((changed,), (), (changed,), INVENTORY)
        good_xml = replace(valid, parameters={
            "config": {"type": "xml", "value": "<config/>"},
        })
        validate_profiled_module_effects((good_xml,), (), (good_xml,), INVENTORY)


if __name__ == "__main__":
    unittest.main()
