from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_ir import EngineIR
from tools.typed_v3_stp_fixture import typed_stp_document

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def load_fixture(name: str) -> dict:
    return json.loads((ROOT / "tests/fixtures/v3/scenarios/g2" / name).read_text(encoding="utf-8"))


def generic_ini_fixture() -> dict:
    """Keep generic INI precedence tests independent of typed ICMP ownership."""
    document = load_fixture("direct-hosts.json")
    document["facts"] = [fact for fact in document["facts"]
                         if fact["kind"] != "network.traffic.icmp"]
    return document


def device(document: dict, identity: str) -> dict:
    return next(item for item in document["elements"]
                if item["kind"] == "network.device" and item["id"] == identity)


class DomainAndCompilerTests(unittest.TestCase):
    def test_inventory_is_discovery_only(self):
        self.assertEqual(INVENTORY["inet"]["declarationCount"], 1274)
        self.assertEqual(INVENTORY["inet"]["sourceRoot"], "INET_ROOT")
        self.assertTrue(all(entry["status"] == "DISCOVERED_UPSTREAM" for entry in INVENTORY["declarations"]))
        self.assertTrue(all(entry["productBinding"] is None for entry in INVENTORY["declarations"]))
        self.assertEqual([entry["type"] for entry in INVENTORY["productModules"]],
                         ["sim.observers.SimVxlan", "sim.observers.SimIpfix", "sim.observers.SimBfd",
                          "sim.observers.SimControlPort", "sim.observers.SimDhcpv6Information",
                          "sim.observers.StpResultRecorder",
                          "sim.observers.CheckedDhcpServer",
                          "sim.observers.Rfc2131DhcpClient",
                          "sim.observers.SimDhcpv6IaNa", "sim.observers.SimIpv6NetworkLayer",
                          "sim.observers.SimIpv6NeighbourDiscovery",
                          "sim.observers.SimSnmp", "sim.observers.SimSyslog", "sim.observers.SimNtp", "sim.observers.SimTftp", "sim.observers.SimDns", "sim.observers.SimRipng", "sim.observers.SimMrpRelay"])

    def test_module_and_pattern_cannot_emit_the_same_ini_key(self):
        source = generic_ini_fixture()
        names = EngineIR.from_graph(source).resolved_ned_names()[2]
        settings = source["inetOverrides"]["settings"]
        settings.extend([
            {"scope": "module", "moduleId": "host-a", "path": "numApps", "value": 2},
            {
                "scope": "pattern", "pattern": "*." + names["host-a"],
                "path": "numApps", "value": 0,
            },
        ])
        self.assertEqual(validate_document(source, INVENTORY), source)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SETTING"):
            compile_document(source, INVENTORY)

    def test_noncolliding_scoped_ini_keys_compile(self):
        source = generic_ini_fixture()
        names = EngineIR.from_graph(source).resolved_ned_names()[2]
        source["inetOverrides"]["settings"].extend([
            {"scope": "module", "moduleId": "host-a", "path": "numApps", "value": 1},
            {"scope": "module", "moduleId": "host-b", "path": "numApps", "value": 0},
        ])
        compiled = compile_document(source, INVENTORY)
        self.assertNotEqual(names["host-a"], names["host-b"])
        self.assertIn("*." + names["host-a"] + ".numApps = 1", compiled.ini_source)
        self.assertIn("*." + names["host-b"] + ".numApps = 0", compiled.ini_source)

    def test_ini_wildcard_precedence_is_deterministic(self):
        source = generic_ini_fixture()
        source["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "host-a", "path": "numApps", "value": 1,
        })
        source["inetOverrides"]["settings"].extend([
            {"scope": "pattern", "pattern": "**", "path": "numApps", "value": 0},
            {"scope": "pattern", "pattern": "*.preferred", "path": "numApps", "value": 2},
        ])
        first = compile_document(source, INVENTORY)
        reordered = copy.deepcopy(source)
        reordered["inetOverrides"]["settings"].reverse()
        second = compile_document(reordered, INVENTORY)
        self.assertEqual(first.ini_source, second.ini_source)
        lines = first.ini_source.splitlines()
        self.assertLess(lines.index("*.HHosta.numApps = 1"), lines.index("*.preferred.numApps = 2"))
        self.assertLess(lines.index("*.preferred.numApps = 2"), lines.index("**.numApps = 0"))

    def test_module_ini_precedes_broad_universal_pattern(self):
        source = generic_ini_fixture()
        settings = source["inetOverrides"]["settings"]
        settings[:] = [setting for setting in settings if setting["path"] != "fcsMode"]
        settings.append({
            "scope": "module", "moduleId": "host-a", "path": "fcsMode", "value": "strict",
        })
        source["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "fcsMode", "value": "declared",
        })
        compiled = compile_document(source, INVENTORY)
        lines = compiled.ini_source.splitlines()
        self.assertLess(lines.index("*.HHosta.fcsMode = \"strict\""),
                        lines.index("**.fcsMode = \"declared\""))

    def test_two_direct_v3_topologies_compile_deterministically(self):
        direct = load_fixture("direct-hosts.json")
        switched = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/switched-hosts.json").read_text(encoding="utf-8"))
        first = compile_document(direct, INVENTORY)
        second = compile_document(copy.deepcopy(direct), INVENTORY)
        third = compile_document(switched, INVENTORY)
        self.assertEqual((first.ned_source, first.ini_source), (second.ned_source, second.ini_source))
        self.assertNotEqual(first.network_type, third.network_type)
        self.assertIn("inet.node.ethernet.Eth100M", first.ned_source)
        self.assertIn("inet.node.ethernet.EthernetSwitch", third.ned_source)
        self.assertIn("ethg[2]", third.ned_source)
        self.assertIn("output-vectors-memory-limit = 16MiB", first.ini_source)
        self.assertIn("**.vector-buffer = 4KiB", first.ini_source)
        self.assertEqual(first.status, "GENERATED_NOT_RUN")

    def test_product_owned_stp_observer_compiles_from_direct_v3(self):
        compiled = compile_document(typed_stp_document(), INVENTORY)
        self.assertIn("import sim.observers.StpResultRecorder;", compiled.ned_source)
        self.assertIn("stpObserver: StpResultRecorder", compiled.ned_source)
        self.assertEqual(compiled.status, "GENERATED_NOT_RUN")

    def test_module_identity_and_xml_references_use_rendered_names(self):
        document = load_fixture("direct-hosts.json")
        device(document, "host-a")["properties"]["binding"].pop("nedName")
        compiled = compile_document(document, INVENTORY)
        generated = compiled.module_names["host-a"]
        self.assertRegex(generated, r"^m_[0-9a-f]{12}$")
        self.assertIn(f'hosts=\\"{generated}\\"', compiled.ini_source)
        self.assertNotIn("host-a", compiled.ned_source)

    def test_layout_coordinates_are_not_accepted_as_network_binding_facts(self):
        document = load_fixture("direct-hosts.json")
        device(document, "host-a")["properties"]["binding"]["x"] = 10
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "INVALID_BINDING")

    def test_unknown_module_fails_closed_before_compilation(self):
        document = load_fixture("direct-hosts.json")
        device(document, "host-a")["properties"]["binding"]["nedType"] = "inet.node.inet.NotInstalled"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_MODEL"):
            compile_document(document, INVENTORY)

    def test_out_of_range_port_is_rejected(self):
        document = load_fixture("direct-hosts.json")
        port = next(item for item in document["elements"] if item["id"] == "if-host-a-eth0")
        port["properties"]["binding"]["index"] = 1
        with self.assertRaisesRegex(DocumentError, "UNBOUND_INTERFACE"):
            validate_document(document, INVENTORY)

    def test_duplicate_gate_connection_is_rejected(self):
        document = json.loads((ROOT / "tests/fixtures/v3/scenarios/g2/switched-hosts.json").read_text(encoding="utf-8"))
        relation = copy.deepcopy(next(item for item in document["relations"]
                                      if item["kind"] == "network.physical-link"))
        relation["id"] = "duplicate-port"
        document["relations"].append(relation)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_INTERFACE_LINK"):
            validate_document(document, INVENTORY)

    def test_unsafe_xml_references_are_rejected(self):
        document = load_fixture("direct-hosts.json")
        document["inetOverrides"]["settings"].append({
            "scope": "module", "moduleId": "configurator", "path": "config",
            "value": {"type": "xml", "value": "<!DOCTYPE config SYSTEM 'file:///etc/passwd'>"},
        })
        with self.assertRaisesRegex(DocumentError, "UNSAFE_XML_VALUE"):
            validate_document(document, INVENTORY)

    def test_typed_maps_and_lists_compile_as_data_not_strings(self):
        document = load_fixture("direct-hosts.json")
        document["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**",
            "path": "bridging.vlanPolicy.inboundFilter.acceptedVlanIds",
            "value": {"type": "map", "value": {"eth0": [42], "eth1": [-1, 42]}},
        })
        compiled = compile_document(document, INVENTORY)
        self.assertIn('**.bridging.vlanPolicy.inboundFilter.acceptedVlanIds = {"eth0" : [42], "eth1" : [-1, 42]}',
                      compiled.ini_source)

    def test_global_ini_settings_are_not_scoped_to_network_modules(self):
        document = load_fixture("direct-hosts.json")
        document["inetOverrides"]["settings"].append({
            "scope": "global", "path": "cmdenv-log-level", "value": "debug",
        })
        compiled = compile_document(document, INVENTORY)
        self.assertIn('cmdenv-log-level = "debug"', compiled.ini_source)
        self.assertNotIn("**.cmdenv-log-level", compiled.ini_source)

    def test_native_route_dump_is_retained_in_runner_log(self):
        document = load_fixture("direct-hosts.json")
        compiled = compile_document(document, INVENTORY)
        self.assertEqual(compiled.ini_source.count("cmdenv-express-mode = false"), 1)

        # An explicit, correctly scoped request is preserved without a duplicate.
        document["inetOverrides"]["settings"].append({
            "scope": "global", "path": "cmdenv-express-mode", "value": False,
        })
        compiled = compile_document(document, INVENTORY)
        self.assertEqual(compiled.ini_source.count("cmdenv-express-mode = false"), 1)

    def test_explicit_configurator_without_protocol_facts_retains_native_dump(self):
        document = load_fixture("direct-hosts.json")
        document["facts"] = []
        compiled = compile_document(document, INVENTORY)
        self.assertIn("dumpRoutes = true", compiled.ned_source)
        self.assertEqual(compiled.ini_source.count("cmdenv-express-mode = false"), 1)
        # Model activation must not synthesize the typed IPv4 projection.
        self.assertNotIn(".config = xml(", compiled.ini_source)
        self.assertNotIn(".assignAddresses = true", compiled.ini_source)
        self.assertNotIn(".addManualRoutes = true", compiled.ini_source)
        self.assertNotIn("ipv4.configurator.networkConfiguratorModule", compiled.ini_source)

        document["inetOverrides"]["settings"].append(
            {"scope": "global", "path": "cmdenv-express-mode", "value": False}
        )
        self.assertEqual(compile_document(document, INVENTORY).ini_source.count(
            "cmdenv-express-mode = false"), 1)
        document["inetOverrides"]["settings"][-1]["value"] = True
        with self.assertRaisesRegex(DocumentError, "ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING"):
            compile_document(document, INVENTORY)

    def test_model_only_dump_false_and_conflicting_override(self):
        document = load_fixture("direct-hosts.json")
        document["facts"] = []
        parameters = next(
            item["properties"]["binding"]["parameters"]
            for item in document["elements"] if item["id"] == "configurator"
        )
        parameters["dumpRoutes"] = False
        self.assertNotIn("cmdenv-express-mode", compile_document(document, INVENTORY).ini_source)
        setting = {"scope": "module", "moduleId": "configurator",
                   "path": "dumpRoutes", "value": True}
        document["inetOverrides"]["settings"].append(setting)
        with self.assertRaisesRegex(DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY"):
            compile_document(document, INVENTORY)
        del parameters["dumpRoutes"]
        self.assertEqual(compile_document(document, INVENTORY).ini_source.count(
            "cmdenv-express-mode = false"), 1)

    def test_native_route_dump_rejects_suppressed_or_ambiguous_logging(self):
        for setting in (
            {"scope": "global", "path": "cmdenv-express-mode", "value": True},
            {"scope": "pattern", "pattern": "**", "path": "cmdenv-express-mode", "value": False},
        ):
            with self.subTest(setting=setting):
                document = load_fixture("direct-hosts.json")
                document["inetOverrides"]["settings"].append(setting)
                with self.assertRaisesRegex(
                    DocumentError, "ROUTE_DUMP_REQUIRES_VERBOSE_LOGGING",
                ):
                    compile_document(document, INVENTORY)

    def test_native_route_dump_rejects_conflicting_module_and_pattern_overrides(self):
        cases = (
            {"scope": "module", "moduleId": "configurator",
             "path": "dumpRoutes", "value": False},
            {"scope": "pattern", "pattern": "**",
             "path": "dumpRoutes", "value": True},
        )
        for setting in cases:
            with self.subTest(setting=setting):
                document = load_fixture("direct-hosts.json")
                document["inetOverrides"]["settings"].append(setting)
                with self.assertRaisesRegex(
                    DocumentError, "DUPLICATE_SEMANTIC_AUTHORITY",
                ):
                    compile_document(document, INVENTORY)

    def test_native_route_dump_does_not_change_runs_that_do_not_request_it(self):
        document = load_fixture("direct-hosts.json")
        configurator = next(
            item for item in document["elements"]
            if item.get("id") == "configurator"
        )
        configurator["properties"]["binding"]["parameters"]["dumpRoutes"] = False
        compiled = compile_document(document, INVENTORY)
        self.assertNotIn("cmdenv-express-mode = false", compiled.ini_source)

    def test_project_ini_cannot_override_engine_owned_loader_or_output_paths(self):
        for path in ("load-libs", "ned-path", "output-scalar-file", "**.sim-time-limit", "result-dir"):
            with self.subTest(path=path):
                document = load_fixture("direct-hosts.json")
                document["inetOverrides"]["settings"].append({
                    "scope": "global", "path": path, "value": "outside",
                })
                with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
                    validate_document(document, INVENTORY)

    def test_compiler_owns_output_vector_memory_settings_without_destroying_imported_data(self):
        for scope, extra in (("global", {}), ("pattern", {"pattern": "**"})):
            for path in ("vector-buffer", "output-vectors-memory-limit"):
                with self.subTest(scope=scope, path=path):
                    document = load_fixture("direct-hosts.json")
                    document["inetOverrides"]["settings"].append({
                        "scope": scope, **extra, "path": path, "value": "1GiB",
                    })
                    validate_document(document, INVENTORY)
                    with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
                        compile_document(document, INVENTORY)

    def test_invalid_typed_map_fails_closed(self):
        document = load_fixture("direct-hosts.json")
        document["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "some.parameter",
            "value": {"type": "map", "value": {"eth0": object()}},
        })
        with self.assertRaisesRegex(DocumentError, "INVALID_VALUE"):
            validate_document(document, INVENTORY)

    def test_unsupported_field_is_not_silently_ignored(self):
        document = load_fixture("direct-hosts.json")
        device(document, "host-a")["properties"]["binding"]["pretendSupported"] = True
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "INVALID_BINDING")

    def test_huge_gate_size_fails_fast_in_source_domain(self):
        document = load_fixture("direct-hosts.json")
        device(document, "host-a")["properties"]["binding"]["gateSizes"]["ethg"] = 10 ** 12
        with self.assertRaisesRegex(DocumentError, "INVALID_GATE"):
            validate_document(document, INVENTORY)


if __name__ == "__main__":
    unittest.main()
