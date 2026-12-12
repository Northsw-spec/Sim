from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities" / "inet-4.7.0.json").read_text(encoding="utf-8"))


def load_fixture(name: str) -> dict:
    return json.loads((ROOT / "tests" / "fixtures" / "g2" / name).read_text(encoding="utf-8"))


class DomainAndCompilerTests(unittest.TestCase):
    def test_inventory_is_discovery_only(self):
        self.assertEqual(INVENTORY["inet"]["declarationCount"], 1274)
        self.assertEqual(INVENTORY["inet"]["sourceRoot"], "INET_ROOT")
        self.assertTrue(all(entry["status"] == "DISCOVERED_UPSTREAM" for entry in INVENTORY["declarations"]))
        self.assertTrue(all(entry["productBinding"] is None for entry in INVENTORY["declarations"]))
        self.assertEqual(
            [entry["type"] for entry in INVENTORY["productModules"]],
            ["sim.observers.StpResultRecorder",
             "sim.observers.CheckedDhcpServer",
             "sim.observers.Rfc2131DhcpClient"],
        )
        self.assertTrue(all(entry["status"] == "BINDING_IMPLEMENTED"
                            and entry["engineStatus"] == "ENGINE_REVALIDATION_REQUIRED"
                            for entry in INVENTORY["productModules"]))
        self.assertEqual(INVENTORY["productModules"][0]["status"], "BINDING_IMPLEMENTED")
        self.assertEqual(INVENTORY["productModules"][0]["engineStatus"], "ENGINE_REVALIDATION_REQUIRED")

    def test_module_and_pattern_cannot_emit_the_same_ini_key(self):
        # Both declarations pass source-level (scope, target, key)
        # uniqueness: only the real NED module name reveals the collision.
        from sim.engine_ir import EngineIR
        from sim.semantic_v3 import migrate_v1_to_v3

        original = load_fixture("direct-hosts.json")
        paths = EngineIR.from_legacy(original).resolved_ned_names()[2]
        same_key_pattern = "*." + paths["host-a"]
        for schema in (1, 3):
            source = (copy.deepcopy(original) if schema == 1
                      else migrate_v1_to_v3(original, INVENTORY))
            settings = (source["settings"] if schema == 1
                        else source["inetOverrides"]["settings"])
            if schema == 3:
                # A migrated v1 graph cannot execute its untyped legacy
                # configurator XML. Remove that unrelated invalid override,
                # as the established v3 ingress contract requires, so
                # the alias test reaches the intended compiler boundary.
                settings[:] = [
                    row for row in settings
                    if not (row["scope"] == "module"
                            and row["path"] == "config")
                ]
            settings.append({
                "scope": "pattern", "pattern": same_key_pattern,
                "path": "numApps", "value": 0,
            })
            with self.subTest(schema=schema):
                # Verify this is a compiler alias, not a document
                # duplicate or an unsupported source binding.
                self.assertEqual(validate_document(source, INVENTORY), source)
                with self.assertRaisesRegex(DocumentError,
                                            "DUPLICATE_SETTING"):
                    compile_document(source, INVENTORY)

    def test_noncolliding_scoped_ini_keys_compile_without_restriction(self):
        # Host A and B have identical parameter *names*, but different
        # resolved NED module paths; they must remain independent.
        from sim.engine_ir import EngineIR
        source = load_fixture("direct-hosts.json")
        names = EngineIR.from_legacy(source).resolved_ned_names()[2]
        compiled = compile_document(source, INVENTORY)
        self.assertNotEqual(names["host-a"], names["host-b"])
        for host in ("host-a", "host-b"):
            key = "*." + names[host] + ".numApps = "
            self.assertIn(key, compiled.ini_source)
        self.assertEqual(compiled.ini_source.count(".numApps = "), 2)

    def test_ini_wildcard_precedence_is_explicit_and_deterministic(self):
        # OMNeT++ 6.4 chooses the first matching INI wildcard. An
        # alphabetical sort used to emit **.numApps before a concrete
        # *.host.numApps, silently reversing intended priority.
        from sim.engine_ir import EngineIR
        original = load_fixture("direct-hosts.json")
        source = copy.deepcopy(original)
        source["settings"].extend([
            {"scope": "pattern", "pattern": "**",
             "path": "numApps", "value": 0},
            {"scope": "pattern", "pattern": "*.preferred",
             "path": "numApps", "value": 2},
        ])
        result = compile_document(source, INVENTORY)
        host_path = EngineIR.from_legacy(source).resolved_ned_names()[2]["host-a"]
        lines = result.ini_source.splitlines()
        explicit = "*." + host_path + ".numApps = 1"
        narrower = "*.preferred.numApps = 2"
        universal = "**.numApps = 0"
        self.assertIn(explicit, lines)
        self.assertIn(narrower, lines)
        self.assertIn(universal, lines)
        self.assertLess(lines.index(explicit), lines.index(narrower))
        self.assertLess(lines.index(narrower), lines.index(universal))
        # Source order is not authority for the generated canonical INI.
        reversed_source = copy.deepcopy(source)
        reversed_source["settings"].reverse()
        reordered = compile_document(reversed_source, INVENTORY)
        # v1 legacy network type names are source-hash-sensitive, so
        # compare the INI parameter records rather than [General] network.
        emitted = lambda value: [
            row for row in value.ini_source.splitlines()
            if row.endswith(".numApps = 1")
            or row in {narrower, universal}
        ]
        self.assertEqual(emitted(result), emitted(reordered))

    def test_module_settings_sort_before_broad_universal_pattern(self):
        # Prefix target '*' has no bearing on protocol semantics: only
        # precedence class matters. Do not let a catch-all match first.
        # The canonical fixture already contains **.fcsMode. Reuse it:
        # adding a second identical wildcard would correctly fail as
        # DUPLICATE_SETTING, masking the precedence regression.
        doc = load_fixture("direct-hosts.json")
        result = compile_document(doc, INVENTORY)
        self.assertIn("**.fcsMode = \"computed\"", result.ini_source)
        self.assertLess(
            result.ini_source.index("*."),
            result.ini_source.index("**.fcsMode"),
        )

    def test_two_different_topologies_compile_deterministically(self):
        direct = load_fixture("direct-hosts.json")
        switched = load_fixture("switched-hosts.json")
        first = compile_document(direct, INVENTORY)
        second = compile_document(direct, INVENTORY)
        third = compile_document(switched, INVENTORY)
        self.assertEqual((first.ned_source, first.ini_source), (second.ned_source, second.ini_source))
        self.assertNotEqual(first.network_type, third.network_type)
        self.assertIn("inet.node.ethernet.Eth100M", first.ned_source)
        self.assertIn("inet.node.ethernet.EthernetSwitch", third.ned_source)
        self.assertIn("gates:\n                ethg[2];", third.ned_source)
        self.assertIn("output-vectors-memory-limit = 16MiB", first.ini_source)
        self.assertIn("**.vector-buffer = 4KiB", first.ini_source)
        self.assertEqual(first.status, "GENERATED_NOT_RUN")

    def test_product_owned_stp_observer_compiles_as_separate_versioned_module(self):
        fixture = json.loads((ROOT / "tests/fixtures/g3/rstp-ring.json").read_text(encoding="utf-8"))
        compiled = compile_document(fixture, INVENTORY)
        self.assertIn("import sim.observers.StpResultRecorder;", compiled.ned_source)
        self.assertIn("stpObserver: StpResultRecorder", compiled.ned_source)
        self.assertEqual(compiled.status, "GENERATED_NOT_RUN")

    def test_module_identity_and_xml_references_are_not_user_text(self):
        document = load_fixture("direct-hosts.json")
        compiled = compile_document(document, INVENTORY)
        generated = compiled.module_names["host-a"]
        self.assertRegex(generated, r"^m_[0-9a-f]{12}$")
        self.assertIn(f"hosts='{generated}'", compiled.ini_source)
        self.assertNotIn("host-a", compiled.ned_source)

    def test_coordinate_fields_are_rejected_from_network_facts(self):
        document = load_fixture("direct-hosts.json")
        document["modules"][0]["x"] = 10
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "LAYOUT_IN_NETWORK_FACTS")

    def test_unknown_module_fails_closed_before_compilation(self):
        document = load_fixture("direct-hosts.json")
        document["modules"][0]["nedType"] = "inet.node.inet.NotInstalled"
        with self.assertRaises(DocumentError) as caught:
            compile_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "UNSUPPORTED_MODEL")

    def test_out_of_range_port_is_rejected(self):
        document = load_fixture("direct-hosts.json")
        document["links"][0]["source"]["index"] = 1
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "GATE_OUT_OF_RANGE")

    def test_duplicate_gate_connection_is_rejected(self):
        document = load_fixture("switched-hosts.json")
        second_link = copy.deepcopy(document["links"][0])
        second_link["id"] = "duplicate-port"
        second_link["source"]["moduleId"] = "endpoint-right"
        document["links"].append(second_link)
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "GATE_ALREADY_CONNECTED")

    def test_unsafe_xml_references_are_rejected(self):
        document = load_fixture("direct-hosts.json")
        document["settings"][0]["value"]["value"] = "<!DOCTYPE config SYSTEM 'file:///etc/passwd'>"
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "UNSAFE_XML_VALUE")

    def test_typed_maps_and_lists_compile_as_data_not_strings(self):
        document = load_fixture("direct-hosts.json")
        document["settings"].append({
            "scope": "pattern",
            "pattern": "**",
            "path": "bridging.vlanPolicy.inboundFilter.acceptedVlanIds",
            "value": {"type": "map", "value": {"eth0": [42], "eth1": [-1, 42]}},
        })
        compiled = compile_document(document, INVENTORY)
        self.assertIn('**.bridging.vlanPolicy.inboundFilter.acceptedVlanIds = {"eth0" : [42], "eth1" : [-1, 42]}', compiled.ini_source)

    def test_global_ini_settings_are_not_scoped_to_network_modules(self):
        document = load_fixture("direct-hosts.json")
        document["settings"].append({
            "scope": "global",
            "path": "cmdenv-log-level",
            "value": "debug",
        })
        compiled = compile_document(document, INVENTORY)
        self.assertIn('cmdenv-log-level = "debug"', compiled.ini_source)
        self.assertNotIn("**.cmdenv-log-level", compiled.ini_source)

    def test_project_ini_cannot_override_engine_owned_loader_or_output_paths(self):
        for path in (
            "load-libs", "ned-path", "output-scalar-file", "**.sim-time-limit", "result-dir",
        ):
            with self.subTest(path=path):
                document = load_fixture("direct-hosts.json")
                document["settings"].append({"scope": "global", "path": path, "value": "outside"})
                with self.assertRaises(DocumentError) as caught:
                    validate_document(document, INVENTORY)
                self.assertEqual(caught.exception.code, "UNSAFE_INI_SETTING")

    def test_compiler_owns_output_vector_memory_settings_without_destroying_imported_data(self):
        for scope, extra in (
            ("global", {}), ("pattern", {"pattern": "**"}),
        ):
            for path in ("vector-buffer", "output-vectors-memory-limit"):
                with self.subTest(scope=scope, path=path):
                    document = load_fixture("direct-hosts.json")
                    document["settings"].append({
                        "scope": scope, **extra, "path": path, "value": "1GiB",
                    })
                    validate_document(document, INVENTORY)
                    with self.assertRaises(DocumentError) as caught:
                        compile_document(document, INVENTORY)
                    self.assertEqual(caught.exception.code, "UNSAFE_INI_SETTING")

    def test_invalid_typed_map_fails_closed(self):
        document = load_fixture("direct-hosts.json")
        document["settings"].append({
            "scope": "pattern",
            "pattern": "**",
            "path": "some.parameter",
            "value": {"type": "map", "value": {"eth0": object()}},
        })
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "INVALID_VALUE")

    def test_unsupported_field_is_not_silently_ignored(self):
        document = load_fixture("direct-hosts.json")
        document["modules"][0]["pretendSupported"] = True
        with self.assertRaises(DocumentError) as caught:
            validate_document(document, INVENTORY)
        self.assertEqual(caught.exception.code, "UNKNOWN_FIELD")

    def test_gate_size_billion_fails_fast_in_source_domain(self):
        from sim.domain import validate_document, DocumentError
        original = json.loads((ROOT / "tests/fixtures/g2/direct-hosts.json").read_text(encoding="utf-8"))
        original["modules"][0]["gateSizes"]["ethg"] = 10 ** 12
        with self.assertRaisesRegex(DocumentError, "RESOURCE_LIMIT"):
            validate_document(original, INVENTORY)


if __name__ == "__main__":
    unittest.main()
