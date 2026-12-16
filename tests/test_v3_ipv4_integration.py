"""Direct v3 source regression for all nine pinned IPv4/static-route oracles."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_readiness import engine_binding_readiness
from tools.typed_v3_ipv4_fixture import (
    two_router_document, three_router_document, traffic_document, port_id,
)
from tools.run_v3_ipv4_integration import _case_documents, _source_negative_checks, _model_only_route_dump_cases

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def facts(document, kind):
    return [row for row in document["facts"] if row["kind"] == kind]


class DirectV3Ipv4IntegrationTests(unittest.TestCase):
    def test_native_suite_and_fixture_do_not_invoke_historical_migration(self):
        for path in ("tools/typed_v3_ipv4_fixture.py", "tools/run_v3_ipv4_integration.py",
                     "tools/typed_v3_icmp_fixture.py"):
            with self.subTest(path=path):
                source = (ROOT / path).read_text(encoding="utf-8")
                self.assertNotIn("migrate_v1_to_v3", source)
                self.assertNotIn("migrate_v2_to_v3", source)
                self.assertNotIn("run_typed_v2_integration", source)

    def test_model_only_diagnostic_controls_do_not_author_network_facts(self):
        positive, negative = _model_only_route_dump_cases()
        for source in (positive, negative):
            self.assertEqual(source["facts"], [])
            cfg = next(row for row in source["elements"] if row["id"] == "configurator")
            params = cfg["properties"]["binding"]["parameters"]
            self.assertIs(params["assignAddresses"], False)
            self.assertIs(params["addStaticRoutes"], False)
            compiled = compile_document(source, INVENTORY)
            self.assertEqual(compiled.ini_source.count("cmdenv-express-mode = false"), 1)
            self.assertNotIn(".config = xml(", compiled.ini_source)
        self.assertEqual(positive["id"], negative["id"])
        self.assertEqual(positive["simulation"], negative["simulation"])
        self.assertEqual(positive["relations"], negative["relations"])

    def test_all_nine_source_documents_validate_and_compile_without_a_v2_bridge(self):
        cases = _case_documents()
        self.assertEqual(len(cases), 8)
        self.assertEqual(sum(bool(reachable) for _, _, reachable in cases), 4)
        for name, document, _ in [*cases, ("typed-traffic", traffic_document(), True)]:
            with self.subTest(name=name):
                self.assertEqual(document["schemaVersion"], 3)
                self.assertNotIn("migrationMetadata", document)
                self.assertNotIn("devices", document)
                self.assertNotIn("staticRoutes", document)
                self.assertEqual(validate_document(document, INVENTORY), document)
                generated = compile_document(document, INVENTORY)
                self.assertEqual(
                    set(generated.module_names),
                    {row["id"] for row in document["elements"] if row["kind"] == "network.device"},
                )
                self.assertIn("addStaticRoutes = false", generated.ini_source)

    def test_ipv4_topologies_and_native_observation_contract(self):
        two = two_router_document()
        self.assertEqual(len(facts(two, "network.ipv4.address")), 6)
        self.assertEqual(len(facts(two, "network.ipv4.static-route")), 4)
        cfg = next(row for row in two["elements"] if row["id"] == "configurator")
        self.assertEqual(cfg["properties"]["binding"]["nedName"], "cfgConfigurator")
        self.assertIs(cfg["properties"]["binding"]["parameters"]["addStaticRoutes"], False)
        self.assertFalse(any(s["path"] == "config" for s in two["inetOverrides"]["settings"]))
        three = three_router_document(destination="10.2.0.2")
        router = next(row for row in three["elements"] if row["id"] == "router-b")
        self.assertEqual(router["properties"]["binding"]["gateSizes"]["ethg"], 3)
        self.assertIn(port_id("router-b", 2),
                      {row["id"] for row in three["elements"]})
        self.assertEqual(
            next(row for row in facts(three, "network.ipv4.static-route")
                 if row["id"] == "b-to-d-subnet")["data"]["nextHop"], "10.23.0.3",
        )

    def test_causal_route_repair_only_changes_one_route(self):
        cases = _case_documents()
        missing, irrelevant, repaired = [doc for _, doc, _ in cases[3:6]]
        self.assertEqual(missing["id"], irrelevant["id"])
        self.assertEqual(missing["id"], repaired["id"])
        self.assertEqual(missing["simulation"], repaired["simulation"])
        self.assertEqual(missing["elements"], repaired["elements"])
        self.assertEqual(missing["relations"], repaired["relations"])
        self.assertEqual(missing["inetOverrides"], repaired["inetOverrides"])
        self.assertEqual(irrelevant["facts"], missing["facts"])
        extra = [row for row in repaired["facts"] if row not in missing["facts"]]
        self.assertEqual(len(extra), 1)
        self.assertEqual(extra[0]["id"], "router-a-right-net")
        self.assertEqual(len(repaired["facts"]), len(missing["facts"]) + 1)
        self.assertNotEqual(irrelevant["inetOverrides"], missing["inetOverrides"])

    def test_all_four_negative_source_controls_and_runner_owned_guard(self):
        self.assertEqual(
            {row["id"]: row["code"] for row in _source_negative_checks(INVENTORY)},
            {
                "bad-address-mask": "INVALID_FACT_VALUE",
                "wrong-owner-egress": "INVALID_FACT_REFERENCE",
                "competing-configurator-override": "DUPLICATE_SEMANTIC_AUTHORITY",
                "competing-node-configurator-binding": "DUPLICATE_SEMANTIC_AUTHORITY",
            },
        )
        doc = two_router_document("typed-v3-resource-override")
        doc["inetOverrides"]["settings"].append({
            "scope": "pattern", "pattern": "**", "path": "vector-buffer", "value": "1GiB",
        })
        readiness = engine_binding_readiness(doc, INVENTORY)
        self.assertFalse(readiness["engineCompilable"])
        self.assertEqual(readiness["engineBlocker"]["code"], "UNSAFE_INI_SETTING")
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            compile_document(doc, INVENTORY)

    def test_ninth_case_binds_actual_icmp_v3_fact(self):
        document = traffic_document()
        probes = facts(document, "network.traffic.icmp")
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0]["kindVersion"], 2)
        self.assertEqual(probes[0]["ownerId"], "host-a")
        self.assertEqual(probes[0]["data"]["destinationAddress"], "192.168.2.2")
        self.assertFalse(any(
            row["scope"] == "module" and row.get("moduleId") == "host-a"
            and (row["path"] == "numApps" or row["path"].startswith("app["))
            for row in document["inetOverrides"]["settings"]
        ))


if __name__ == "__main__":
    unittest.main()
