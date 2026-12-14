"""DHCPv4 source architecture tests; NOT proof of INET packet execution."""
from __future__ import annotations

from dataclasses import replace
import copy
import json
from pathlib import Path
import unittest

from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.engine_readiness import engine_binding_readiness
from sim.dhcp_source_contracts import CLIENT, SERVER, plan_dhcp_source
from sim.source_semantic_contracts import (
    SOURCE_SEMANTIC_CONTRACTS, SourceSemanticContract,
    validate_source_semantic_contracts,
)
from tools.typed_v3_dhcp_product_fixture import typed_v3_dhcp_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text())
CAT = json.loads((ROOT / "capabilities/fact-model-v3.json").read_text())


def fact(name, kind, owner, port, data):
    text, version = kind.rsplit("@", 1)
    return {
        "id": name, "kind": text, "kindVersion": int(version),
        "ownerId": owner, "data": data,
        "references": [{"role": "interface", "targetId": port}],
    }


def source():
    # Use the same physical StandardHost/EthernetSwitch topology as the
    # executable v3 product; this legacy @2 compatibility test ONLY changes
    # the fact version and does not create an alternate native runner.
    doc = typed_v3_dhcp_document(with_ping=False, second_client=False)
    doc["facts"] = [
        fact("dhcp-server", SERVER, "server", "server-eth0", {
            "subnet": "192.0.2.0/24", "poolStart": "192.0.2.100",
            "poolEnd": "192.0.2.199", "leaseTime": "3600s",
            "router": "192.0.2.1",
            "dnsServers": ["192.0.2.53", "203.0.113.53"],
        }),
        fact("dhcp-client", CLIENT, "client-a", "client-a-eth0", {}),
        {"id": "server-static", "kind": "network.ipv4.address",
         "kindVersion": 1, "ownerId": "server-eth0",
         "data": {"address": "192.0.2.1", "prefixLength": 24},
         "references": []},
    ]
    return doc


class SourceDhcpTests(unittest.TestCase):
    def test_existing_untyped_v1_remains_unchanged(self):
        for kind in ("network.service.dhcp-server", "network.service.dhcp-client"):
            self.assertTrue(CAT["kinds"][kind + "@1"]["arbitraryData"])
            self.assertNotIn("arbitraryData", CAT["kinds"][kind + "@2"])
            self.assertEqual(
                CAT["kinds"][kind + "@2"]["roles"]["interface"],
                {"targetKinds": ["network.interface"], "sameOwner": True,
                 "minimum": 1, "maximum": 1},
            )

    def test_valid_static_and_dynamic_are_distinct_unresolved_intents(self):
        doc = source()
        before = copy.deepcopy(doc)
        self.assertEqual(validate_document(doc, INV), before)
        plan = plan_dhcp_source(doc)
        self.assertEqual(plan.runtime_status, "NOT_SEMANTICALLY_BOUND")
        self.assertEqual(
            [(i.interface_id, i.mode, i.configured_address) for i in plan.addresses],
            [("client-a-eth0", "dhcp-unresolved", None),
             ("server-eth0", "static", "192.0.2.1")],
        )
        self.assertEqual(plan.pools[0].start, "192.0.2.100")
        self.assertEqual(plan.pools[0].router, "192.0.2.1")
        self.assertEqual(plan.pools[0].dns_servers,
                         ("192.0.2.53", "203.0.113.53"))
        self.assertEqual(doc, before)

    def test_valid_dhcp_fact_stays_nonexecutable(self):
        doc = source()
        self.assertFalse(engine_binding_readiness(doc, INV)["engineCompilable"])
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_pool_host_range_gateway_and_prefix_validation(self):
        for changes in (
            {"poolStart": "192.0.2.0"},
            {"poolEnd": "192.0.2.255"},
            {"poolStart": "192.0.3.15"},
            {"poolStart": "192.0.2.200", "poolEnd": "192.0.2.100"},
            {"subnet": "192.0.2.0/31"},
            {"subnet": "192.0.2.0/32"},
            {"router": "192.0.3.1"},
            {"router": "192.0.2.120"},
            {"router": "192.0.2.255"},
        ):
            doc = source()
            doc["facts"][0]["data"].update(changes)
            with self.subTest(changes=changes):
                with self.assertRaisesRegex(DocumentError, "INVALID_DHCP_POOL"):
                    validate_document(doc, INV)

    def test_positive_lease_duration_required(self):
        for lease in ("0s", "0.0ms", "0.0000h"):
            doc = source()
            doc["facts"][0]["data"]["leaseTime"] = lease
            with self.subTest(lease=lease):
                with self.assertRaisesRegex(DocumentError, "INVALID_DHCP_SOURCE"):
                    validate_document(doc, INV)
        doc = source()
        doc["facts"][0]["data"]["leaseTime"] = "1.5h"
        validate_document(doc, INV)

    def test_dhcp_requires_explicit_same_owner_interface(self):
        for edit in (
            lambda d: d["facts"][0].update(ownerId="client-a"),
            lambda d: d["facts"][1].update(references=[]),
            lambda d: d["facts"][1]["references"][0].update(role="server"),
        ):
            doc = source()
            edit(doc)
            with self.assertRaisesRegex(DocumentError, "INVALID_FACT_REFERENCE"):
                validate_document(doc, INV)

    def test_duplicate_client_and_server_are_independently_blocked(self):
        for index in (0, 1):
            doc = source()
            duplicate = copy.deepcopy(doc["facts"][index])
            duplicate["id"] += "-copy"
            doc["facts"].append(duplicate)
            with self.subTest(index=index):
                with self.assertRaisesRegex(
                    DocumentError, "DUPLICATE_DHCP_SERVER|DUPLICATE_ADDRESS_AUTHORITY",
                ):
                    validate_document(doc, INV)

    def test_static_ipv4_and_dhcp_client_on_same_interface_conflict(self):
        doc = source()
        doc["facts"].append({
            "id": "static-client", "kind": "network.ipv4.address",
            "kindVersion": 1, "ownerId": "client-a-eth0",
            "data": {"address": "192.0.2.77", "prefixLength": 24},
            "references": [],
        })
        with self.assertRaisesRegex(DocumentError, "CONFLICTING_ADDRESS_AUTHORITY"):
            validate_document(doc, INV)

    def test_duplicate_dns_and_malformed_schema_values_rejected(self):
        doc = source()
        doc["facts"][0]["data"]["dnsServers"].append("192.0.2.53")
        with self.assertRaisesRegex(DocumentError, "INVALID_DHCP_POOL"):
            validate_document(doc, INV)
        for override in (
            {"poolEnd": "invalid"}, {"leaseTime": True},
            {"unknown": "invalid"}, {"dnsServers": ["192.0.2.53"] * 9},
        ):
            doc = source()
            doc["facts"][0]["data"].update(override)
            with self.subTest(override=override):
                with self.assertRaisesRegex(DocumentError, "INVALID_FACT_VALUE"):
                    validate_document(doc, INV)

    def test_v1_arbitrary_facts_roundtrip_but_remain_unbound(self):
        doc = source()
        for item in doc["facts"][:2]:
            item["kindVersion"] = 1
            item["data"] = {"unrecognized": {"vendor": "legacy"}}
            item["references"] = []
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_unrelated_future_fact_remains_storable_but_nonexecutable(self):
        doc = source()
        doc["facts"].append({
            "id": "future", "kind": "network.future.time-sync",
            "kindVersion": 1, "ownerId": "client-a",
            "data": {"unreviewed": "preserved"}, "references": [],
        })
        self.assertEqual(validate_document(doc, INV), doc)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(doc, INV)

    def test_semantic_registry_rejects_duplicate_and_overlapping_claims(self):
        original = SOURCE_SEMANTIC_CONTRACTS[0]
        for extra in (original, replace(original, identity="another")):
            with self.assertRaisesRegex(DocumentError, "INVALID_SOURCE_SEMANTIC_REGISTRY"):
                validate_source_semantic_contracts(
                    source(), contracts=SOURCE_SEMANTIC_CONTRACTS + (extra,),
                )

    def test_source_validator_cannot_mutate_or_return_execution_status(self):
        doc = source()
        snapshot = copy.deepcopy(doc)
        for adapter in (
            SourceSemanticContract("mutator", frozenset({CLIENT}),
                                   lambda d: d["facts"].clear()),
            SourceSemanticContract("forger", frozenset({CLIENT}),
                                   lambda d: {"status": "RUNNABLE"}),
        ):
            with self.subTest(adapter=adapter.identity):
                with self.assertRaisesRegex(DocumentError, "INVALID_SOURCE_SEMANTIC_CONTRACT"):
                    validate_source_semantic_contracts(doc, contracts=(adapter,))
                self.assertEqual(doc, snapshot)

    def test_no_dhcp_kind_registered_as_engine_adapter(self):
        from sim.binding_registry import GRAPH_BINDINGS
        owned = {kind for adapter in GRAPH_BINDINGS for kind in adapter.kinds}
        self.assertFalse({CLIENT, SERVER} & owned)


if __name__ == "__main__":
    unittest.main()
