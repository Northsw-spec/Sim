"""Adversarial channel parameter proof: actual native-reviewed executable subset.

These synthetic negatives are not additional claims of native packet
execution. Existing pinned native PPP/Ethernet suites remain independent.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from sim.channel_parameter_contracts import (
    EXECUTABLE_CHANNEL_PROFILES, ExecutableChannelProfile,
    require_channel_parameter_profile,
)
from sim.ned_channel_source_contracts import NED_CHANNEL_SOURCE_CONTRACTS
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.physical_bindings import PHYSICAL_PORTS, validate_physical_execution
from sim.semantic import engine_binding_readiness, migrate_v1_to_v2
from tools.typed_v3_ppp_fixture import ppp_direct_document, ethernet_ppp_document
from tools.typed_v3_infrastructure_fixture import infrastructure_document
from tools.typed_v3_vlan_fixture import typed_vlan_document

ROOT = Path(__file__).resolve().parents[1]
INV = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))
ETH100 = "inet.node.ethernet.Eth100M"
ETH1G = "inet.node.ethernet.Eth1G"
CABLE = "inet.common.Cable"


def typed_ppp(rate: str = "100Mbps", delay: str = "1ms") -> dict:
    return {
        "datarate": {"type": "quantity", "value": rate},
        "delay": {"type": "duration", "value": delay},
    }


def physical_link(document: dict, relation_id: str | None = None) -> dict:
    return next(
        item for item in document["relations"]
        if item["kind"] == "network.physical-link"
        and (relation_id is None or item["id"] == relation_id)
    )


class ExecutableChannelParameterProofTests(unittest.TestCase):
    def test_exact_native_reviewed_eth_and_ppp_profiles(self):
        for kind in (ETH100, ETH1G):
            with self.subTest(kind=kind):
                profile = require_channel_parameter_profile(
                    kind, "network.ethernet", {},
                )
                self.assertEqual(profile.channel_type, kind)
                self.assertEqual(profile.required_parameters, ())
        for rate in ("1bps", "0.001Kbps", "10Mbps", "1.5Gbps", "2Tbps"):
            for delay in ("0s", "0.0ms", "1us", "10ns", "2min", "1h"):
                with self.subTest(rate=rate, delay=delay):
                    profile = require_channel_parameter_profile(
                        CABLE, "network.ppp", typed_ppp(rate, delay),
                    )
                    self.assertEqual(profile.required_parameters,
                                     ("datarate", "delay"))

    def test_no_zero_or_byte_unit_as_ppp_data_rate(self):
        for invalid in (
            "0bps", "0Mbps", "0.00Gbps", "0.000000Tbps",
            "100B", "1kB", "100MB", "1GB", "1.25MB",
            "1ms", "1s", "-1Mbps", "nan", "inf", "1e9bps", "01bps",
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
            ):
                require_channel_parameter_profile(
                    CABLE, "network.ppp", typed_ppp(invalid),
                )

    def test_delay_requires_correct_dimension_and_nonnegative_unit(self):
        for invalid in ("1Mbps", "100B", "-1ms", "nan", "1e3ms", "01ms", "1m"):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(
                DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
            ):
                require_channel_parameter_profile(
                    CABLE, "network.ppp", typed_ppp(delay=invalid),
                )

    def test_reject_any_extra_unreviewed_ethernet_channel_override(self):
        for kind in (ETH100, ETH1G):
            for extra in (
                {"datarate": {"type": "quantity", "value": "100Mbps"}},
                {"delay": {"type": "quantity", "value": "1Mbps"}},
                {"length": "10m"},
                {"disabled": False},
                {"ber": 0.0001},
                {"delay": {"type": "duration", "value": "5ms"},
                 "length": "10m"},
            ):
                with self.subTest(kind=kind, extra=extra), self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    require_channel_parameter_profile(
                        kind, "network.ethernet", extra,
                    )

    def test_ppp_requires_exact_types_and_exact_field_set(self):
        required = typed_ppp()
        for bad in (
            {},
            {"datarate": required["datarate"]},
            {"delay": required["delay"]},
            {**required, "ber": 0},
            {**required, "per": 0},
            {**required, "length": "10m"},
            {**required, "datarate": {"type": "duration", "value": "1s"}},
            {**required, "delay": {"type": "quantity", "value": "1Mbps"}},
            {**required, "delay": "1ms"},
            {**required, "datarate": {"type": "quantity", "value": True}},
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(
                DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
            ):
                require_channel_parameter_profile(
                    CABLE, "network.ppp", bad,
                )

    def test_no_unreviewed_channel_media_pair_or_forged_catalogue(self):
        for channel, medium in (
            (CABLE, "network.ethernet"),
            (ETH100, "network.ppp"),
            (ETH1G, "network.ppp"),
            ("inet.node.ethernet.Eth10M", "network.ethernet"),
            (None, "network.ethernet"),
        ):
            with self.subTest(channel=channel), self.assertRaisesRegex(
                DocumentError, "NOT_SEMANTICALLY_BOUND"
            ):
                require_channel_parameter_profile(channel, medium, {})
        with self.assertRaisesRegex(DocumentError, "AMBIGUOUS_PHYSICAL_BINDING"):
            require_channel_parameter_profile(
                ETH100, "network.ethernet", {},
                profiles=EXECUTABLE_CHANNEL_PROFILES
                + EXECUTABLE_CHANNEL_PROFILES[:1],
            )
        fake = ExecutableChannelProfile(
            ETH100, "network.ethernet", "a" * 64, ("invented",),
        )
        with self.assertRaisesRegex(DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"):
            require_channel_parameter_profile(
                ETH100, "network.ethernet", {"invented": 1},
                profiles=(fake,),
            )

    def test_executable_profile_shas_and_media_match_both_source_and_port_adapters(self):
        declared = {item.channel_type: item for item in NED_CHANNEL_SOURCE_CONTRACTS}
        admitted = {
            item.media_kind: set()
            for item in EXECUTABLE_CHANNEL_PROFILES
        }
        self.assertEqual(
            {item.channel_type for item in EXECUTABLE_CHANNEL_PROFILES},
            {ETH100, ETH1G, CABLE},
        )
        for profile in EXECUTABLE_CHANNEL_PROFILES:
            self.assertEqual(
                profile.source_sha256,
                declared[profile.channel_type].source_sha256,
            )
            admitted[profile.media_kind].add(profile.channel_type)
        self.assertEqual(
            admitted,
            {
                "network.ethernet": {ETH100, ETH1G},
                "network.ppp": {CABLE},
            },
        )
        for port_adapter in PHYSICAL_PORTS:
            self.assertEqual(
                port_adapter.channel_types,
                frozenset(admitted[port_adapter.media_kind]),
            )
            expected = (
                (("datarate", "quantity"), ("delay", "duration"))
                if port_adapter.media_kind == "network.ppp" else ()
            )
            self.assertEqual(port_adapter.required_channel_parameters,
                             expected)
        self.assertEqual(
            next(p for p in EXECUTABLE_CHANNEL_PROFILES
                 if p.channel_type == ETH100).optional_parameters,
            ("delay",),
        )
        self.assertEqual(
            next(p for p in EXECUTABLE_CHANNEL_PROFILES
                 if p.channel_type == ETH1G).optional_parameters,
            ("delay",),
        )

    def test_channel_profile_rejects_runtime_version_drift(self):
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            require_channel_parameter_profile(
                ETH100, "network.ethernet", {}, inet_version="5.0.0",
            )
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            require_channel_parameter_profile(
                CABLE, "network.ppp", typed_ppp(), inet_version=None,
            )

    def test_v3_ethernet_and_ppp_native_topology_unchanged(self):
        for document in (typed_vlan_document(),
                         ppp_direct_document(),
                         ethernet_ppp_document()):
            with self.subTest(document=document["id"]):
                validate_document(document, INV)
                validate_physical_execution(document, INV)
                self.assertEqual(
                    compile_document(document, INV).status, "GENERATED_NOT_RUN",
                )

    def test_saved_v3_ethernet_override_is_explicit_unrunnable_blocker(self):
        source = typed_vlan_document()
        for malformed in (
            {"datarate": {"type": "quantity", "value": "100Mbps"}},
            {"delay": {"type": "quantity", "value": "100Mbps"}},
            {"length": "10m"},
            {"disabled": False},
        ):
            with self.subTest(malformed=malformed):
                document = copy.deepcopy(source)
                physical_link(document)["properties"]["channelParameters"] = malformed
                snapshot = copy.deepcopy(document)
                self.assertEqual(validate_document(document, INV), snapshot)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    validate_physical_execution(document, INV)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    compile_document(document, INV)
                state = engine_binding_readiness(document, INV)
                self.assertEqual(
                    state["engineBlocker"]["code"], "UNVERIFIED_CHANNEL_PARAMETER"
                )
                self.assertFalse(state["engineCompilable"])
                self.assertEqual(document, snapshot)

    def test_saved_v3_ppp_wrong_unit_or_zero_rate_is_blocked(self):
        for invalid_rate in ("0Mbps", "100MB", "0.0bps", "100B"):
            with self.subTest(invalid_rate=invalid_rate):
                document = ppp_direct_document()
                physical_link(document)["properties"]["channelParameters"][
                    "datarate"]["value"] = invalid_rate
                snapshot = copy.deepcopy(document)
                self.assertEqual(validate_document(document, INV), snapshot)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    validate_physical_execution(document, INV)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    compile_document(document, INV)
                self.assertFalse(
                    engine_binding_readiness(document, INV)["engineCompilable"]
                )
                self.assertEqual(document, snapshot)

    def test_product_authored_eth100m_delay_generates_native_verified_channel(self):
        # The same real infrastructure link measured by the separate native
        # two-direction cDatarateChannel probe, now through product authoring.
        source = infrastructure_document()
        relation = physical_link(source)
        self.assertEqual(relation["properties"]["channelType"], ETH100)
        control = copy.deepcopy(source)
        physical_link(control)["properties"]["channelParameters"] = {
            "delay": {"type": "duration", "value": "5ms"},
        }
        original = compile_document(validate_document(source, INV), INV)
        generated = compile_document(validate_document(control, INV), INV)
        needle = "accessPoint.ethg[0] <--> Eth100M <--> hostB.ethg[0];"
        assigned = (
            "accessPoint.ethg[0] <--> Eth100M "
            "{ delay = 5ms; } <--> hostB.ethg[0];"
        )
        self.assertEqual(original.ned_source.count(needle), 1)
        self.assertEqual(generated.ned_source.count(assigned), 1)
        self.assertNotEqual(original.network_type, generated.network_type)
        self.assertEqual(control["facts"], source["facts"])
        self.assertEqual(control["inetOverrides"], source["inetOverrides"])
        self.assertTrue(engine_binding_readiness(control, INV)["engineCompilable"])
        self.assertEqual(
            require_channel_parameter_profile(
                ETH100, "network.ethernet",
                {"delay": {"type": "duration", "value": "5ms"}},
            ).optional_parameters,
            ("delay",),
        )
        self.assertEqual(
            require_channel_parameter_profile(
                ETH100, "network.ethernet", {
                    "delay": {"type": "duration", "value": "0ms"},
                },
            ).optional_parameters, ("delay",),
        )

    def test_product_authored_eth1g_delay_matches_native_research_channel(self):
        # The 1Gbps, two-direction native instance experiment is a separate
        # required CI proof; this verifies the actual authored compiler path.
        source = infrastructure_document()
        original = copy.deepcopy(source)
        link = physical_link(source)
        self.assertEqual(link["properties"]["channelType"], ETH100)
        link["properties"]["channelType"] = ETH1G
        baseline = compile_document(validate_document(source, INV), INV)
        control = copy.deepcopy(source)
        physical_link(control)["properties"]["channelParameters"] = {
            "delay": {"type": "duration", "value": "5ms"},
        }
        snapshot = copy.deepcopy(control)
        self.assertEqual(validate_document(control, INV), snapshot)
        compiled = compile_document(control, INV)
        self.assertEqual(compiled.status, "GENERATED_NOT_RUN")
        self.assertIn("Eth1G <--> hostB.ethg[0]", baseline.ned_source)
        self.assertEqual(
            compiled.ned_source.count(
                "accessPoint.ethg[0] <--> Eth1G { delay = 5ms; } <--> hostB.ethg[0];"
            ), 1,
        )
        self.assertNotEqual(baseline.network_type, compiled.network_type)
        self.assertTrue(engine_binding_readiness(control, INV)["engineCompilable"])
        self.assertEqual(control, snapshot)
        self.assertEqual(
            next(p for p in EXECUTABLE_CHANNEL_PROFILES
                 if p.channel_type == ETH1G).optional_parameters,
            ("delay",),
        )
        self.assertEqual(original["relations"][0]["properties"]["channelType"], ETH100)

    def test_eth1g_only_typed_duration_is_executable(self):
        for value in ("0ns", "50ns", "5ms", "1s"):
            with self.subTest(value=value):
                self.assertEqual(
                    require_channel_parameter_profile(
                        ETH1G, "network.ethernet", {
                            "delay": {"type": "duration", "value": value},
                        },
                    ).optional_parameters,
                    ("delay",),
                )
        # A structurally valid authored fact may remain editable, but its
        # channel adapter must never silently turn it into executable NED.
        for params in (
            {"delay": {"type": "quantity", "value": "100Mbps"}},
            {"delay": "5ms"},
            {"datarate": {"type": "quantity", "value": "1Gbps"}},
            {"ber": 0.0001},
            {"delay": {"type": "duration", "value": "5ms"}, "length": "10m"},
        ):
            with self.subTest(valid_source_but_unbound=params):
                doc = infrastructure_document()
                props = physical_link(doc)["properties"]
                props["channelType"] = ETH1G
                props["channelParameters"] = params
                snapshot = copy.deepcopy(doc)
                self.assertEqual(validate_document(doc, INV), snapshot)
                self.assertFalse(engine_binding_readiness(doc, INV)["engineCompilable"])
                with self.assertRaisesRegex(DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"):
                    compile_document(doc, INV)
                self.assertEqual(doc, snapshot)

        # Invalid generic typed literals fail earlier at source validation.
        # This is not a regression in the channel parameter admission policy
        # and must not be hidden by weakening the document validator.
        for params in (
            {"delay": {"type": "quantity", "value": "5ms"}},
            {"delay": {"type": "duration", "value": "1Mbps"}},
            {"delay": {"type": "duration", "value": "-1ms"}},
            {"ber": {"type": "double", "value": "0"}},
            {"delay": {"type": "duration", "value": "5ms"},
             "length": {"type": "quantity", "value": "10m"}},
        ):
            with self.subTest(invalid_source_literal=params):
                doc = infrastructure_document()
                props = physical_link(doc)["properties"]
                props["channelType"] = ETH1G
                props["channelParameters"] = params
                snapshot = copy.deepcopy(doc)
                with self.assertRaises(DocumentError):
                    validate_document(doc, INV)
                with self.assertRaises(DocumentError):
                    compile_document(doc, INV)
                self.assertEqual(doc, snapshot)

    def test_v1_and_v2_compiler_cannot_bypass_channel_profile_proof(self):
        original = json.loads(
            (ROOT / "tests/fixtures/g2/direct-hosts.json").read_text("utf-8")
        )
        self.assertEqual(
            compile_document(original, INV).status, "GENERATED_NOT_RUN",
        )
        for params in (
            {"length": "10m"},
            {"datarate": "100Mbps"},
        ):
            with self.subTest(params=params):
                v1 = copy.deepcopy(original)
                v1["links"][0]["channelParameters"] = params
                self.assertEqual(validate_document(v1, INV), v1)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    compile_document(v1, INV)
                v2_source = copy.deepcopy(v1)
                v2_source["settings"] = [
                    item for item in v2_source["settings"]
                    if not (item["scope"] == "module" and item["path"] == "config")
                ]
                v2 = migrate_v1_to_v2(v2_source, INV)
                with self.assertRaisesRegex(
                    DocumentError, "UNVERIFIED_CHANNEL_PARAMETER"
                ):
                    compile_document(v2, INV)


if __name__ == "__main__":
    unittest.main()
