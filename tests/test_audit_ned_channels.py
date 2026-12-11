"""Falsification tests for the pinned native INET channel source review.

The fixture is an independently authored transcription of the reviewed
OMNeT++ 6.4 native NEDXML channel facts, including the complete direct
parameter metadata shape. Real CI also audits the actual pinned parser output.
"""
from __future__ import annotations

import unittest

from sim.ned_channel_source_contracts import NED_CHANNEL_SOURCE_CONTRACTS
from tools.audit_ned_channels import audit_ned_channel_source_contracts
from tools.audit_ned_contracts import audit_reviewed_contracts

ETH_SHA = "4dbfeef3bf4d791ab4c61546ae8ed829829fe6ecb6a68ec1891e0118725fd165"
CABLE_SHA = "c7b6d9d69d51596c7d94251fd6c3ea94092fc3e65d5c292f992b35fd34139b26"


def parameter(name: str, kind: str | None, expression: str,
              default: bool, *, volatile: bool = False,
              properties: list[dict] | None = None) -> dict:
    return {"name": name, "type": kind, "declaredValue": expression,
            "isDefault": default, "isPattern": False,
            "isVolatile": volatile, "properties": properties or []}


def declaration(name: str, sha: str, source: str, parent: str,
                imports: list[str], parameters: list[dict]) -> dict:
    return {
        "type": name, "sourceSha256": sha, "source": source,
        "kind": "channel", "status": "DISCOVERED_AST_NOT_EXECUTABLE",
        "inventoryMatched": True, "extends": [parent],
        "imports": imports, "parameters": parameters,
        "gates": [], "submodules": [], "implements": [],
    }


def native_channel_rows() -> dict:
    return {
        "inet.common.Cable": declaration(
            "inet.common.Cable", CABLE_SHA, "src/inet/common/Cable.ned",
            "DatarateChannel", ["ned.DatarateChannel"],
            [
                parameter("enabledLineStyle", "string", '"solid"', True),
                parameter("disabledLineStyle", "string", '"dashed"', True),
                parameter("disabledIcon", "string", '"status/cross"', True),
            ],
        ),
        "inet.node.ethernet.EthernetLink": declaration(
            "inet.node.ethernet.EthernetLink", ETH_SHA,
            "src/inet/node/ethernet/EthernetLink.ned", "Cable",
            ["inet.common.Cable"],
            [
                parameter(
                    "length", "double", "10m", True,
                    properties=[{
                        "name": "unit",
                        "keys": [{"name": "", "literals": ["m"]}],
                    }],
                ),
                parameter("delay", None, 'replaceUnit(length / 2e8, "s")', True),
            ],
        ),
        "inet.node.ethernet.Eth100M": declaration(
            "inet.node.ethernet.Eth100M", ETH_SHA,
            "src/inet/node/ethernet/EthernetLink.ned", "EthernetLink",
            ["inet.common.Cable"],
            [parameter("datarate", None, "100Mbps", False)],
        ),
        "inet.node.ethernet.Eth1G": declaration(
            "inet.node.ethernet.Eth1G", ETH_SHA,
            "src/inet/node/ethernet/EthernetLink.ned", "EthernetLink",
            ["inet.common.Cable"],
            [parameter("datarate", None, "1Gbps", False)],
        ),
    }


class NativeChannelSourceAuditTests(unittest.TestCase):
    def test_exact_native_source_facts_pass_without_runtime_inference(self):
        rows = native_channel_rows()
        result = audit_ned_channel_source_contracts(rows)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["contractsChecked"], 4)
        self.assertEqual(len(result["verifiedDirectChannelParameters"]), 4)
        self.assertTrue(all(
            item["runtimeParameterValues"] is None
            and item["inheritedNedDatarateChannelUnitsVerified"] is False
            for item in result["verifiedDirectChannelParameters"]
        ))
        self.assertEqual(
            next(item for item in result["verifiedDirectChannelParameters"]
                 if item["channelType"] == "inet.node.ethernet.Eth100M")[
                     "directParameters"][0]["sourceExpression"],
            "100Mbps",
        )
        length = next(
            item for item in result["verifiedDirectChannelParameters"]
            if item["channelType"] == "inet.node.ethernet.EthernetLink"
        )["directParameters"][0]
        self.assertEqual(length["properties"][0]["name"], "unit")
        self.assertEqual(length["properties"][0]["keys"][0]["literals"], ["m"])
        self.assertFalse(length["isVolatile"])

    def test_every_reviewed_direct_channel_source_is_required(self):
        for name in native_channel_rows():
            with self.subTest(name=name):
                rows = native_channel_rows()
                rows.pop(name)
                result = audit_ned_channel_source_contracts(rows)
                self.assertEqual(result["verifiedDirectChannelParameters"], [])
                self.assertIn(name, " ".join(result["findings"]))

    def test_source_sha_parent_import_kind_and_inventory_are_pinned(self):
        mutations = (
            ("sourceSha256", "0" * 64),
            ("source", "src/example/Other.ned"),
            ("extends", ["Cable"]),
            ("imports", ["inet.common.SomeOtherCable"]),
            ("kind", "module"),
            ("status", "ENGINE_EXECUTABLE"),
            ("inventoryMatched", False),
            ("gates", [{"name": "ethg"}]),
            ("submodules", [{"name": "ghost"}]),
            ("implements", ["example.IPretend"]),
        )
        for field, altered in mutations:
            with self.subTest(field=field):
                rows = native_channel_rows()
                rows["inet.node.ethernet.Eth100M"][field] = altered
                result = audit_ned_channel_source_contracts(rows)
                self.assertEqual(result["verifiedDirectChannelParameters"], [])
                self.assertIn(field, " ".join(result["findings"]))

    def test_default_and_fixed_datarate_must_not_exchange_status(self):
        for name, value in (
            ("inet.node.ethernet.Eth100M", "1000Mbps"),
            ("inet.node.ethernet.Eth1G", "10Gbps"),
            ("inet.node.ethernet.EthernetLink", "1m"),
            ("inet.common.Cable", '"broken"'),
        ):
            with self.subTest(name=name):
                rows = native_channel_rows()
                rows[name]["parameters"][0]["declaredValue"] = value
                result = audit_ned_channel_source_contracts(rows)
                self.assertEqual(result["verifiedDirectChannelParameters"], [])
                self.assertIn("parameter metadata drifted", " ".join(result["findings"]))
        for name in ("inet.node.ethernet.Eth100M",
                     "inet.node.ethernet.Eth1G"):
            with self.subTest(name=name):
                rows = native_channel_rows()
                rows[name]["parameters"][0]["isDefault"] = True
                self.assertTrue(audit_ned_channel_source_contracts(rows)["findings"])

    def test_untyped_assignment_cannot_be_forged_as_declared_field(self):
        rows = native_channel_rows()
        rows["inet.node.ethernet.EthernetLink"]["parameters"][1]["type"] = "double"
        self.assertTrue(audit_ned_channel_source_contracts(rows)["findings"])

    def test_native_parameter_properties_and_volatility_are_pinned(self):
        rows = native_channel_rows()
        result = audit_ned_channel_source_contracts(rows)
        self.assertEqual(result["findings"], [])
        rows = native_channel_rows()
        rows["inet.node.ethernet.EthernetLink"]["parameters"][0][
            "properties"][0]["keys"][0]["literals"] = ["s"]
        self.assertIn(
            "parameter metadata drifted",
            " ".join(audit_ned_channel_source_contracts(rows)["findings"]),
        )
        rows = native_channel_rows()
        rows["inet.node.ethernet.EthernetLink"]["parameters"][0]["isVolatile"] = True
        self.assertTrue(audit_ned_channel_source_contracts(rows)["findings"])
        rows = native_channel_rows()
        rows["inet.node.ethernet.EthernetLink"]["parameters"][1]["isPattern"] = True
        self.assertTrue(audit_ned_channel_source_contracts(rows)["findings"])
        rows = native_channel_rows()
        rows["inet.common.Cable"]["parameters"].append(
            parameter("fakeNewChannelField", "double", "1s", True)
        )
        self.assertTrue(audit_ned_channel_source_contracts(rows)["findings"])

    def test_duplicate_source_claim_is_fail_closed(self):
        rows = native_channel_rows()
        result = audit_ned_channel_source_contracts(
            rows, NED_CHANNEL_SOURCE_CONTRACTS + NED_CHANNEL_SOURCE_CONTRACTS[:1],
        )
        self.assertEqual(result["verifiedDirectChannelParameters"], [])
        self.assertIn("duplicate", " ".join(result["findings"]))

    def test_channel_shape_drift_fails_full_pinned_ned_ast_audit(self):
        def index(rows: dict) -> dict:
            return {
                "schemaVersion": 1,
                "kind": "inet-ned-ast-source-shapes",
                "inetVersion": "4.7.0",
                "status": "DISCOVERED_AST_NOT_EXECUTABLE",
                "declarations": [
                    {**row, "innerTypes": []} for row in rows.values()
                ],
                "topLevelDeclarationsParsed": len(rows),
                "innerTypeDeclarationsParsed": 0,
            }

        def run(rows: dict) -> dict:
            return audit_reviewed_contracts(
                index(rows), model_contracts=(),
                interface_contracts=(), vector_contracts=(),
                gate_contracts=(), effective_gate_contracts=(),
                gate_vector_size_contracts=(),
                channel_contracts=NED_CHANNEL_SOURCE_CONTRACTS,
            )

        correct = run(native_channel_rows())
        self.assertTrue(correct["passed"], correct["findings"])
        self.assertEqual(correct["channelSourceContractsChecked"], 4)
        self.assertEqual(len(correct["verifiedDirectChannelParameters"]), 4)
        rows = native_channel_rows()
        rows["inet.node.ethernet.Eth1G"]["parameters"][0]["declaredValue"] = "10Gbps"
        invalid = run(rows)
        self.assertFalse(invalid["passed"])
        self.assertEqual(invalid["verifiedDirectChannelParameters"], [])
        self.assertIn("Eth1G", " ".join(invalid["findings"]))

    def test_unknown_upstream_types_remain_discovery_only(self):
        rows = native_channel_rows()
        rows["inet.node.ethernet.UnreviewedCustom"] = declaration(
            "inet.node.ethernet.UnreviewedCustom", ETH_SHA,
            "src/inet/node/ethernet/EthernetLink.ned", "EthernetLink",
            ["inet.common.Cable"],
            [parameter("datarate", None, "40Gbps", False)],
        )
        result = audit_ned_channel_source_contracts(rows)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["contractsChecked"], 4)
        self.assertEqual(len(result["verifiedDirectChannelParameters"]), 4)


if __name__ == "__main__":
    unittest.main()
