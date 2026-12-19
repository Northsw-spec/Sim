"""Deterministic, fail-closed compile-manifest and evidence replay tests."""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from sim.compiler import compile_document
from sim.domain import DocumentError
from sim.ned_source_classification import CONTRACT_ID
from tools.typed_v3_icmp_fixture import typed_traffic_document
from tools.verify_evidence import EvidenceVerificationError, verify_compile_manifest


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(encoding="utf-8"))


def change_ping_destination(document: dict) -> None:
    fact = next(item for item in document["facts"]
                if item["kind"] == "network.traffic.icmp")
    destination = next(item["targetId"] for item in fact["references"]
                       if item["role"] == "destination")
    interface = next(item for item in document["elements"]
                     if item["kind"] == "network.interface"
                     and item.get("parentId") == destination)
    address = next(item for item in document["facts"]
                   if item["kind"] == "network.ipv4.address"
                   and item.get("ownerId") == interface["id"])
    address["data"]["address"] = "192.168.2.3"
    fact["data"]["destinationAddress"] = "192.168.2.3"


class CompileManifestTests(unittest.TestCase):
    def test_schema_canonicalization_and_semantic_order_independence(self):
        document = typed_traffic_document()
        first = compile_document(document, INVENTORY)
        permuted = copy.deepcopy(document)
        for field in ("elements", "relations", "facts"):
            permuted[field].reverse()
        permuted["inetOverrides"]["settings"].reverse()
        second = compile_document(permuted, INVENTORY)

        self.assertEqual(first.compile_manifest["schemaVersion"], 1)
        self.assertEqual(first.compile_manifest["canonicalization"]["id"], "sim-json-v1")
        self.assertTrue(first.compile_manifest_bytes.endswith(b"\n"))
        self.assertEqual(first.compile_manifest_bytes,
                         compile_document(document, INVENTORY).compile_manifest_bytes)
        # Source identity preserves exact authored array order. The compiled
        # plan is identity-sorted where order has no semantics.
        self.assertNotEqual(first.compile_manifest["source"]["canonicalSha256"],
                            second.compile_manifest["source"]["canonicalSha256"])
        for key in ("generated", "moduleBindings", "applicationBindings",
                    "gateInterfaceMap", "dependencies", "support"):
            self.assertEqual(first.compile_manifest[key], second.compile_manifest[key], key)

    def test_source_binding_and_target_dependency_changes_are_visible(self):
        document = typed_traffic_document()
        original_model = compile_document(document, INVENTORY)
        original = original_model.compile_manifest

        changed_source = copy.deepcopy(document)
        change_ping_destination(changed_source)
        changed = compile_document(changed_source, INVENTORY).compile_manifest
        self.assertNotEqual(original["source"]["canonicalSha256"],
                            changed["source"]["canonicalSha256"])
        self.assertNotEqual(original["generated"]["iniSha256"],
                            changed["generated"]["iniSha256"])

        changed_binding = copy.deepcopy(document)
        host = next(item for item in changed_binding["elements"]
                    if item["id"] == "host-a")
        host["properties"]["binding"]["parameters"] = {"forwarding": True}
        binding_model = compile_document(changed_binding, INVENTORY)
        self.assertNotEqual(original["moduleBindings"],
                            binding_model.compile_manifest["moduleBindings"])
        self.assertNotEqual(original["generated"]["nedSha256"],
                            binding_model.compile_manifest["generated"]["nedSha256"])

        changed_target = copy.deepcopy(INVENTORY)
        changed_target["engineArtifacts"]["omnetppBuild"] += "-different"
        target_manifest = compile_document(document, changed_target).compile_manifest
        self.assertNotEqual(original["target"]["inventoryCanonicalSha256"],
                            target_manifest["target"]["inventoryCanonicalSha256"])

        changed_dependency = copy.deepcopy(INVENTORY)
        ping = next(item for item in changed_dependency["declarations"]
                    if item["type"] == "inet.applications.pingapp.PingApp")
        ping["sourceSha256"] = "0" * 64
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            compile_document(document, changed_dependency)

    def test_dependencies_and_support_do_not_claim_native_behavior(self):
        manifest = compile_document(typed_traffic_document(), INVENTORY).compile_manifest
        self.assertEqual(manifest["support"]["nativeBehavior"],
                         "NOT_ASSERTED_BY_COMPILE_MANIFEST")
        self.assertEqual(manifest["generated"]["externalConfigurationFiles"], [])
        self.assertEqual(
            manifest["support"]["supportedNativeRootApplicationKinds"],
            ["network.traffic.icmp@2"],
        )
        self.assertEqual(
            manifest["support"]["notSupportedNativeRootApplicationKinds"],
            {"policy": "closed-world",
             "scope": "every kind@version absent from supportedNativeRootApplicationKinds",
             "rejectionCode": "NOT_SEMANTICALLY_BOUND"},
        )
        self.assertIn("inet-4.7.0-icmp-ping-app-v2",
                      {row["adapterId"] for row in
                       manifest["support"]["activeVersionedAdapters"]})
        configurator = next(
            row for row in manifest["support"]["activeVersionedAdapters"]
            if row["adapterId"] == "inet-4.7.0-ipv4-network-configurator-v1"
        )
        self.assertEqual(
            configurator["activatedByModelTypes"],
            ["inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator"],
        )
        self.assertIn(
            {"from": "inet-4.7.0-icmp-ping-app-v2",
             "to": "inet-4.7.0-ipv4-network-configurator-v1"},
            manifest["dependencies"]["activeAdapterEdges"],
        )
        ping = next(item for item in manifest["applicationBindings"]
                    if item["nedType"].endswith("PingApp"))
        self.assertEqual(ping["owner"]["inetVersion"], "4.7.0")
        self.assertTrue(ping["modelSource"]["modelSourceContractSha256"])

    def test_native_root_requires_owned_app_and_lists_source_gate_map(self):
        document = {
            "schemaVersion": 3, "id": "manifest-native-root", "revision": 9,
            "elements": [], "relations": [], "facts": [],
            "simulation": {"simTimeLimit": "4s", "seed": 17,
                           "nativeRoot": {
                               "nedType": "inet.networks.ethernet.LinearNetwork",
                               "modelContract": CONTRACT_ID, "parameters": {},
                               "applications": [{
                                   "id": "probe", "kind": "network.traffic.icmp",
                                   "kindVersion": 2, "modulePath": "client",
                                   "data": {"destinationModule": "server", "count": 3},
                               }]}},
            "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
        }
        generated = compile_document(document, INVENTORY)
        manifest = generated.compile_manifest
        self.assertEqual(manifest["source"]["documentId"], document["id"])
        self.assertEqual(manifest["source"]["revision"], 9)
        self.assertEqual(manifest["nativeRoot"]["applications"][0]["adapterOwner"]["inetVersion"], "4.7.0")
        modules = {item["modulePath"]: item["nedType"]
                   for item in manifest["gateInterfaceMap"]["modules"]}
        self.assertEqual(modules["client"], "inet.node.inet.StandardHost")
        self.assertEqual(modules["server"], "inet.node.inet.StandardHost")
        self.assertIn("sourceDeclaredConnections",
                      manifest["nativeRoot"])

        from sim.binding_registry import GRAPH_BINDINGS
        from sim.inet_icmp_traffic_binding import BINDING_ID
        without_owner = tuple(item for item in GRAPH_BINDINGS if item.id != BINDING_ID)
        with self.assertRaisesRegex(DocumentError, "NOT_SEMANTICALLY_BOUND"):
            compile_document(document, INVENTORY, bindings=without_owner)

        from dataclasses import replace
        from sim.engine_ir import EngineSetting
        owner = next(item for item in GRAPH_BINDINGS if item.id == BINDING_ID)
        for projection in (
            lambda _document, _inventory: {},
            lambda _document, _inventory: {"probe": EngineSetting(
                "native-root-module", "app[7].typename", "PingApp", module_id="client",
            )},
        ):
            altered = replace(owner, native_root_app_manifest_contract=projection)
            bindings = tuple(altered if item.id == BINDING_ID else item for item in GRAPH_BINDINGS)
            with self.assertRaisesRegex(DocumentError, "INVALID_COMPILE_MANIFEST"):
                compile_document(document, INVENTORY, bindings=bindings)
        missing_projection = replace(owner, native_root_app_manifest_contract=None)
        bindings = tuple(missing_projection if item.id == BINDING_ID else item for item in GRAPH_BINDINGS)
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_REGISTRY"):
            compile_document(document, INVENTORY, bindings=bindings)

        # A different adapter slot must be reported from its declaration,
        # without assuming the first application in the native host.
        from sim.compile_manifest import build_compile_manifest
        from sim.semantic_v3 import project_v3_for_engine
        plan = project_v3_for_engine(document, INVENTORY, bindings=GRAPH_BINDINGS)
        settings = tuple(
            replace(setting, path=setting.path.replace("app[0].", "app[7].", 1))
            if setting.scope == "native-root-module" and setting.path.startswith("app[0].")
            else setting for setting in plan.settings
        )
        slot = next(setting for setting in settings if setting.path == "app[7].typename")
        altered = replace(owner, native_root_app_manifest_contract=lambda *_: {"probe": slot})
        bindings = tuple(altered if item.id == BINDING_ID else item for item in GRAPH_BINDINGS)
        rebound = build_compile_manifest(
            document, replace(plan, settings=settings), INVENTORY,
            network_type=generated.network_type, ned_path=generated.ned_path,
            ned_source=generated.ned_source, ini_source=generated.ini_source,
            module_names=generated.module_names, bindings=bindings,
        )
        self.assertIn("client.app[7]", {
            entry["modulePath"] for entry in rebound["applicationBindings"]
        })

        from sim.compiler import _validate_runner_owned_result_options
        from sim.engine_ir import EngineIR
        forged_plan = EngineIR.from_graph(document)
        forged_plan = replace(forged_plan, settings=(EngineSetting(
            "native-root-module", "output-vectors-memory-limit", "128MiB",
            module_id="client",
        ),))
        with self.assertRaisesRegex(DocumentError, "UNSAFE_INI_SETTING"):
            _validate_runner_owned_result_options(forged_plan)

    def test_raw_hash_rebinding_and_independent_replay_reject_tampering(self):
        generated = compile_document(typed_traffic_document(), INVENTORY)
        digest = hashlib.sha256(generated.compile_manifest_bytes).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "compile-manifest.json"
            path.write_bytes(generated.compile_manifest_bytes)
            raw_hashes = {path.name: digest}
            self.assertEqual(
                verify_compile_manifest(path, digest, raw_hashes,
                                        generated.compile_manifest_bytes),
                generated.compile_manifest,
            )
            with self.assertRaisesRegex(EvidenceVerificationError, "raw-file and run provenance"):
                verify_compile_manifest(path, digest, {path.name: "0" * 64},
                                        generated.compile_manifest_bytes)
            altered = copy.deepcopy(typed_traffic_document())
            change_ping_destination(altered)
            changed_replay = compile_document(altered, INVENTORY).compile_manifest_bytes
            with self.assertRaisesRegex(EvidenceVerificationError, "differs from independent"):
                verify_compile_manifest(path, digest, raw_hashes, changed_replay)
            path.write_bytes(generated.compile_manifest_bytes + b" ")
            with self.assertRaisesRegex(EvidenceVerificationError, "hash disagrees"):
                verify_compile_manifest(path, digest, raw_hashes,
                                        generated.compile_manifest_bytes)


if __name__ == "__main__":
    unittest.main()
