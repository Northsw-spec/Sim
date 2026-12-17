"""Adapter-owned compatibility for previously accepted v3 root PingApps."""
from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from sim.binding_registry import GRAPH_BINDINGS
from sim.binding_registry import describe_graph_capabilities
from sim.compiler import compile_document
from sim.domain import DocumentError, validate_document
from sim.inet_icmp_traffic_binding import (
    BINDING_ID as ICMP_BINDING_ID,
    normalize_legacy_native_root_icmp,
)
from sim.ned_source_classification import CONTRACT_ID
from tools.verify_evidence import (
    EvidenceVerificationError, verify_compile_manifest,
)

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = json.loads((ROOT / "capabilities/inet-4.7.0.json").read_text(
    encoding="utf-8"))


def legacy_native_root_document() -> dict:
    return {
        "schemaVersion": 3, "id": "legacy-native-root-v3", "revision": 4,
        "elements": [], "relations": [], "facts": [],
        "simulation": {"simTimeLimit": "4s", "seed": 17, "nativeRoot": {
            "nedType": "inet.networks.ethernet.LinearNetwork",
            "modelContract": CONTRACT_ID, "parameters": {},
            "icmpProbe": {"source": "client", "destination": "server", "count": 3},
        }},
        "inetOverrides": {"status": "NO_OVERRIDES", "settings": []},
    }


def typed_native_root_document(source: dict | None = None) -> dict:
    document = copy.deepcopy(source or legacy_native_root_document())
    root = document["simulation"]["nativeRoot"]
    probe = root.pop("icmpProbe")
    root["applications"] = [{
        "id": "legacy-native-icmp-1", "kind": "network.traffic.icmp",
        "kindVersion": 2, "modulePath": probe["source"],
        "data": {"destinationModule": probe["destination"],
                 "count": probe["count"]},
    }]
    return document


class NativeRootLegacyCompatibilityTests(unittest.TestCase):
    def test_legacy_fields_are_declared_by_the_icmp_adapter(self):
        capability = next(item for item in describe_graph_capabilities()
                          if item["id"] == ICMP_BINDING_ID)
        self.assertEqual(capability["inetVersion"], "4.7.0")
        self.assertEqual(capability["nativeRootLegacyFields"],
                         ["icmpProbe", "icmpProbes"])

    def test_import_and_compile_normalize_through_versioned_owner(self):
        source = legacy_native_root_document()
        original = copy.deepcopy(source)
        canonical = typed_native_root_document(source)

        validated = validate_document(source, INVENTORY)
        self.assertEqual(validated, canonical)
        self.assertEqual(source, original, "source object was modified during migration")

        migrated = compile_document(source, INVENTORY)
        direct = compile_document(canonical, INVENTORY)
        self.assertEqual(migrated.ini_source, direct.ini_source)
        self.assertEqual(migrated.ned_source, direct.ned_source)
        self.assertEqual(migrated.compile_manifest_bytes, direct.compile_manifest_bytes)
        self.assertEqual(
            migrated.compile_manifest["nativeRoot"]["applications"][0]["adapterOwner"],
            {"adapterId": ICMP_BINDING_ID, "inetVersion": "4.7.0"},
        )
        self.assertEqual(migrated.compile_manifest["source"]["documentId"], source["id"])
        self.assertEqual(migrated.compile_manifest["source"]["revision"], source["revision"])
        self.assertEqual(migrated.compile_manifest["support"]["nativeBehavior"],
                         "NOT_ASSERTED_BY_COMPILE_MANIFEST")
        digest = hashlib.sha256(migrated.compile_manifest_bytes).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "compile-manifest.json"
            path.write_bytes(migrated.compile_manifest_bytes)
            self.assertEqual(
                verify_compile_manifest(
                    path, digest, {path.name: digest},
                    compile_document(source, INVENTORY).compile_manifest_bytes,
                ),
                migrated.compile_manifest,
            )
            altered = copy.deepcopy(source)
            altered["simulation"]["nativeRoot"]["icmpProbe"]["count"] = 2
            with self.assertRaisesRegex(EvidenceVerificationError,
                                       "differs from independent"):
                verify_compile_manifest(
                    path, digest, {path.name: digest},
                    compile_document(altered, INVENTORY).compile_manifest_bytes,
                )

    def test_compiler_does_not_repeat_full_v3_validation(self):
        from sim import semantic_v3
        original = semantic_v3.validate_v3
        with patch.object(semantic_v3, "validate_v3", wraps=original) as validated:
            compile_document(legacy_native_root_document(), INVENTORY)
        validated.assert_called_once()

    def test_legacy_probe_order_is_semantically_irrelevant(self):
        source = legacy_native_root_document()
        root = source["simulation"]["nativeRoot"]
        one = root.pop("icmpProbe")
        root["icmpProbes"] = [
            one,
            {"source": "server", "destination": "client", "count": 3},
        ]
        forward = compile_document(source, INVENTORY)
        reverse_source = copy.deepcopy(source)
        reverse_source["simulation"]["nativeRoot"]["icmpProbes"].reverse()
        reverse = compile_document(reverse_source, INVENTORY)

        self.assertEqual(forward.ini_source, reverse.ini_source)
        self.assertEqual(forward.compile_manifest_bytes, reverse.compile_manifest_bytes)
        self.assertEqual(
            [item["modulePath"] for item in
             forward.compile_manifest["nativeRoot"]["applications"]],
            ["client", "server"],
        )

    def test_malformed_mixed_or_unsupported_legacy_claims_fail_closed(self):
        valid = legacy_native_root_document()
        attacks = []

        both_aliases = copy.deepcopy(valid)
        both_aliases["simulation"]["nativeRoot"]["icmpProbes"] = []
        attacks.append(("both legacy fields", both_aliases, "DUPLICATE_SEMANTIC_AUTHORITY"))

        mixed = copy.deepcopy(valid)
        mixed["simulation"]["nativeRoot"]["applications"] = []
        attacks.append(("legacy plus typed", mixed, "DUPLICATE_SEMANTIC_AUTHORITY"))

        for label, probes in (
            ("empty list", []),
            ("three probes", [
                {"source": "client", "destination": "server", "count": 1},
                {"source": "server", "destination": "client", "count": 1},
                {"source": "client.interfaceTable", "destination": "server", "count": 1},
            ]),
            ("unknown field", [{"source": "client", "destination": "server",
                                "count": 1, "extra": True}]),
            ("boolean count", [{"source": "client", "destination": "server",
                                "count": True}]),
            ("unknown endpoint", [{"source": "switch", "destination": "server",
                                  "count": 1}]),
        ):
            changed = copy.deepcopy(valid)
            root = changed["simulation"]["nativeRoot"]
            root.pop("icmpProbe")
            root["icmpProbes"] = probes
            attacks.append((label, changed, None))

        duplicate_owner = copy.deepcopy(valid)
        duplicate_owner["simulation"]["nativeRoot"]["moduleParameters"] = {
            "client": {"numApps": 1},
        }
        attacks.append(("authored PingApp vector", duplicate_owner,
                        "DUPLICATE_SEMANTIC_AUTHORITY"))

        unsupported_root = copy.deepcopy(valid)
        unsupported_root["simulation"]["nativeRoot"]["nedType"] = \
            "inet.networks.ppp.LinearNetwork"
        attacks.append(("unsupported root profile", unsupported_root,
                        "UNSUPPORTED_ROOT_APPLICATION"))

        for label, document, expected in attacks:
            with self.subTest(label=label):
                with self.assertRaises(DocumentError) as caught:
                    validate_document(document, INVENTORY)
                if expected:
                    self.assertEqual(caught.exception.code, expected)

        wrong_version = copy.deepcopy(INVENTORY)
        wrong_version["inet"]["version"] = "4.8.0"
        with self.assertRaisesRegex(DocumentError, "UNSUPPORTED_BINDING"):
            validate_document(valid, wrong_version)

    def test_adapterless_and_tampering_normalizers_are_rejected(self):
        source = legacy_native_root_document()
        adapterless = tuple(item for item in GRAPH_BINDINGS
                            if item.id != ICMP_BINDING_ID)
        with self.assertRaises(DocumentError):
            compile_document(source, INVENTORY, bindings=adapterless)

        owner = next(item for item in GRAPH_BINDINGS if item.id == ICMP_BINDING_ID)

        def mutate_unowned_id(document, inventory):
            migrated = normalize_legacy_native_root_icmp(document, inventory)
            migrated["id"] = "changed-by-normalizer"
            return migrated

        malicious_registry = tuple(
            replace(item, native_root_legacy_normalizer=mutate_unowned_id)
            if item.id == ICMP_BINDING_ID else item
            for item in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_EXECUTION"):
            validate_document(source, INVENTORY, bindings=malicious_registry)

        int_source = legacy_native_root_document()
        int_source["revision"] = 1

        def coerce_unowned_integer_to_boolean(document, inventory):
            migrated = normalize_legacy_native_root_icmp(document, inventory)
            migrated["revision"] = True
            return migrated

        coercing_registry = tuple(
            replace(item, native_root_legacy_normalizer=coerce_unowned_integer_to_boolean)
            if item.id == ICMP_BINDING_ID else item
            for item in GRAPH_BINDINGS
        )
        with self.assertRaisesRegex(DocumentError, "INVALID_BINDING_EXECUTION"):
            validate_document(int_source, INVENTORY, bindings=coercing_registry)


if __name__ == "__main__":
    unittest.main()
