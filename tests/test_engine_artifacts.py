from __future__ import annotations

import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim.engine_artifacts import (
    PRODUCT_EXTENSION_ENGINE_FIELDS,
    accepted_engine_hashes,
    engine_hash_is_pinned,
    product_extension_engine_matches,
)


class EngineArtifactPinTests(unittest.TestCase):
    def test_primary_hash_is_still_supported(self):
        pin = {"oppEnvSha256": "a" * 64}
        self.assertEqual(accepted_engine_hashes(pin, "oppEnvSha256"), frozenset({"a" * 64}))
        self.assertTrue(engine_hash_is_pinned(pin, "oppEnvSha256", "a" * 64))

    def test_only_explicitly_pinned_portable_hash_is_accepted(self):
        pin = {
            "oppEnvSha256": "a" * 64,
            "oppEnvSha256Alternates": ["b" * 64],
        }
        self.assertTrue(engine_hash_is_pinned(pin, "oppEnvSha256", "b" * 64))
        self.assertFalse(engine_hash_is_pinned(pin, "oppEnvSha256", "c" * 64))

    def test_malformed_additional_hashes_are_ignored(self):
        pin = {"oppEnvSha256": "a" * 64, "oppEnvSha256Alternates": ["not-a-hash", 7]}
        self.assertEqual(accepted_engine_hashes(pin, "oppEnvSha256"), frozenset({"a" * 64}))

    def test_extension_identity_requires_every_exact_engine_artifact(self):
        identity = {field: "a" * 64 for field in PRODUCT_EXTENSION_ENGINE_FIELDS}
        identity.update(omnetpp="6.4.0", omnetppBuild="pinned", inet="4.7.0")
        self.assertTrue(product_extension_engine_matches(identity, dict(identity)))

        missing_tool_hash = dict(identity)
        missing_tool_hash.pop("oppEnvSha256")
        self.assertFalse(product_extension_engine_matches(missing_tool_hash, identity))

        changed_tool_hash = dict(identity, oppEnvSha256="b" * 64)
        self.assertFalse(product_extension_engine_matches(changed_tool_hash, identity))

        bool_alias = dict(identity, oppEnvSha256=True)
        self.assertFalse(product_extension_engine_matches(bool_alias, identity))

    def test_extension_builder_refuses_unpinned_tool_before_compiling(self):
        from tools import build_product_extension

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            engine_root = root / "engine"
            paths = {
                "library": engine_root / "inet-4.7.0/src/libINET.so",
                "opp_run": engine_root / "omnetpp-6.4.0/bin/opp_run",
                "opp_env": engine_root / "opp-env-venv/bin/opp_env",
                "activate": engine_root / "activate.sh",
            }
            for path in paths.values():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(path.name.encode("utf-8"))
            hashes = {
                key: hashlib.sha256(path.read_bytes()).hexdigest()
                for key, path in paths.items()
            }
            inventory_path = root / "inventory.json"
            inventory_path.write_text(json.dumps({
                "inet": {
                    "version": "4.7.0",
                    "sharedLibrary": {"path": "src/libINET.so"},
                },
                "engineArtifacts": {
                    "omnetppVersion": "6.4.0", "omnetppBuild": "pinned-test-build",
                    "inetLibrarySha256": hashes["library"],
                    "oppRunPath": "omnetpp-6.4.0/bin/opp_run",
                    "oppRunSha256": hashes["opp_run"],
                    "oppEnvPath": "opp-env-venv/bin/opp_env",
                    "oppEnvSha256": "0" * 64,
                    "activateScriptSha256": hashes["activate"],
                },
            }), encoding="utf-8")
            output = root / "extensions"
            stderr = io.StringIO()
            with (
                mock.patch.object(build_product_extension, "INVENTORY_PATH", inventory_path),
                mock.patch("tools.build_product_extension.subprocess.run") as compile_extension,
                contextlib.redirect_stderr(stderr),
            ):
                with self.assertRaises(SystemExit) as raised:
                    build_product_extension.main([
                        "--engine-root", str(engine_root), "--output", str(output),
                        "--extension", "SimStpObserver",
                    ])
            self.assertEqual(raised.exception.code, 2)
            self.assertIn("pinned engine artifacts", stderr.getvalue())
            compile_extension.assert_not_called()
            self.assertFalse(output.exists())
