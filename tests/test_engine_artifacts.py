from __future__ import annotations

import unittest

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
