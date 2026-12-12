from __future__ import annotations

import unittest

from sim.engine_artifacts import accepted_engine_hashes, engine_hash_is_pinned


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
