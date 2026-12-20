"""Checks that packaged OMNeT++/INET bytes and their recorded lineage agree."""
from copy import deepcopy
import os
from pathlib import Path
from unittest.mock import MagicMock, patch
import unittest

from tools.audit_engine_provenance import (
    AuditError,
    ENGINE_ARCHIVE_SHA256,
    INET_LIBRARY_SHA256,
    OPP_RUN_SHA256,
    REVIEWED_MAIN_MANIFEST_GIT_BLOB,
    UPSTREAM,
    _read_json,
    _api_json,
    resolve_tag_commit,
    validate_manifest_contract,
    verify_official_release,
)


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "third_party/sim_engine_linux_x86_64/manifest.json"


class EngineProvenanceTests(unittest.TestCase):
    def test_upstream_api_uses_optional_scoped_token_without_logging_it(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'{"ok":true}'
        with patch.dict(os.environ, {"SIM_GITHUB_TOKEN": "read-only-test-token"}):
            with patch("tools.audit_engine_provenance.urlopen") as urlopen:
                urlopen.return_value.__enter__.return_value = response
                self.assertEqual(_api_json("https://api.github.com/repos/example/project"), {"ok": True})
        request = urlopen.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer read-only-test-token")

    def test_upstream_api_remains_unauthenticated_without_token(self):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b'{"ok":true}'
        with patch.dict(os.environ, {"SIM_GITHUB_TOKEN": ""}):
            with patch("tools.audit_engine_provenance.urlopen") as urlopen:
                urlopen.return_value.__enter__.return_value = response
                self.assertEqual(_api_json("https://api.github.com/repos/example/project"), {"ok": True})
        request = urlopen.call_args.args[0]
        self.assertIsNone(request.get_header("Authorization"))

    def test_checked_in_bundle_matches_independent_critical_pins(self):
        summary = validate_manifest_contract(_read_json(MANIFEST_PATH, 16 * 1024 * 1024))
        self.assertEqual(summary["engineArchiveSha256"], ENGINE_ARCHIVE_SHA256)
        self.assertEqual(summary["criticalBinaries"]["inet-4.7.0/src/libINET.so"], INET_LIBRARY_SHA256)
        self.assertEqual(summary["criticalBinaries"]["omnetpp-6.4.0/bin/opp_run"], OPP_RUN_SHA256)
        self.assertEqual(summary["inetReleaseObjectCount"], 1684)
        self.assertEqual(summary["reviewedMainManifestGitBlob"], REVIEWED_MAIN_MANIFEST_GIT_BLOB)

    def test_mutated_manifest_hashes_or_source_identity_are_rejected(self):
        original = _read_json(MANIFEST_PATH, 16 * 1024 * 1024)
        mutations = (
            ("archive digest", ("archive", "sha256"), "0" * 64),
            ("INET source commit", ("components", "inet", "sourceCommit"), "0" * 40),
            ("compiled library digest", ("sha256", "libINET.so"), "0" * 64),
            ("build record digest", ("buildProvenance", "sha256"), "0" * 64),
            ("patch digest", ("components", "inet", "localPatch", "sha256"), "0" * 64),
        )
        for label, keys, replacement in mutations:
            with self.subTest(label=label):
                candidate = deepcopy(original)
                value = candidate
                for key in keys[:-1]:
                    value = value[key]
                value[keys[-1]] = replacement
                with self.assertRaises(AuditError):
                    validate_manifest_contract(candidate)

    def test_annotated_upstream_tags_are_resolved_to_the_exact_commit(self):
        responses = {
            "https://api.github.com/repos/example/project/git/ref/tags/v1":
                {"object": {"type": "tag", "sha": "tag-object-sha"}},
            "https://api.github.com/repos/example/project/git/tags/tag-object-sha":
                {"object": {"type": "commit", "sha": "c" * 40}},
        }
        self.assertEqual(resolve_tag_commit("example/project", "v1", responses.__getitem__), "c" * 40)

    def test_upstream_release_asset_digest_is_checked(self):
        pin = {
            "repository": "example/project",
            "tag": "v1",
            "commit": "c" * 40,
            "asset": "release.tgz",
            "assetSha256": "a" * 64,
        }
        responses = {
            "https://api.github.com/repos/example/project/git/ref/tags/v1":
                {"object": {"type": "commit", "sha": "c" * 40}},
            "https://api.github.com/repos/example/project/releases/tags/v1": {
                "tag_name": "v1", "draft": False, "prerelease": False,
                "assets": [{"name": "release.tgz", "digest": "sha256:" + "a" * 64}],
            },
        }
        verify_official_release(pin, responses.__getitem__)
        responses["https://api.github.com/repos/example/project/releases/tags/v1"]["assets"][0]["digest"] = (
            "sha256:" + "0" * 64
        )
        with self.assertRaises(AuditError):
            verify_official_release(pin, responses.__getitem__)

    def test_pins_name_exact_upstream_releases(self):
        self.assertEqual(UPSTREAM["omnetpp"]["tag"], "omnetpp-6.4.0")
        self.assertEqual(UPSTREAM["inet"]["tag"], "v4.7.0")


if __name__ == "__main__":
    unittest.main()
