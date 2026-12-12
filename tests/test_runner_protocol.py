from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sim.runner_protocol import (
    MAX_CONTROL_BYTES,
    evidence_directory_relative_to_output,
    make_runner_control,
    parse_runner_control,
    read_runner_control_file,
    publish_manifest,
    read_published_manifest,
)


class RunnerProtocolTests(unittest.TestCase):
    def test_large_manifest_stays_on_disk_while_control_response_stays_small(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "engine-evidence"
            output.mkdir()
            run = output / "scenario-test-network-20261205T120000Z"
            run.mkdir()
            manifest = {"schemaVersion": 2, "status": "ENGINE_TESTED", "observations": "x" * (2 * 1024 * 1024)}

            digest = publish_manifest(run, manifest)
            control_bytes = make_runner_control(run.name, digest, "ENGINE_TESTED", 0)
            control = parse_runner_control(control_bytes)
            manifest_path, loaded = read_published_manifest(output, control["runDirectory"], control["manifestSha256"])

            self.assertLess(len(control_bytes), 512)
            self.assertLess(len(control_bytes), MAX_CONTROL_BYTES)
            self.assertGreater(manifest_path.stat().st_size, 1024 * 1024)
            self.assertEqual(loaded, manifest)

    def test_evidence_directory_supports_output_outside_checkout_without_escaping(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "external-output"
            run = output / "runs" / "trial" / "scenario-direct-hosts-20261205T120000Z"
            run.mkdir(parents=True)
            manifest = run / "manifest.json"
            manifest.write_text('{"status":"ENGINE_TESTED"}', encoding="utf-8")
            self.assertEqual(
                evidence_directory_relative_to_output(manifest, output),
                "runs/trial/scenario-direct-hosts-20261205T120000Z",
            )
            unrelated = Path(temporary) / "unrelated-output"
            unrelated.mkdir()
            with self.assertRaisesRegex(ValueError, "outside requested output root"):
                evidence_directory_relative_to_output(manifest, unrelated)
            with self.assertRaisesRegex(ValueError, "unexpected evidence directory layout"):
                evidence_directory_relative_to_output(manifest, output / "runs")
            manifest.unlink()
            manifest.symlink_to(run / "missing.json")
            with self.assertRaisesRegex(ValueError, "regular manifest.json"):
                evidence_directory_relative_to_output(manifest, output)

    def test_control_rejects_duplicate_fields_unknown_fields_and_path_traversal(self):
        valid = make_runner_control(
            "scenario-direct-hosts-20261205T120000Z", "a" * 64, "SCENARIO_VERIFIED", 0
        )
        self.assertEqual(parse_runner_control(valid)["status"], "SCENARIO_VERIFIED")
        failed_custom = make_runner_control(
            "scenario-direct-hosts-20261205T120000Z", "b" * 64, "CUSTOM_ASSERTIONS_FAILED", 1
        )
        self.assertEqual(parse_runner_control(failed_custom)["runnerExitCode"], 1)
        self.assertEqual(parse_runner_control(failed_custom)["status"], "CUSTOM_ASSERTIONS_FAILED")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            parse_runner_control(valid.replace(b'"status":"SCENARIO_VERIFIED"', b'"status":"SCENARIO_VERIFIED","status":"ENGINE_TESTED"'))
        with self.assertRaisesRegex(ValueError, "shape"):
            parse_runner_control(valid.replace(b"}\n", b',"manifest":{}}\n'))
        with self.assertRaisesRegex(ValueError, "identifier"):
            make_runner_control("../outside", "a" * 64, "SCENARIO_VERIFIED", 0)
        with self.assertRaisesRegex(ValueError, "size limit"):
            parse_runner_control(b" " * (MAX_CONTROL_BYTES + 1))

    def test_file_backed_runner_control_is_bounded_even_after_fast_exit(self):
        valid = make_runner_control(
            "scenario-direct-hosts-20261205T120000Z", "a" * 64, "ENGINE_TESTED", 0
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "runner-output.log"
            output.write_bytes(valid)
            self.assertEqual(read_runner_control_file(output)["status"], "ENGINE_TESTED")
            output.write_bytes(valid + b"x" * MAX_CONTROL_BYTES)
            with self.assertRaisesRegex(ValueError, "bounded byte limit"):
                read_runner_control_file(output)
            original = Path(temporary) / "control.txt"
            original.write_bytes(valid)
            output.unlink()
            output.symlink_to(original)
            with self.assertRaises(OSError):
                read_runner_control_file(output)

    def test_manifest_symlink_and_digest_mismatch_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "engine-evidence"
            output.mkdir()
            run = output / "scenario-test-network-20261205T120000Z"
            run.mkdir()
            outside = Path(temporary) / "outside.json"
            outside.write_text('{"status":"ENGINE_TESTED"}', encoding="utf-8")
            manifest = run / "manifest.json"
            manifest.symlink_to(outside)
            digest = hashlib.sha256(outside.read_bytes()).hexdigest()
            with self.assertRaises(OSError):
                read_published_manifest(output, run.name, digest)

            manifest.unlink()
            manifest.write_text('{"status":"ENGINE_TESTED"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "digest"):
                read_published_manifest(output, run.name, "0" * 64)

    def test_failed_manifest_replace_preserves_previous_published_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary) / "scenario-test-network-20261205T120000Z"
            run.mkdir()
            original = {"status": "ENGINE_TESTED", "value": "previous"}
            original_digest = publish_manifest(run, original)
            with mock.patch("sim.runner_protocol.os.replace", side_effect=OSError("injected replace failure")):
                with self.assertRaisesRegex(OSError, "injected replace failure"):
                    publish_manifest(run, {"status": "ENGINE_TESTED", "value": "new"})
            self.assertEqual(json.loads((run / "manifest.json").read_text(encoding="utf-8")), original)
            self.assertEqual(hashlib.sha256((run / "manifest.json").read_bytes()).hexdigest(), original_digest)


if __name__ == "__main__":
    unittest.main()
