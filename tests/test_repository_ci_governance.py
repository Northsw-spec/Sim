"""Regression gates for post-merge GitHub Actions and authoritative project phase.

This verifies repository configuration only; it is not native engine evidence.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import os
import re
import subprocess
import textwrap
import unittest

from tools.relink_inet_ipv4_netmask import (
    require_isolated_output, require_pristine_configurator_source, require_pristine_source,
)


ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {
    "static": ROOT / ".github/workflows/static-ci.yml",
    "native": ROOT / ".github/workflows/pinned-v3-engine.yml",
    "linux": ROOT / ".github/workflows/build-linux-app.yml",
}


class RepositoryCIGovernanceTests(unittest.TestCase):
    def test_workflows_target_main_not_deleted_branch(self):
        for name, path in WORKFLOWS.items():
            with self.subTest(workflow=name):
                source = path.read_text(encoding="utf-8")
                trigger_section = source.split("\npermissions:", 1)[0]
                self.assertIn("on:\n  workflow_dispatch:", trigger_section)
                self.assertRegex(trigger_section, r"(?m)^  pull_request:\s*\n    branches: \[main\]")
                self.assertRegex(trigger_section, r"(?m)^  push:\s*\n    branches: \[main\]")
                self.assertNotIn("feature/protocol-neutral-domain-v3", source)
                self.assertNotIn("codex/network-simulator-foundation", source)
                # A PR from a different branch/fork still checks its own source,
                # rather than silently testing a synthetic merge commit.
                self.assertIn("github.event.pull_request.head.sha || github.sha", source)
                self.assertIn(
                    "github.event.pull_request.head.repo.full_name || github.repository",
                    source,
                )

    def test_static_ci_checks_exact_head_in_both_jobs(self):
        source = WORKFLOWS["static"].read_text(encoding="utf-8")
        self.assertEqual(source.count('test "$(git rev-parse HEAD)" = '), 2)
        self.assertIn("Run source-only tests", source)
        self.assertIn("Real supported browser UI smoke", source)
        self.assertIn("python tools/audit_product_scope.py", source)

    def test_native_engine_gate_is_not_tied_to_a_branch_name(self):
        source = WORKFLOWS["native"].read_text(encoding="utf-8")
        self.assertIn("VERIFIED_HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", source)
        self.assertIn('test "$(git rev-parse HEAD)" = "$VERIFIED_HEAD_SHA"', source)
        self.assertNotRegex(
            source,
            r"(?ms)^  pinned-v3-engine:\n(?:    [^\n]*\n)*?    if:",
        )
        self.assertIn("python3 tools/audit_engine_coverage.py", source)
        self.assertIn("v3-pinned-raw-evidence.tar.gz", source)
        self.assertIn("python3 tools/audit_engine_provenance.py --verify-upstream", source)
        self.assertIn("--engine-root \"$RUNNER_TEMP/sim-engine\"", source)

    def test_linux_package_checks_official_engine_provenance(self):
        source = WORKFLOWS["linux"].read_text(encoding="utf-8")
        self.assertIn("tools/audit_engine_provenance.py", source)
        self.assertIn("python3 tools/audit_engine_provenance.py --verify-upstream", source)
        step = source.split("- name: Require clean pinned PR source and native chunk hashes", 1)[1]
        step = step.split("\n      - name:", 1)[0]
        self.assertIn("SIM_GITHUB_TOKEN: ${{ github.token }}", step)
        self.assertIn("contents: read", source.split("jobs:", 1)[0])

    def test_linux_build_and_attestation_provenance(self):
        source = WORKFLOWS["linux"].read_text(encoding="utf-8")
        self.assertIn("VERIFIED_HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}", source)
        self.assertIn('test "$(git rev-parse HEAD)" = "$VERIFIED_HEAD_SHA"', source)
        self.assertIn("github.ref == 'refs/heads/main'", source)
        self.assertIn("sourceCommit", source)
        self.assertIn("Launch actual extracted distribution", source)

    def test_mandatory_native_proof_artifacts_fail_if_missing(self):
        for workflow, label in (
            ("native", "v3-pinned-raw-evidence.tar.gz"),
            ("linux", "Sim-Linux-engine-proof-"),
        ):
            with self.subTest(workflow=workflow):
                source = WORKFLOWS[workflow].read_text(encoding="utf-8")
                anchor = source.rindex(label)
                nearby = source[anchor:anchor + 350]
                self.assertIn("if-no-files-found: error", nearby)

    def test_ipv4_relink_cannot_modify_pinned_build_or_accept_unknown_source(self):
        with TemporaryDirectory(prefix="sim-p1-relink-") as directory:
            root = Path(directory)
            build = root / "original-engine"
            build.mkdir()
            for candidate in (build, build / "candidate", build / "out" / "candidate"):
                with self.subTest(candidate=str(candidate)):
                    with self.assertRaises(ValueError):
                        require_isolated_output(build, candidate)
            require_isolated_output(build, root / "candidate")
            tampered = root / "Ipv4RoutingTable.cc"
            tampered.write_text("changed source", encoding="utf-8")
            with self.assertRaises(ValueError):
                require_pristine_source(tampered)
            with self.assertRaises(ValueError):
                require_pristine_configurator_source(tampered)

    def test_ipv4_relink_records_all_release_and_replacement_object_hashes(self):
        source = (ROOT / "tools/relink_inet_ipv4_netmask.py").read_text(encoding="utf-8")
        self.assertIn('EXPECTED_GCC = "g++ (Debian 14.2.0-19) 14.2.0"', source)
        self.assertIn("CANDIDATE_LIB_SHA256", source)
        self.assertIn('"releaseObjects": release_object_sha256', source)
        self.assertIn('"linkedObjects": linked_objects', source)
        self.assertIn('"sha256": digest(object_path)', source)
        self.assertIn('"compileIpv4RoutingTable": compile_route_command', source)
        self.assertIn('"compileIpv4NetworkConfigurator": compile_configurator_command', source)
        self.assertIn('"linkProductLibrary": link_command', source)

    def test_attestation_write_permission_isolated_to_main_only_job(self):
        source = WORKFLOWS["linux"].read_text(encoding="utf-8")
        header, jobs = source.split("\n" + "jobs:\n", 1)
        normal, signer = jobs.split("\n  attest-release:\n", 1)
        self.assertNotIn("id-token: write", header)
        self.assertNotIn("attestations: write", header)
        self.assertNotIn("id-token: write", normal)
        self.assertNotIn("attestations: write", normal)
        self.assertIn("if: github.event_name == 'push' && github.ref == 'refs/heads/main'", signer)
        self.assertIn("needs: linux-archive", signer)
        self.assertIn("id-token: write", signer)
        self.assertIn("attestations: write", signer)
        self.assertIn("artifact-ids: ${{ needs.linux-archive.outputs.release-artifact-id }}", signer)
        self.assertIn('sha256sum "$full" "$thin" | cmp - SHA256SUMS', signer)
        self.assertIn("CHECKSUM_DIGEST: ${{ needs.linux-archive.outputs.release-checksum-digest }}", signer)
        self.assertIn("actions/download-artifact@", signer)
        # Portable checksums refer only to artifact filenames, not to the
        # previous runner's absolute temporary directory.
        self.assertIn('sha256sum "Sim-Linux-x86_64-$version.tar.gz"', normal)
        self.assertIn('sha256sum "Sim-Linux-thin-x86_64-$version.tar.gz"', normal)

    def test_signing_step_rejects_missing_or_changed_archive_bytes(self):
        workflow = WORKFLOWS["linux"].read_text(encoding="utf-8")
        check = workflow.split("- name: Verify the two archive digests before signing", 1)[1]
        script = textwrap.dedent(check.split("        run: |\n", 1)[1].split("\n      #", 1)[0])
        head = "1" * 40
        filenames = [f"Sim-Linux{suffix}-x86_64-{head[:12]}.tar.gz" for suffix in ("", "-thin")]

        for mutation in (None, "modified", "missing", "extra", "duplicated checksum", "wrong revision"):
            with self.subTest(mutation=mutation), TemporaryDirectory() as directory:
                dist = Path(directory) / "dist"
                dist.mkdir()
                paths = [dist / name for name in filenames]
                for path in paths:
                    path.write_bytes(path.name.encode())
                def sha(path):
                    return hashlib.sha256(path.read_bytes()).hexdigest()

                checksums = dist / "SHA256SUMS"
                sums = [f"{sha(path)}  {path.name}\n" for path in paths]
                checksums.write_text("".join(sums), encoding="utf-8")
                if mutation == "duplicated checksum":
                    checksums.write_text(sums[0] * 2, encoding="utf-8")
                env = {**os.environ, "RUNNER_TEMP": directory,
                       "RELEASE_SHA": head if mutation != "wrong revision" else "2" * 40,
                       "CHECKSUM_DIGEST": sha(checksums)}
                if mutation == "modified":
                    paths[0].write_bytes(b"changed")
                if mutation == "missing":
                    paths[1].unlink()
                if mutation == "extra":
                    (dist / "unexpected.tar.gz").write_bytes(b"extra")
                result = subprocess.run(["bash", "-c", script], env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, mutation is None, result.stderr)

    def test_single_permanent_branch_policy_is_recorded(self):
        """The lifecycle must be available to future sessions in authoritative docs."""
        phase = (ROOT / "docs/CURRENT_PHASE.md").read_text(encoding="utf-8")
        steering = (ROOT / "STYRDOKUMENT.md").read_text(encoding="utf-8")
        master = (ROOT / "MASTERPROMPT.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("main` + högst en tillfällig utvecklingsbranch", phase)
        self.assertIn("**exakt en permanent Git-branch: `main`**", steering)
        self.assertIn("**en tillfällig utvecklingsbranch**", master)
        self.assertIn("only `main` is permanent", readme)
        for doc in (phase, steering, master, readme):
            self.assertIn("main", doc)
        self.assertIn("**Merge kräver varje gång repoägarens uttryckliga godkännande.**", phase)
        self.assertIn("**Radera därefter den tillfälliga remote-branchen**", phase)

    def test_current_phase_is_unambiguous_and_linked(self):
        """Current authoritative status must not regress to pre-merge PR #4."""
        phase = (ROOT / "docs/CURRENT_PHASE.md").read_text(encoding="utf-8")
        steering = (ROOT / "STYRDOKUMENT.md").read_text(encoding="utf-8")
        master = (ROOT / "MASTERPROMPT.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        self.assertIn("**Senast avslutade fas:** `P0-CI-GOVERNANCE` — **DONE**", phase)
        self.assertIn("**Aktiv produktfas** `P1-INTEGRATED-ACCEPTANCE` — **IN_PROGRESS**", phase)
        self.assertIn("https://github.com/Northsw-spec/Sim/pull/6/checks", phase)
        self.assertIn("15f470e85670546fb59a8fb57d0e173a073410f1", phase)
        self.assertIn("a52bed225581fbc9bc2712317bcf1b1961e5aba5", phase)
        self.assertIn("rules/29378914", phase)
        self.assertIn("48992124746", phase)
        self.assertIn("48992124696", phase)
        self.assertIn("48992124758", phase)
        self.assertIn("| `P0-CI-GOVERNANCE` | **DONE**", phase)
        self.assertIn("| `P1-INTEGRATED-ACCEPTANCE` | **IN_PROGRESS**", phase)

        for doc, text in (
            ("STYRDOKUMENT.md", steering),
            ("MASTERPROMPT.md", master),
            ("README.md", readme),
        ):
            with self.subTest(document=doc):
                self.assertIn("docs/CURRENT_PHASE.md", text)
                self.assertIn("a52bed225581fbc9bc2712317bcf1b1961e5aba5", text)
                self.assertNotIn("Draft PR #4", text)
                self.assertNotIn("Draft PR #5", text)

        self.assertIn("P0-CI-GOVERNANCE` är **DONE**", steering)
        self.assertIn("P1 är fortsatt **IN_PROGRESS**", master)
        self.assertNotIn("P1-INTEGRATED-ACCEPTANCE` är ännu **NOT_STARTED**", master)
        self.assertIn("P0 is DONE", readme)

    def test_documented_engine_coverage_matches_machine_contract(self):
        """Current prose may not silently lag the executable proof contract."""
        contract = json.loads((ROOT / "capabilities/engine-proof-coverage-v1.json").read_text(encoding="utf-8"))
        prose = (ROOT / "docs/ENGINE_PROOF_COVERAGE.md").read_text(encoding="utf-8")
        cases = sum(suite["expectedCases"] for suite in contract["suites"])
        for count, label in ((len(contract["requiredBoundFactKinds"]), "executable fact kinds"),
                             (len(contract["suites"]), "source-owned suites"),
                             (cases, "mandatory native cases")):
            with self.subTest(label=label):
                self.assertEqual(re.findall(r"\*\*(\d+) " + re.escape(label) + r"\*\*", prose), [str(count)])


if __name__ == "__main__":
    unittest.main()
