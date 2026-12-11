"""Browser UI truthfulness and extracted DHCP workflow regressions."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class BrowserEvidencePresentationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
    def test_browser_modules_preserve_evidence_levels_and_dhcp_controls(self):
        script = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const context = {};
for (const name of ["run-proof-label.js", "v3-dhcp.js"]) {
  const source = fs.readFileSync(path.join(process.cwd(), "webapp", name), "utf8");
  vm.runInNewContext(source, context, {filename: name});
}
const {describe} = context.SimRunProof;
const construction = describe("ENGINE_TESTED", {assertions: []});
assert.equal(construction.level, "CONSTRUCTION_ONLY");
assert.match(construction.text, /ingen verifierad paketleverans/);
assert.equal(describe("CUSTOM_ASSERTIONS_PASSED", {assertions: []}).level,
  "BEHAVIOR_EVIDENCE_MISSING");
assert.equal(describe("CUSTOM_ASSERTIONS_PASSED",
  {assertions: [{passed: true}, {passed: true}]}).level, "ASSERTIONS_PASSED");
assert.equal(describe("CUSTOM_ASSERTIONS_PASSED",
  {assertions: [{passed: false}]}).level, "BEHAVIOR_EVIDENCE_MISSING");
assert.equal(describe("CUSTOM_ASSERTIONS_FAILED", {assertions: []}).level,
  "NOT_VERIFIED");
assert.equal(describe("QUEUED", null).level, "NOT_VERIFIED");
const report = context.SimV3Dhcp.formatReport({
  captureSha256: "abc123", capturedFrameRecords: 3,
  observedDhcpFrames: 2, clients: [], observedLeases: [],
  issues: [], events: []
});
assert.match(report, /DHCP-PCAP · faktisk paketanalys \(inte motorverifiering\)/);
assert.match(report, /SHA-256: abc123/);
assert.match(report, /Inga DHCP-paket i inspelningen/);
assert.match(report, /Inga av de kontrollerade avvikelserna observerades/);
const elements = {
  "dhcp-pcap-file": {files: [{size: 4}]},
  "dhcp-analyze": {disabled: false},
  "dhcp-report": {textContent: ""}
};
let calls = 0;
const analyzer = context.SimV3Dhcp.create({
  $: id => elements[id],
  api: () => { calls++; throw Error("not expected"); },
  statusText: () => {}
});
analyzer().then(() => {
  assert.match(elements["dhcp-report"].textContent, /Välj en giltig PCAP/);
  assert.equal(calls, 0);
  assert.equal(elements["dhcp-analyze"].disabled, false);
}).catch(error => { console.error(error); process.exitCode = 1; });
"""
        proc = subprocess.run(
            ["node", "-e", script], cwd=ROOT, text=True,
            capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_both_editors_load_modules_before_consumers(self):
        advanced = (ROOT / "webapp/v3.html").read_text(encoding="utf-8")
        classic = (ROOT / "webapp/index.html").read_text(encoding="utf-8")
        self.assertLess(advanced.index('/run-proof-label.js'), advanced.index('/v3.js'))
        self.assertLess(classic.index('/run-proof-label.js'), classic.index('/app.js'))
        self.assertLess(advanced.index('/v3-dhcp.js'), advanced.index('/v3.js'))
        app = (ROOT / "sim/app.py").read_text(encoding="utf-8")
        self.assertIn('"/run-proof-label.js": "run-proof-label.js"', app)
        self.assertIn('"/v3-dhcp.js": "v3-dhcp.js"', app)


if __name__ == "__main__":
    unittest.main()
