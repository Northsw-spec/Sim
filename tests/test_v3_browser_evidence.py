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
        self.assertLess(advanced.index('/api-client.js'), advanced.index('/v3.js'))
        self.assertLess(classic.index('/run-proof-label.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/api-client.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-document.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-runs.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-canvas.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-document-controller.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-projects.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-import.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-inspector.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-scenarios.js'), classic.index('/app.js'))
        self.assertLess(classic.index('/classic-models.js'), classic.index('/app.js'))
        self.assertLess(advanced.index('/v3-dhcp.js'), advanced.index('/v3.js'))
        self.assertLess(advanced.index('/v3-run.js'), advanced.index('/v3.js'))
        self.assertLess(advanced.index('/v3-native-root.js'), advanced.index('/v3.js'))
        self.assertLess(advanced.index('/v3-renderer.js'), advanced.index('/v3.js'))
        app = (ROOT / "sim/app.py").read_text(encoding="utf-8")
        self.assertIn('"/run-proof-label.js": "run-proof-label.js"', app)
        self.assertIn('"/v3-dhcp.js": "v3-dhcp.js"', app)
        self.assertIn('"/v3-run.js": "v3-run.js"', app)
        self.assertIn('"/v3-native-root.js": "v3-native-root.js"', app)
        self.assertIn('"/v3-renderer.js": "v3-renderer.js"', app)
        self.assertIn('"/classic-runs.js": "classic-runs.js"', app)
        self.assertIn('"/classic-canvas.js": "classic-canvas.js"', app)
        self.assertIn('"/classic-document-controller.js": "classic-document-controller.js"', app)
        self.assertIn('"/classic-projects.js": "classic-projects.js"', app)
        self.assertIn('"/classic-import.js": "classic-import.js"', app)
        self.assertIn('"/classic-inspector.js": "classic-inspector.js"', app)
        self.assertIn('"/classic-scenarios.js": "classic-scenarios.js"', app)
        self.assertIn('"/classic-models.js": "classic-models.js"', app)
        native_editor = (ROOT / "webapp/v3-native-root.js").read_text(encoding="utf-8")
        self.assertIn('"native-root-icmp-probe"', native_editor)
        self.assertIn('"native-root-icmp-probes"', native_editor)
        self.assertIn('d.simulation.nativeRoot.icmpProbes=icmpProbes', native_editor)
        self.assertIn("d.simulation.nativeRoot.icmpProbe=icmpProbe", native_editor)


    @unittest.skipUnless(shutil.which("node"), "Node.js is required for JavaScript UI contracts")
    def test_v3_run_controller_guards_double_submit_stale_responses_and_proof(self):
        script = r"""
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const source = fs.readFileSync("webapp/v3-run.js", "utf8");
const context = {setTimeout: () => { throw Error("unexpected polling timer"); }};
context.SimRunProof = {describe: status => ({
  level: status === "ENGINE_TESTED" ? "CONSTRUCTION_ONLY" : "NOT_VERIFIED",
  text: "No packet evidence"
})};
vm.runInNewContext(source, context);
const elements = {
  run: {disabled: false}, "run-status": {textContent: ""},
  "run-observe": {}, "run-export": {}, "run-observations": {},
  "run-live": {}, "live-status": {}, "live-controls": {querySelectorAll: () => []}
};
const state = {
  document: {schemaVersion: 3, elements: []},
  readiness: {compilable: true}, busy: false, epoch: 1, run: null
};
let starts = 0, reads = 0, startResolve, observationResolve;
const statuses = [];
const api = (path, body) => {
  if (path === "/api/runs") {
    starts++;
    assert.equal(body.document.schemaVersion, 3);
    return new Promise(resolve => { startResolve = resolve; });
  }
  if (path === "/api/runs/run-1/observations") {
    return new Promise(resolve => { observationResolve = resolve; });
  }
  reads++;
  assert.equal(path, "/api/runs/run-1");
  return Promise.resolve({id: reads === 2 ? "another-run" : "run-1",
    status: "ENGINE_TESTED", manifest: {assertions: []}});
};
const control = context.SimV3Run.create({
  $: id => elements[id], api, state,
  clone: value => JSON.parse(JSON.stringify(value)),
  statusText: value => statuses.push(value),
  ensureUnchanged: epoch => {
    if (state.epoch !== epoch) throw Error("changed");
  }
});
(async () => {
  const first = control.doRun();
  const second = control.doRun();
  assert.equal(starts, 1, "concurrent clicks must not enqueue two runs");
  assert.equal(control.isBusy(), true);
  assert.equal(elements.run.disabled, true);
  startResolve({id: "run-1", status: "QUEUED"});
  await Promise.all([first, second]);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(reads, 1);
  assert.equal(JSON.parse(elements["run-status"].textContent).evidenceLevel,
    "CONSTRUCTION_ONLY");
  assert.equal(control.isBusy(), false);
  assert.equal(elements.run.disabled, false);

  assert.equal(elements["run-observe"].hidden, false);
  assert.equal(elements["run-export"].hidden, false);
  let reading = control.showObservations();
  observationResolve({
    runId: "run-1", status: "ENGINE_TESTED", claim: "ENGINE_VECTOR_OBSERVATION_ONLY",
    observations: [{simTimeSeconds: "2", engineModule: "Test.a.app[0]", signal: "rtt:vector",
                    rawValue: "0.001", sourceLine: 30}], matchingSamples: 1
  });
  await reading;
  assert.match(elements["run-observations"].textContent, /rtt:vector = 0.001/);

  reading = control.showObservations();
  observationResolve({
    runId: "another-run", status: "ENGINE_TESTED", claim: "ENGINE_VECTOR_OBSERVATION_ONLY",
    observations: [{signal: "MUST_NOT_DISPLAY"}], matchingSamples: 1
  });
  await reading;
  assert.match(elements["run-observations"].textContent, /kunde inte verifieras/);
  assert.doesNotMatch(elements["run-observations"].textContent, /MUST_NOT_DISPLAY/);

  reading = control.showObservations();
  const stale = control.doRun();
  assert.equal(starts, 2);
  state.epoch = 2;
  state.document = {schemaVersion: 3, elements: [{id: "different"}]};
  state.run = null;
  startResolve({id: "run-2", status: "QUEUED"});
  await stale;
  observationResolve({runId:"run-1", status:"ENGINE_TESTED", observations:[]});
  await reading;
  assert.equal(elements["run-observations"].hidden, true);
  assert.equal(elements["run-observations"].textContent, "");
  assert.equal(reads, 1, "stale start must not poll overwritten document");
  assert.ok(!statuses.some(x => x.includes("Motorstart avvisad")),
    "stale response must not overwrite current status");

  const mutated = control.doRun();
  assert.equal(starts, 3);
  state.document = {schemaVersion: 3, elements: [{id: "direct-source-change"}]};
  state.run = null;
  startResolve({id: "run-3", status: "QUEUED"});
  await mutated;
  assert.equal(reads, 1, "same-epoch mutated source must not start polling");
  assert.equal(state.run, null, "stale run cannot attach to a different source");

  // A correct transport status with another run's identity must not be
  // presented as proof of the requested run's network behavior.
  const crossRun = control.doRun();
  assert.equal(starts, 4);
  startResolve({id:"run-1",status:"QUEUED"});
  await crossRun;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(reads, 2);
  assert.match(statuses.at(-1), /Kunde inte läsa körstatus/);
  assert.equal(state.run.active, false);
  assert.ok(!elements["run-status"].textContent.includes('"evidenceLevel"'),
    "cross-run receipt cannot be displayed as engine evidence");
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
        proc = subprocess.run(
            ["node", "-e", script], cwd=ROOT, text=True,
            capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
