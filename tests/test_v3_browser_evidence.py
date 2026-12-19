"""Only the owner-approved YadiLab v3 UI is served; keep native evidence semantics."""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RETIRED = ("v3.html","v3.css","v3.js","v3-renderer.js",
           "v3-dhcp.js","v3-run.js","v3-native-root.js","styles.css")


class BrowserEvidencePresentationTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js required for proof-label checks")
    def test_sole_workbench_preserves_native_evidence_truthfulness(self):
        script = r"""
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const context={};
vm.runInNewContext(fs.readFileSync("webapp/run-proof-label.js","utf8"),context);
const {describe}=context.SimRunProof;
assert.equal(describe("ENGINE_TESTED",{assertions:[]}).level,"CONSTRUCTION_ONLY");
assert.match(describe("ENGINE_TESTED",{}).text,/ingen verifierad paketleverans/);
assert.equal(describe("CUSTOM_ASSERTIONS_PASSED",{assertions:[]}).level,
  "BEHAVIOR_EVIDENCE_MISSING");
assert.equal(describe("CUSTOM_ASSERTIONS_PASSED",{assertions:[{passed:true}]}).level,
  "ASSERTIONS_PASSED");
assert.equal(describe("CUSTOM_ASSERTIONS_FAILED",{assertions:[]}).level,"NOT_VERIFIED");
assert.equal(describe("QUEUED",null).level,"NOT_VERIFIED");
"""
        proc=subprocess.run(["node","-e",script],cwd=ROOT,text=True,
                            capture_output=True,timeout=15,check=False)
        self.assertEqual(proc.returncode,0,proc.stdout+proc.stderr)

    def test_native_root_live_and_pcap_are_one_yadilab_v3_workspace(self):
        app=(ROOT/"sim/app.py").read_text(encoding="utf-8")
        ui=(ROOT/"webapp/legacy/sim-ui.js").read_text(encoding="utf-8")
        native=(ROOT/"webapp/legacy/sim-native-workbench.js").read_text(encoding="utf-8")
        for file in RETIRED:
            self.assertFalse((ROOT/"webapp"/file).exists(),file)
        self.assertIn('if path == "/":',app)
        self.assertIn('legacy" / "index.html"',app)
        self.assertIn('"/legacy/sim-ui.js"',app)
        self.assertIn('"/run-proof-label.js"',app)
        self.assertIn('id="dhcp-pcap-dialog"',app)
        self.assertIn("new TopologyCanvas",ui)
        self.assertIn("attachNativeWorkbench",ui)
        self.assertIn("projectFromV3",ui)
        self.assertIn('"/api/tools/dhcp-pcap/analyze"',ui)
        self.assertIn("simulation.nativeRoot",native)
        self.assertIn('"/api/runs"',native)
        self.assertIn('"/live"',native)
        self.assertIn('"/observations"',native)
        self.assertIn("controlToken",native)
        self.assertIn("JSON.stringify(state.document)",native)
        self.assertIn("SimRunProof",native)
        self.assertIn("originalråevidens",native.lower())
        self.assertNotIn('window.location.assign("/advanced")',ui)
        self.assertNotIn('"/api/projects/migrate"',ui)
        self.assertTrue((ROOT/"webapp/legacy/vendor/elk-api.js").is_file())


if __name__=="__main__":
    unittest.main()
