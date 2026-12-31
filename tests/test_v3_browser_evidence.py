"""Only the owner-approved YadiLab v3 UI is served; keep native evidence semantics."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from sim.binding_registry import describe_graph_capabilities
from sim.semantic_v3 import load_current_fact_catalogue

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

    @unittest.skipUnless(shutil.which("node"), "Node.js required for protocol editor checks")
    def test_protocol_editors_fail_closed_against_backend_binding_registry(self):
        bindings=describe_graph_capabilities()
        bound={kind for contract in bindings for kind in contract["factKinds"]}
        catalogue=load_current_fact_catalogue()
        capabilities={"graphBindingContracts":bindings,
                      "graphFactSchemas":{kind:catalogue[kind] for kind in sorted(bound)}}
        script=f"""
const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const capabilities={json.dumps(capabilities)};
const context={{}};
const moduleSource=fs.readFileSync("webapp/legacy/sim-inspector-contracts.js","utf8")
  .replace(/^export /gm,"")+`\nglobalThis.SimInspectorGate={{
    boundFactKindsFromCapabilities,boundFactSchemasFromCapabilities,
    isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS
  }};`;
vm.runInNewContext(moduleSource,context);
const {{boundFactKindsFromCapabilities,boundFactSchemasFromCapabilities,
  isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS}}=context.SimInspectorGate;
const bound=boundFactKindsFromCapabilities(capabilities);
assert.equal(bound.size,{len(bound)});
const schemas=boundFactSchemasFromCapabilities(capabilities,bound);
assert.equal(Object.keys(schemas).length,{len(bound)});
assert.throws(()=>boundFactSchemasFromCapabilities({{...capabilities,graphFactSchemas:{{}}}},bound));
assert.ok(schemas["network.routing.ospfv3.instance@1"]);
assert.ok(schemas["network.nat.ipv4.static-map@1"]);
assert.ok(schemas["network.service.dhcp-client@3"]);
assert.ok(schemas["network.ipv4.arp@1"]);
assert.ok(schemas["network.ipv4.igmp-querier@1"]);
assert.ok(schemas["network.ipv4.igmp-membership@1"]);
assert.ok(schemas["network.routing.eigrp@1"]);
assert.ok(schemas["network.routing.aodv@1"]);
assert.ok(schemas["network.routing.gpsr@1"]);
assert.ok(schemas["network.routing.dsdv@1"]);
const withoutManet=new Set(bound);
withoutManet.delete("network.routing.gpsr@1");
withoutManet.delete("network.routing.dsdv@1");
assert.equal(isProtocolEditorAvailable("gpsrEditor",withoutManet),false);
assert.equal(isProtocolEditorAvailable("dsdvEditor",withoutManet),false);
const withoutAodv=new Set(bound);withoutAodv.delete("network.routing.aodv@1");
assert.equal(isProtocolEditorAvailable("aodvEditor",withoutAodv),false);
assert.ok(schemas["network.routing.pim-dm@1"]);
assert.ok(schemas["network.routing.pim-sm@1"]);
assert.ok(schemas["network.layer2.mrp@1"]);
assert.ok(schemas["network.routing.ripng.instance@1"]);
assert.ok(schemas["network.routing.ripng.interface@1"]);
const withoutMrp=new Set(bound);withoutMrp.delete("network.layer2.mrp@1");
assert.equal(isProtocolEditorAvailable("mrpEditor",withoutMrp),false);
const withoutRipng=new Set(bound);withoutRipng.delete("network.routing.ripng.interface@1");
assert.equal(isProtocolEditorAvailable("ripngPort",withoutRipng),false);
assert.ok(schemas["network.service.sctp-echo@1"]);
assert.ok(schemas["network.traffic.sctp-association@1"]);
for(const name of ["arpEditor","bfdSessionEditor","vxlanEditor","ipfixEditor","spanningTreeEditor","ntpEditor","snmpEditor",
  "syslogEditor","tftpEditor","igmpQuerier","igmpGroups","eigrpEditor","sctpEditor","mrpEditor","ripngPort","aodvEditor",
  "gpsrEditor","dsdvEditor"])
  assert.equal(isProtocolEditorAvailable(name,bound),true,name);
for(const name of [
  "timingTreeEditor","stunEditor","httpEditor","telnetEditor",
  "ldapEditor","ftpEditor","coapEditor","modbusEditor","mqttEditor",
  "smtpEditor","sipEditor","rtpEditor","mdnsEditor","llmnrEditor",
  "ssdpEditor","bfdEditor","inspectorVlanMembership"])
  assert.equal(isProtocolEditorAvailable(name,bound),false,name);
assert.equal(isProtocolEditorAvailable("pimPort",bound),true);
assert.equal(isProtocolEditorAvailable("missingEditor",bound),false);
assert.throws(()=>boundFactKindsFromCapabilities({{graphBindingContracts:[]}}));
assert.throws(()=>boundFactKindsFromCapabilities({{graphBindingContracts:[
  {{factKinds:["network.routing.fake@0"]}}
]}}));
const inspectorFiles=[
  "sim-inspector.js","sim-inspector-contracts.js","sim-inspector-facts.js",
  "sim-inspector-layer2.js","sim-inspector-routing.js","sim-inspector-services.js",
  "sim-inspector-applications.js","sim-inspector-media.js",
  "sim-inspector-node-editor.js","sim-inspector-operations.js"
];
const source=inspectorFiles.map(name=>fs.readFileSync("webapp/legacy/"+name,"utf8")).join("\\n");
const coordinator=fs.readFileSync("webapp/legacy/sim-inspector.js","utf8");
for(const name of Object.keys(PROTOCOL_EDITOR_FACTS))
  assert.equal(coordinator.includes("function "+name+"("),false,name);
for(const factory of ["createFactEditors","createLayer2Editors","createRoutingEditors",
  "createServiceEditors","createApplicationEditors","createMediaEditors",
  "createOperationsEditors","createInspectorNodeEditor"])
  assert.ok(coordinator.includes(factory+"("),factory);
for(const name of Object.keys(PROTOCOL_EDITOR_FACTS)){{
  if(name==="inspectorVlanMembership")
    assert.match(source,/isProtocolEditorAvailable\\("inspectorVlanMembership"/);
  else assert.ok(source.includes(`runBoundEditor("${{name}}"`),name);
}}
const uiFiles=[
  "webapp/legacy/sim-ui.js",
  "webapp/legacy/ui/workbench-runtime.js",
  "webapp/legacy/ui/workbench-editor.js",
  "webapp/legacy/ui/workbench-execution.js",
  "webapp/legacy/ui/workbench-controls.js",
  "webapp/legacy/ui/workspace-session.js",
  "webapp/legacy/ui/layout-controller.js",
  "webapp/legacy/ui/workspace-actions.js",
  "webapp/legacy/ui/topology-actions.js"
];
const ui=uiFiles.map(file=>fs.readFileSync(file,"utf8")).join("\\n");
assert.match(ui,/api\\("\\/api\\/capabilities"\\)/);
assert.match(ui,/boundFactKindsFromCapabilities\\(capabilities\\)/);
assert.match(ui,/boundFactSchemasFromCapabilities\\(capabilities,boundFactKinds\\)/);
assert.match(source,/function registeredFactEditor\\(container,owner\\)/);
assert.match(source,/createFactEditors\\(editorContext\\)/);
assert.match(source,/createLayer2Editors\\(sharedEditorContext\\)/);
assert.match(source,/createRoutingEditors\\(sharedEditorContext\\)/);
assert.match(source,/createApplicationEditors\\(sharedEditorContext\\)/);
assert.match(source,/createOperationsEditors\\(sharedEditorContext\\)/);
assert.ok(coordinator.includes("createInspectorNodeEditor("));
assert.ok(source.includes("export function createInspectorNodeEditor("));
assert.doesNotMatch(coordinator,/function editorForNode\\(/);
"""
        proc=subprocess.run(["node","-e",script],cwd=ROOT,text=True,
                            capture_output=True,timeout=15,check=False)
        self.assertEqual(proc.returncode,0,proc.stdout+proc.stderr)

    def test_native_root_live_and_pcap_are_one_yadilab_v3_workspace(self):
        app=(ROOT/"sim/http_handler.py").read_text(encoding="utf-8")
        ui_files=(
            ROOT/"webapp/legacy/sim-ui.js",
            ROOT/"webapp/legacy/ui/workbench-runtime.js",
            ROOT/"webapp/legacy/ui/workbench-editor.js",
            ROOT/"webapp/legacy/ui/workbench-execution.js",
            ROOT/"webapp/legacy/ui/workbench-controls.js",
            ROOT/"webapp/legacy/ui/workspace-session.js",
            ROOT/"webapp/legacy/ui/layout-controller.js",
            ROOT/"webapp/legacy/ui/workspace-actions.js",
            ROOT/"webapp/legacy/ui/topology-actions.js",
        )
        ui="\n".join(path.read_text(encoding="utf-8") for path in ui_files)
        native=(ROOT/"webapp/legacy/sim-native-workbench.js").read_text(encoding="utf-8")
        for file in RETIRED:
            self.assertFalse((ROOT/"webapp"/file).exists(),file)
        self.assertIn('if path == "/":',app)
        self.assertIn('legacy" / "index.html"',app)
        self.assertIn('"/legacy/sim-ui.js"',app)
        self.assertIn('"/run-proof-label.js"',app)
        self.assertIn('id="dhcp-pcap-dialog"',app)
        self.assertIn("new TopologyCanvas",ui)
        self.assertIn("attachWorkbenchControls",ui)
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

    def test_native_run_services_have_separate_owners(self):
        from sim.app import AppState

        self.assertEqual(AppState.engine_info.__qualname__,
                         "EngineRunSetupMixin.engine_info")
        self.assertEqual(AppState._run_worker.__qualname__,
                         "EngineRunWorkerMixin._run_worker")
        self.assertEqual(AppState.start_run.__qualname__,
                         "EngineRunApiMixin.start_run")
        app = (ROOT / "sim/app.py").read_text(encoding="utf-8")
        handler = (ROOT / "sim/http_handler.py").read_text(encoding="utf-8")
        server = (ROOT / "sim/http_server.py").read_text(encoding="utf-8")
        self.assertNotIn("def _run_worker(", app)
        self.assertNotIn("def _run_worker(", handler)
        self.assertNotIn("class SimRequestHandler", app)
        self.assertIn("class SimRequestHandler", handler)
        self.assertIn("class SimHTTPServer", server)
        from sim.http_handler import SimRequestHandler
        from sim.http_server import SimHTTPServer
        from sim.app import SimRequestHandler as PublicHandler, SimHTTPServer as PublicServer
        self.assertIs(PublicHandler, SimRequestHandler)
        self.assertIs(PublicServer, SimHTTPServer)
        runtime = (ROOT / "webapp/legacy/ui/workbench-runtime.js").read_text(encoding="utf-8")
        controls = (ROOT / "webapp/legacy/ui/workbench-controls.js").read_text(encoding="utf-8")
        entry = (ROOT / "webapp/legacy/sim-ui.js").read_text(encoding="utf-8")
        editor = (ROOT / "webapp/legacy/ui/workbench-editor.js").read_text(encoding="utf-8")
        execution = (ROOT / "webapp/legacy/ui/workbench-execution.js").read_text(encoding="utf-8")
        self.assertIn("attachWorkbenchEditor", runtime)
        self.assertIn("attachWorkbenchExecution", runtime)
        self.assertNotIn("new TopologyCanvas", runtime)
        self.assertIn("new TopologyCanvas", editor)
        self.assertIn("attachWorkbenchControls", editor)
        self.assertIn("attachSimRunController", execution)
        self.assertIn('addEventListener("beforeunload"', controls)
        self.assertIn("createWorkbenchRuntime", entry)
        self.assertNotIn("function bind()", entry)


if __name__=="__main__":
    unittest.main()
