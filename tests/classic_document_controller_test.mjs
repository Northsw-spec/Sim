import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-document-controller.js", import.meta.url), "utf8");
const context = {};
vm.runInNewContext(source, context, {filename:"classic-document-controller.js"});
const state = {
  document:{schemaVersion:2,revision:1,devices:[{id:"host-a"}],links:[]},
  workspaceEpoch:2, viewLayout:{positions:{"host-a":{x:10,y:20}},zoom:1},
  baseLayoutRevision:5, engineReadiness:null,
};
let validation;
let dirtyCalls=0, renderCalls=0, toastMessages=[];
const controller=context.SimClassicDocumentController.create({
  state, validateCandidate:(candidate,layout)=>validation
    ? validation(candidate,layout)
    : Promise.resolve({document:candidate,viewLayout:layout,engineCompilable:true,engineBlocker:null}),
  isV2:doc=>(doc??state.document).schemaVersion===2,
  markDirty:()=>dirtyCalls++, renderAll:()=>renderCalls++,
  toast:message=>toastMessages.push(message), clone:structuredClone,
});

let resolveStale;
validation=()=>new Promise(resolve=>{resolveStale=resolve;});
const superseded=state.document;
const staleCandidate=structuredClone(superseded);
staleCandidate.devices.push({id:"in-flight"});
const staleCommit=controller.commitDocumentCandidate(staleCandidate);
state.document={schemaVersion:2,revision:9,devices:[{id:"newer"}],links:[]};
const newer=state.document;
resolveStale({document:staleCandidate,viewLayout:{positions:{},zoom:1},engineCompilable:true});
await assert.rejects(staleCommit,/nätverket ändrades/);
assert.equal(state.document,newer,"a stale validation must not replace newer workspace state");
console.log("PASS stale document candidate rejected");

state.document=superseded;
state.viewLayout={positions:{"host-a":{x:10,y:20}},zoom:1};
let resolveLayout;
validation=()=>new Promise(resolve=>{resolveLayout=resolve;});
const layoutCandidate=structuredClone(superseded);
layoutCandidate.devices.push({id:"host-b"});
const layoutCommit=controller.commitDocumentCandidate(layoutCandidate);
state.viewLayout={positions:{"host-a":{x:250,y:170},"layout-only":{x:4,y:5}},zoom:1.4};
resolveLayout({document:layoutCandidate,viewLayout:{positions:{"host-a":{x:10,y:20}},zoom:1},engineCompilable:true,engineBlocker:null});
await layoutCommit;
assert.equal(state.document,layoutCandidate);
assert.deepEqual(JSON.parse(JSON.stringify(state.viewLayout)), {
  positions:{"host-a":{x:250,y:170}},zoom:1.4,layoutRevision:5,
});
assert.equal(state.engineReadiness.compilable,true);
console.log("PASS presentation edits survive document validation");

validation=null;
await controller.applyV2Mutation(doc=>doc.devices.push({id:"host-c"}),"Changed");
assert.deepEqual(state.document.devices.map(device=>device.id),["host-a","host-b","host-c"]);
assert.equal(dirtyCalls,1);
assert.equal(renderCalls,1);
assert.deepEqual(toastMessages,["Changed"]);
console.log("PASS validated v2 mutation applies atomically");
