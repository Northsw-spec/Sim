import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-projects.js", import.meta.url), "utf8");
const context = {structuredClone};
vm.runInNewContext(source, context, {filename:"classic-projects.js"});
const originalDocument = {schemaVersion:2,revision:0,devices:[{id:"host-a"}],links:[]};
const state = {
  document:originalDocument, viewLayout:{positions:{"host-a":{x:10,y:20}},zoom:1},
  projectId:null,baseRevision:null,baseLayoutRevision:null,
  projectName:"Workspace",workspaceEpoch:3,savePending:false,dirty:true,
};
let resolveSave, saveCalls=0, savedCalls=0, dirtyCalls=0;
const toasts=[];
const controller=context.SimClassicProjects.create({
  $:()=>({}),state,
  api:(path,options)=>{
    assert.equal(path,"/api/projects/save");
    assert.equal(options.method,"POST");
    saveCalls++;
    return new Promise(resolve=>{resolveSave=resolve;});
  }, validateCandidate:async()=>{}, isV2:doc=>(doc??state.document).schemaVersion===2,
  markDirty:()=>dirtyCalls++, markSaved:()=>savedCalls++, setProjectTitle:()=>{},
  renderAll:()=>{},toast:message=>toasts.push(message),openDialog:()=>{},closeDialog:()=>{},
  resetTrainingHistory:()=>{},freshDocument:()=>({schemaVersion:1,modules:[],links:[],settings:[]}),
  downloadFile:()=>{},slug:value=>value,selectTab:()=>{},openTypedEditor:()=>{},
});
const save=controller.saveProject();
await controller.saveProject();
assert.equal(saveCalls,1,"concurrent saves are coalesced");
const sentDocument=structuredClone(originalDocument);
state.document={...originalDocument,devices:[...originalDocument.devices,{id:"unsaved-device"}]};
resolveSave({id:"project-1",revision:1,document:sentDocument,
  viewLayout:{positions:{"host-a":{x:10,y:20}},zoom:1,layoutRevision:4}});
await save;
assert.equal(state.projectId,"project-1");
assert.equal(state.baseRevision,1);
assert.equal(state.baseLayoutRevision,4);
assert.equal(state.document.revision,1);
assert.deepEqual(state.document.devices.map(device=>device.id),["host-a","unsaved-device"],
  "later edits stay in the workspace after an earlier snapshot is saved");
assert.equal(state.viewLayout.layoutRevision,4);
assert.equal(savedCalls,0);
assert.equal(dirtyCalls,1);
assert.ok(toasts.some(message=>message.includes("äldre revision")));
assert.equal(state.savePending,false);
console.log("PASS concurrent save preserves later workspace edits");
