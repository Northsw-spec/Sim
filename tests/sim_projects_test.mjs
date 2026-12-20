import assert from "node:assert/strict";
import {attachSimProjects} from "../webapp/legacy/sim-projects.js";

let releaseLayout;
const layoutReady = new Promise(resolve => { releaseLayout = resolve; });
const requests = [];
const savedProjects = {
  value: "",
  options: [],
  replaceChildren(){ this.options = []; this.value = ""; },
  append(option){
    this.options.push(option);
    if (!this.value) this.value = option.value;
  },
};
globalThis.document = {
  createElement:()=>({value:"",textContent:""}),
};

const documentV3 = {
  schemaVersion:3,
  id:"network-race-test",
  revision:0,
  elements:[],
  relations:[],
  facts:[],
};
const state = {
  epoch:1,
  document:documentV3,
  layout:{positions:{},zoom:1},
  name:"Imported project",
  dirty:true,
  networkDirty:true,
  projectId:null,
  baseRevision:null,
  sourceRevision:0,
  baseLayoutRevision:0,
};
const api = async(path,body)=>{
  requests.push({path,body});
  if(path==="/api/projects/save"){
    return {
      id:"saved-race-test",
      name:state.name,
      revision:1,
      document:{...body.document,revision:1},
      viewLayout:body.viewLayout,
    };
  }
  if(path==="/api/projects"){
    return {items:[{id:"saved-race-test",name:"Imported project",revision:1}]};
  }
  throw Error(`Unexpected API request: ${path}`);
};
const verified = async(document,viewLayout)=>({
  document,
  viewLayout,
  sourceDocumentSha256:"a".repeat(64),
});
const projects = attachSimProjects({
  $:id=>id==="saved-projects"?savedProjects:null,
  state,
  api,
  validateSource:verified,
  setSource(source,name,info){
    state.document=source.document;
    state.layout=source.viewLayout;
    state.name=name;
    state.projectId=info.projectId;
    state.baseRevision=info.baseRevision;
    state.epoch++;
  },
  capturePresentation(){},
  notice(){},
  details(){},
  importer:null,
  getCanvas:()=>null,
  waitForAutoLayout:()=>layoutReady,
});

const saving = projects.saveProject();
let replacementReady=false;
const waitingForSave=projects.waitForSave().then(()=>{replacementReady=true;});
await Promise.resolve();
assert.equal(replacementReady,false,"replacement must wait for the pending save");
assert.equal(requests.some(item=>item.path==="/api/projects/save"),false,
  "save must wait while automatic layout is still running");

const finalLayout = {
  positions:{nodeA:{x:240,y:120}},
  routes:{},
  zoom:0.9,
  layoutRevision:1,
};
state.layout=finalLayout;
releaseLayout();
await saving;
await waitingForSave;
assert.equal(replacementReady,true,"replacement may continue after save completion");

const saveRequest=requests.find(item=>item.path==="/api/projects/save");
assert.ok(saveRequest,"the project save request should be sent");
assert.deepEqual(saveRequest.body.viewLayout,finalLayout,
  "the save must contain the layout produced by the completed worker");
assert.ok(requests.some(item=>item.path==="/api/projects"),
  "a successful save should refresh the saved-project list");
assert.ok(savedProjects.options.some(option=>option.value==="saved-race-test"),
  "the newly saved project should appear in the project selector");
console.log("PASS: saved-project waits for imported auto-layout and refreshes the project list");

const replacement=projects.beginReplacement();
state.layout.positions.nodeA.x++;
assert.throws(()=>projects.ensureReplacement(replacement),/Arbetsytan ändrades/,
  "an asynchronous open or new-project operation must preserve newer layout edits");
const nextReplacement=projects.beginReplacement();
projects.beginReplacement();
assert.throws(()=>projects.ensureReplacement(nextReplacement),/Arbetsytan ändrades/,
  "a later replacement must invalidate an earlier one");
state.busy=true;
assert.throws(()=>projects.beginReplacement(),/operation pågår/);
state.busy=false;
console.log("PASS: project replacement preserves concurrent workspace changes");
