import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source=await readFile(new URL("../webapp/classic-scenarios.js",import.meta.url),"utf8");
const context={};
vm.runInNewContext(source,context,{filename:"classic-scenarios.js"});
const base=()=>({schemaVersion:1,revision:0,modules:[],links:[],settings:[]});
function makeController(state,api,observed){
  return context.SimClassicScenarios.create({
    $:selector=>observed.elements[selector] ||= {close(){observed.closed++},showModal(){observed.opened++}},
    state,api,twoDigits:value=>String(value).padStart(2,"0"),
    resetTrainingHistory:()=>observed.reset++,ensurePosition:(module,index)=>{
      state.viewLayout.positions[module.id]={x:90+index*20,y:90};
    },markDirty:()=>{state.dirty=true},renderAll:()=>observed.rendered++,
    selectTab:name=>observed.tab=name,toast:message=>observed.toasts.push(message),
  });
}
const scenario={id:"scenario-1",title:"Direct hosts"};
let resolveLoad;
const observed={elements:{},closed:0,opened:0,reset:0,rendered:0,tab:null,toasts:[]};
let state={document:base(),viewLayout:{positions:{},zoom:1},dirty:false,workspaceEpoch:1,
  currentScenario:scenario,trainingScenarioId:null,projectId:null,baseRevision:null,
  baseLayoutRevision:null,selected:null,engineReadiness:null};
const staleController=makeController(state,()=>new Promise(resolve=>{resolveLoad=resolve}),observed);
const staleLoad=staleController.loadScenarioIntoWorkspace();
const newer=base();newer.revision=4;state.document=newer;
resolveLoad({document:base()});
await staleLoad;
assert.equal(state.document,newer,"late scenario data cannot overwrite a newer workspace");
assert.equal(observed.rendered,0);
assert.ok(observed.toasts.some(message=>message.includes("ändrades")));
console.log("PASS stale scenario response rejected");

state={document:base(),viewLayout:{positions:{},zoom:1},dirty:false,workspaceEpoch:8,
  currentScenario:scenario,trainingScenarioId:null,projectId:"old",baseRevision:5,
  baseLayoutRevision:2,selected:{kind:"module",id:"old"},engineReadiness:null};
const successful=makeController(state,async()=>({document:base()}),observed);
await successful.loadScenarioIntoWorkspace();
assert.equal(state.workspaceEpoch,9);
assert.equal(state.trainingScenarioId,"scenario-1");
assert.equal(state.document.provenance.trainingScenarioId,"scenario-1");
assert.equal(state.projectId,null);
assert.equal(state.projectName,"Direct hosts");
assert.equal(state.dirty,true);
assert.equal(observed.reset,1);
assert.equal(observed.rendered,1);
assert.equal(observed.tab,"inspector");
assert.ok(observed.toasts.some(message=>message.includes("kopierat till arbetsytan")));
console.log("PASS scenario loads as an explicitly tagged workspace copy");
