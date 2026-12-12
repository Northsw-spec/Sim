import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-inspector.js", import.meta.url), "utf8");
const context = {structuredClone};
vm.runInNewContext(source, context, {filename:"classic-inspector.js"});
const documentValue={schemaVersion:2,revision:3,devices:[{id:"host-a",nedType:"inet.node.inet.StandardHost"}],links:[]};
const state={document:documentValue,viewLayout:{positions:{"host-a":{x:1,y:2}},zoom:0.8}};
let request;
const inspector=context.SimClassicInspector.create({
  $:()=>({}),state,
  api:(path,options)=>{
    request={path,options};
    return Promise.resolve({document:documentValue,viewLayout:options.body.project.viewLayout});
  },
  activeNetwork:()=>({modules:state.document.schemaVersion===2?state.document.devices:state.document.modules,links:[],settings:[]}),
  isV2:doc=>(doc??state.document).schemaVersion===2,knownProfiles:{},
  getModule:id=>documentValue.devices.find(item=>item.id===id),getLink:()=>null,
  commitDocumentCandidate:async()=>{},applyV2Mutation:async()=>{},reconcileInterfaces:()=>{},
  markDirty:()=>{},renderAll:()=>{},selectItem:()=>{},toast:()=>{},
});
const candidate={schemaVersion:2,devices:[{id:"host-a",nedType:"inet.node.inet.StandardHost"}],links:[]};
await inspector.validateCandidate(candidate,{positions:{"host-a":{x:10,y:20},deleted:{x:2,y:3}},zoom:0,layoutRevision:8});
assert.equal(request.path,"/api/projects/validate");
assert.deepEqual(JSON.parse(JSON.stringify(request.options.body.project.viewLayout)),{
  positions:{"host-a":{x:10,y:20}},zoom:1,layoutRevision:8,
});
console.log("PASS inspector validation retains layout revision and prunes stale positions");

inspector.validateCurrentDocument();
state.document={schemaVersion:1,modules:[{id:"bad id",nedType:"inet.node.Host"}],links:[],settings:[]};
await assert.rejects(async()=>inspector.validateCurrentDocument(),/Ogiltigt enhets-ID/);
console.log("PASS document preflight rejects invalid identifiers");
