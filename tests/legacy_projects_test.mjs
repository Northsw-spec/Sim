import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

let source = await readFile(new URL("../webapp/legacy/sim-projects.js", import.meta.url), "utf8");
source = source.replace(/^import \{exportedProject\} from ".\/sim-adapter.js";\s*/m, "")
  .replace("export function attachSimProjects", "function attachSimProjects") +
  "\nthis.attachSimProjects = attachSimProjects;";

const pending = new Map();
const saved = {value:"project-a"};
const state = {
  document:{schemaVersion:3,id:"current",revision:0},
  layout:{positions:{},zoom:1},name:"Current",epoch:4,sourceRevision:0,
  dirty:false,networkDirty:true,projectId:null,baseRevision:null,
  baseLayoutRevision:0,view:{nodes:[]},
};
const validated = [];
const context = {
  structuredClone,
  exportedProject:(_document,layout,name)=>({document:state.document,layout,name}),
  window:{confirm:()=>true},
};
vm.runInNewContext(source, context, {filename:"sim-projects.js"});
const controller = context.attachSimProjects({
  $:id=>id==="saved-projects"?saved:{}, state,
  api:path=>new Promise((resolve,reject)=>pending.set(path,{resolve,reject})),
  validateSource:async document=>{validated.push(document.id);return {
    document,viewLayout:{positions:{},zoom:1},
  };},
  setSource:(verified,name,info)=>{
    state.document=verified.document;state.layout=verified.viewLayout;
    state.name=name;state.epoch++;state.dirty=!info.saved;
    state.networkDirty=!info.saved;state.projectId=info.projectId||null;
    state.sourceRevision=verified.document.revision;
    state.baseRevision=info.baseRevision??null;
  },
  capturePresentation:()=>{},notice:()=>{},details:()=>{},importer:{inspect:async()=>{}},
  getCanvas:()=>({interaction:null}),
});
const project = id=>({id,name:id,document:{schemaVersion:3,id,revision:7},
  viewLayout:{positions:{},zoom:1}});

const openingA = controller.openProject();
saved.value="project-b";
const openingB = controller.openProject();
pending.get("/api/projects/project-a").resolve(project("project-a"));
await assert.rejects(openingA,/Arbetsytan ändrades medan projektet lästes in/);
pending.get("/api/projects/project-b").resolve(project("project-b"));
await openingB;
assert.equal(state.document.id,"project-b");
assert.deepEqual(validated,["project-b"],"stale project A must not reach validation or commit");
console.log("PASS latest project open wins over stale response");

let releaseFile;
const importing = controller.importProject([{
  name:"slow.sim",size:64,
  text:()=>new Promise(resolve=>{releaseFile=resolve;}),
}]);
saved.value="project-c";
const openingC = controller.openProject();
releaseFile(JSON.stringify({document:{schemaVersion:3,id:"stale-import",revision:0}}));
await assert.rejects(importing,/Arbetsytan ändrades medan projektet lästes in/);
pending.get("/api/projects/project-c").resolve(project("project-c"));
await openingC;
assert.equal(state.document.id,"project-c");
assert.deepEqual(validated,["project-b","project-c"],
  "an older file import must not validate after a newer project open");
console.log("PASS newer project open invalidates pending import");
