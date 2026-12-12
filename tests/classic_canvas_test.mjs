import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-canvas.js", import.meta.url), "utf8");
const context = {};
vm.runInNewContext(source, context, {filename:"classic-canvas.js"});
const state = {viewLayout:{positions:{},zoom:1}, canvasNodeElements:new Map(),
  canvasLinkElements:new Map(), document:{schemaVersion:1}, selected:null,
  suppressClick:false};
const canvas = context.SimClassicCanvas.create({
  $:selector=>selector === "#topology" ? {clientWidth:820,clientHeight:580} : {},
  state, activeNetwork:()=>({modules:[],links:[],settings:[]}),
  isV2:()=>false, knownProfiles:{}, selectItem:()=>{}, openTypedEditor:()=>{},
  renderTypedFields:()=>{}, makeEmpty:()=>({}), typeTitle:()=>"host",
  shortType:value=>value, twoDigits:value=>String(value).padStart(2,"0"),
});
const position = canvas.ensurePosition({id:"third-row"}, 3);
assert.deepEqual(JSON.parse(JSON.stringify(position)), {x:90,y:235});
assert.equal(state.viewLayout.positions["third-row"], position,
  "presentation position is retained in view state");
console.log("PASS deterministic presentation-only position");

state.viewLayout.positions = {left:{x:100,y:100},right:{x:300,y:200}};
const modules = new Map([
  ["left",{id:"left",gateSizes:{ethg:2}}],
  ["right",{id:"right",gateSizes:{ethg:2}}],
]);
const geometry = canvas.linkGeometry({
  source:{moduleId:"left",gate:"ethg",index:1},
  destination:{moduleId:"right",gate:"ethg",index:0},
}, modules);
assert.deepEqual(JSON.parse(JSON.stringify(geometry)), {
  path:"M 170 104.5 C 200 104.5, 200 195.5, 230 195.5",
  x:200, y:143,
});
assert.equal(canvas.linkGeometry({source:{moduleId:"missing"},destination:{moduleId:"right"}}, modules), null);
console.log("PASS explicit-endpoint link projection");
