import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-import.js", import.meta.url), "utf8");
const context = {};
vm.runInNewContext(source, context, {filename:"classic-import.js"});
const importer = context.SimClassicImport.create({
  $:()=>({}), $$:()=>[], state:{}, api:()=>{}, isV2:()=>true,
  activeNetwork:()=>({modules:[],links:[],settings:[]}), markDirty:()=>{},
  renderAll:()=>{}, toast:()=>{}, closeDialog:()=>{},
});
const vlans=importer.mappingFields("vlans");
assert.deepEqual(JSON.parse(JSON.stringify(vlans[0])),["id",["id","vlanobjectid"]]);
assert.deepEqual(JSON.parse(JSON.stringify(importer.mappingFields("links").map(([name])=>name))),[
  "id","sourceModuleId","sourceGate","sourceIndex","destinationModuleId",
  "destinationGate","destinationIndex","channelType","channelParameters",
]);
assert.equal(importer.suggestedColumn(["Port", "IP Address", "VLAN"],
  ["ipv4", "ipaddress"]),"1");
assert.equal(importer.suggestedColumn(["source port"],["sourceport"]),"0");
console.log("PASS explicit device and link import fields");
console.log("PASS normalized CSV column selection");
console.log("PASS typed fact mappings remain explicit");
