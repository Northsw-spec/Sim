import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source=await readFile(new URL("../webapp/classic-models.js",import.meta.url),"utf8");
const context={URLSearchParams};
vm.runInNewContext(source,context,{filename:"classic-models.js"});
let requested;
const models=context.SimClassicModels.create({
  $:()=>({}),
  api:async path=>{requested=path;return {items:[{type:"inet.node.inet.StandardHost"}],total:1};},
  openDialog:()=>{},
});
const result=await models.searchModels("Host A",10,{kind:"module",contextStatus:"SOURCE_SCHEMA_READY"},20);
const params=new URL("http://local"+requested).searchParams;
assert.equal(params.get("q"),"Host A");
assert.equal(params.get("limit"),"10");
assert.equal(params.get("offset"),"20");
assert.equal(params.get("kind"),"module");
assert.equal(params.get("contextStatus"),"SOURCE_SCHEMA_READY");
assert.equal(result.items[0].type,"inet.node.inet.StandardHost");
console.log("PASS catalogue filters and pagination use one API contract");
