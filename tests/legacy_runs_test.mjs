import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

function compileFactory(source,name,exportName){
  source=source.replace(`export function ${exportName}`,`function ${exportName}`)+
    `\nthis.${exportName}=${exportName};`;
  const context={};
  vm.runInNewContext(source,context,{filename:name});
  return context[exportName];
}

const evidenceSource=await readFile(
  new URL("../webapp/legacy/sim-run-evidence.js",import.meta.url),"utf8");
const attachEvidence=compileFactory(evidenceSource,"sim-run-evidence.js","attachSimRunEvidence");
const runId="a".repeat(32),sha="b".repeat(64);
const state={epoch:3,sourceDocumentSha256:sha,
  document:{id:"source",revision:2},
  lastRun:{id:runId,epoch:3,sourceId:"source",revision:2,sourceDocumentSha256:sha}};
let resolveEvidence,requestedPath="";
const api=path=>{
  requestedPath=path;
  return new Promise(resolve=>{resolveEvidence=resolve;});
};
api.download=async()=>({size:1});
const evidence=attachEvidence({$:()=>({}),state,api,details:()=>{},
  loadObservedTimeline:async()=>{},kernelReplay:{load:async()=>{}}});
const staleEvidence=evidence.showVerifiedIcmpReplies(runId,"ENGINE_TESTED");
state.lastRun=null;state.epoch++;
resolveEvidence({});
await staleEvidence;
assert.equal(requestedPath,"/api/runs/"+runId+"/icmp-replies");
console.log("PASS stale evidence response does not render into a newer workspace");

const timelineSource=await readFile(
  new URL("../webapp/legacy/sim-run-timeline.js",import.meta.url),"utf8");
const attachTimeline=compileFactory(
  timelineSource,"sim-run-timeline.js","attachSimRunTimeline");
const replay={disabled:false,textContent:""};
const panel={append(){throw Error("stale timeline must not append UI");}};
const timelineState={epoch:8,lastRun:{id:runId}};
let resolveTimeline;
const timeline=attachTimeline({
  $:id=>id==="probe-replay"?replay:id==="probe-panel"?panel:{remove(){}},
  state:timelineState,
  api:()=>new Promise(resolve=>{resolveTimeline=resolve;}),
});
const loading=timeline.loadObservedTimeline(runId,"ENGINE_TESTED");
timelineState.epoch++;
resolveTimeline({});
await loading;
assert.equal(replay.textContent,"");
timeline.reset();
assert.equal(replay.disabled,true);
assert.equal(replay.textContent,"Spela upp igen");
console.log("PASS stale observation response is ignored and playback resets");
