import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

function compileFactory(source,name,exportName,globals={}){
  source=source.replace(`export function ${exportName}`,`function ${exportName}`)+
    `\nthis.${exportName}=${exportName};`;
  const context={...globals};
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
// A direct edit without an epoch bump must not authorize old evidence.
state.lastRun={id:runId,epoch:state.epoch,sourceId:"source",revision:2,
  sourceDocumentSha256:sha};
const sameEpochEvidence=evidence.showVerifiedIcmpReplies(runId,"ENGINE_TESTED");
state.document={id:"source",revision:2,metadata:"changed without epoch"};
resolveEvidence({});
await sameEpochEvidence;
assert.equal(requestedPath,"/api/runs/"+runId+"/icmp-replies");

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
timelineState.document={id:"source",revision:2};
const sameEpochTimeline=timeline.loadObservedTimeline(runId,"ENGINE_TESTED");
timelineState.document={id:"source",revision:2,metadata:"changed without epoch"};
resolveTimeline({});
await sameEpochTimeline;
assert.equal(replay.textContent,"Spela upp igen");
console.log("PASS same-epoch mutations cannot attach obsolete native evidence");

// Regression: a response that arrives after changing projects cannot render
// either a terminal receipt or a still-running status into the new workspace.
const runControllerSource=await readFile(
  new URL("../webapp/legacy/sim-run-controller.js",import.meta.url),"utf8");
const attachRunController=compileFactory(runControllerSource,"sim-run-controller.js",
  "attachSimRunController",{window:{confirm:()=>true},
    setTimeout:fn=>queueMicrotask(fn)});

async function runProbeStatusCase({stale,status}){
  const sourceIp="192.0.2.10",destIp="192.0.2.20";
  const probeState={epoch:7,sourceDocumentSha256:sha,
    document:{id:"network-1",revision:4,elements:[],relations:[],facts:[]},
    view:{nodes:[
      {ports:[{id:"src-port",ipv4:sourceIp+"/24",allIpv4:[sourceIp+"/24"]}]},
      {ports:[{id:"dst-port",ipv4:destIp+"/24",allIpv4:[destIp+"/24"]}]}
    ]},lastRun:null};
  const elements={
    "probe-source":{value:"src-port"},
    "probe-destination":{value:destIp},
    "probe-from-ip":{value:sourceIp},
    "probe-ttl":{value:"64"},
    "probe-reply-ttl":{value:"64"},
    "probe-capture-pcap":{checked:false},
    "probe-send":{disabled:false},
    "probe-status":{textContent:""},
  };
  let resolveStatus;
  const displayed=[];
  const api=path=>{
    if(path==="/api/probes/icmp")return Promise.resolve({
      id:runId,sourceDocumentId:"network-1",sourceRevision:4,
      sourceDocumentSha256:sha,probeSourceInterfaceId:"src-port",
      probeSourceIPv4:sourceIp,probeDestinationIPv4:destIp,
      ttlApplied:false,packetPathObservable:false,
      captureEthernetPcapRequested:false,
      claim:"REAL_INET_RUN_WITHOUT_VERIFIED_PORT_TO_PORT_TRACE"
    });
    if(path==="/api/runs/"+runId)return new Promise(resolve=>{resolveStatus=resolve;});
    throw Error("Unexpected API path: "+path);
  };
  const controller=attachRunController({$:id=>elements[id],state:probeState,api,
    clone:structuredClone,details:message=>{throw Error(message);},
    runEvidence:{displayProbeResult:(record,id)=>displayed.push({record,id})},
    runTimeline:{reset(){}}});
  const operation=controller.sendProbe();
  for(let n=0;n<12&&!resolveStatus;n++)await new Promise(setImmediate);
  assert.equal(typeof resolveStatus,"function","real status request must be in flight");
  if(stale){
    probeState.epoch++;
    probeState.document={id:"new-workspace",revision:0};
    probeState.lastRun=null;
    elements["probe-status"].textContent="NEW_WORKSPACE";
    elements["probe-send"].disabled=true;
  }
  resolveStatus({id:runId,status});
  await operation;
  if(stale){
    assert.deepEqual(displayed,[],"stale reply must never render");
    assert.equal(elements["probe-status"].textContent,"NEW_WORKSPACE");
    assert.equal(elements["probe-send"].disabled,true,
      "old finally must not mutate controls for another workspace");
  }else{
    assert.equal(displayed.length,1,"current terminal reply must still render");
    assert.equal(displayed[0].record.status,status);
  }
}
await runProbeStatusCase({stale:true,status:"ENGINE_TESTED"});
await runProbeStatusCase({stale:true,status:"RUNNING"});
await runProbeStatusCase({stale:false,status:"ENGINE_TESTED"});
console.log("PASS legacy probe status polling rejects delayed stale replies");
