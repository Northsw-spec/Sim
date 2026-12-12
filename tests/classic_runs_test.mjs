import assert from "node:assert/strict";
import {readFile} from "node:fs/promises";
import vm from "node:vm";

const source = await readFile(new URL("../webapp/classic-runs.js", import.meta.url), "utf8");
function loadController(options) {
  const context = {setTimeout:()=>1, clearTimeout:()=>{}, structuredClone};
  vm.runInNewContext(source, context, {filename:"classic-runs.js"});
  return context.SimClassicRuns.create(options);
}
function activeRunContextMatches(state, context) {
  return Boolean(context && state.runContext === context &&
    state.currentRun?.id === context.runId &&
    state.workspaceEpoch === context.workspaceEpoch &&
    (context.documentFingerprint === null ||
      JSON.stringify(state.document) === context.documentFingerprint));
}

const documentValue = {schemaVersion:2, revision:1, devices:[{id:"host-a"}], links:[]};
const state = {
  document:documentValue, workspaceEpoch:7, runStartPending:false,
  runPollTimer:null, currentRun:null, runContext:null, runDocumentSource:null,
  lastRunCount:0, trainingHistory:[]
};
const elements = {"run-empty":{}, "run-detail":{}, "run-count":{}};
const toastMessages = [];
let resolveValidation;
let submitted;
let postCount = 0;
const never = new Promise(()=>{});
const api = (path, options={}) => {
  if (path === "/api/runs" && options.method === "POST") {
    postCount++;
    submitted = options.body;
    return Promise.resolve({id:"run-1", status:"QUEUED"});
  }
  if (path === "/api/runs/run-1") return never;
  throw Error("unexpected API request: " + path);
};
const runController = loadController({
  $:selector=>elements[selector] ||= {}, state, api,
  terminalStatuses:new Set(["ENGINE_TESTED", "ENGINE_ERROR", "CANCELLED"]),
  activeRunContextMatches:context=>activeRunContextMatches(state, context),
  validateCurrentDocument:()=>{},
  activeNetwork:()=>({modules:[{id:"host-a"}]}),
  validateCandidate:()=>new Promise(resolve=>{resolveValidation=resolve;}),
  selectTab:()=>{}, openDialog:()=>{}, closeDialog:()=>{}, makeEmpty:()=>({}),
  toast:message=>toastMessages.push(message), downloadFile:()=>{}, slug:value=>value,
});

const start = runController.startRun({document:documentValue});
const duplicate = await runController.startRun({document:documentValue});
assert.equal(duplicate, undefined);
assert.equal(state.runStartPending, true);
assert.equal(postCount, 0, "native start waits for candidate validation");
assert.equal(toastMessages.length, 1, "duplicate submission is reported without starting again");
resolveValidation({engineCompilable:true});
await start;
assert.equal(postCount, 1, "double submit starts one run");
assert.notEqual(submitted.document, documentValue, "run uses an immutable snapshot");
assert.deepEqual(JSON.parse(JSON.stringify(submitted.document)), documentValue);
assert.equal(state.currentRun.id, "run-1");
assert.equal(state.runContext.documentFingerprint, JSON.stringify(documentValue));
assert.equal(state.runStartPending, false);
console.log("PASS native run snapshot and duplicate-submit guard");

const staleDocument = {schemaVersion:2, revision:2};
const staleRun = {id:"run-stale", status:"RUNNING"};
const staleState = {
  document:staleDocument, workspaceEpoch:4, currentRun:staleRun,
  runContext:null, runPollTimer:null, trainingHistory:[], lastRunCount:0,
};
const staleContext = {
  runId:staleRun.id, workspaceEpoch:4,
  documentFingerprint:JSON.stringify(staleDocument),
};
staleState.runContext = staleContext;
let resolvePoll;
const staleController = loadController({
  $:()=>({}), state:staleState,
  api:()=>new Promise(resolve=>{resolvePoll=resolve;}),
  terminalStatuses:new Set(["ENGINE_TESTED"]),
  activeRunContextMatches:context=>activeRunContextMatches(staleState, context),
  validateCurrentDocument:()=>{}, activeNetwork:()=>({modules:[]}),
  validateCandidate:async()=>({engineCompilable:true}), selectTab:()=>{},
  openDialog:()=>{}, closeDialog:()=>{}, makeEmpty:()=>({}), toast:()=>{},
  downloadFile:()=>{}, slug:value=>value,
});
const originalRun = staleState.currentRun;
const pendingPoll = staleController.pollRun(staleRun.id, staleContext);
staleState.document = {schemaVersion:2, revision:3};
resolvePoll({id:staleRun.id, status:"ENGINE_TESTED", manifest:{}});
await pendingPoll;
assert.equal(staleState.currentRun, originalRun,
  "stale poll must not attach old evidence to a newer document");
assert.equal(staleState.trainingHistory.length, 0);
console.log("PASS stale run response rejected after workspace change");
