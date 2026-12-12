import assert from "node:assert/strict";

await import("../webapp/api-client.js");
const create = globalThis.SimApiClient?.create;
assert.equal(typeof create, "function");
let lastRequest;
let keyReads = 0;
const okFetch = async (path, options) => {
  lastRequest = {path, options};
  return {ok:true, status:200, json:async()=>({accepted:true})};
};
const request = create({
  getAccessKey:()=>{keyReads++; return "session-key";},
  csrfToken:"csrf-token",
  fetchImpl:okFetch,
});

assert.deepEqual(await request("/api/projects"), {accepted:true});
assert.equal(lastRequest.path, "/api/projects");
assert.equal(lastRequest.options.headers["X-Sim-Access-Key"], "session-key");
assert.equal(lastRequest.options.headers["X-Sim-CSRF"], undefined);
assert.equal(lastRequest.options.cache, "no-store");
assert.equal(lastRequest.options.body, undefined);
assert.equal(keyReads, 1);
console.log("PASS authenticated GET");

const controller = new AbortController();
await request("/api/projects/save", {
  method:"POST", body:{document:{schemaVersion:3}}, signal:controller.signal,
  headers:{"X-Custom":"kept", "X-Sim-CSRF":"stale"},
});
assert.equal(lastRequest.options.headers["Content-Type"], "application/json");
assert.equal(lastRequest.options.headers["X-Sim-CSRF"], "csrf-token");
assert.equal(lastRequest.options.headers["X-Sim-Access-Key"], "session-key");
assert.equal(lastRequest.options.headers["X-Custom"], "kept");
assert.deepEqual(JSON.parse(lastRequest.options.body), {document:{schemaVersion:3}});
assert.equal(lastRequest.options.signal, controller.signal);
console.log("PASS POST headers, JSON, and AbortSignal");

await request("/api/health");
assert.equal(lastRequest.options.headers["X-Sim-Access-Key"], undefined);
assert.equal(keyReads, 2);
console.log("PASS public health request");

const previousFetch = globalThis.fetch;
let dynamicFetchCalls = 0;
globalThis.fetch = async()=>{
  dynamicFetchCalls++;
  return {ok:true, status:200, json:async()=>({current:true})};
};
try {
  const dynamicTransport = create({getAccessKey:()=>"key", csrfToken:"csrf"});
  assert.deepEqual(await dynamicTransport("/api/projects"), {current:true});
  assert.equal(dynamicFetchCalls, 1);
} finally {
  globalThis.fetch = previousFetch;
}
console.log("PASS current fetch transport remains interceptable");

const archive = new Blob(["raw-evidence"]);
const archiveClient = create({getAccessKey:()=>"archive-key", csrfToken:"csrf",
  fetchImpl:async(path, options)=>{
    lastRequest = {path, options};
    return {ok:true, status:200, blob:async()=>archive};
  }});
assert.equal(await archiveClient.download("/api/runs/run-1/evidence"), archive);
assert.equal(lastRequest.path, "/api/runs/run-1/evidence");
assert.equal(lastRequest.options.headers["X-Sim-Access-Key"], "archive-key");
assert.equal(lastRequest.options.cache, "no-store");
console.log("PASS authenticated binary download");

const rejectedArchive = create({getAccessKey:()=>"archive-key", csrfToken:"csrf",
  fetchImpl:async()=>({ok:false, status:403,
    json:async()=>({error:{code:"ARCHIVE_UNAVAILABLE",message:"No archive"}})})});
await assert.rejects(rejectedArchive.download("/api/runs/run-1/evidence"),
  /^Error: No archive$/);
console.log("PASS binary download error translation");

const coded = create({
  getAccessKey:()=>"key", csrfToken:"csrf", includeErrorCode:true,
  fetchImpl:async()=>({ok:false, status:422,
    json:async()=>({error:{code:"INVALID_DOCUMENT",message:"Document rejected"}})}),
});
await assert.rejects(coded("/api/projects/validate", {body:{}}),
  /^Error: INVALID_DOCUMENT: Document rejected$/);
const plain = create({getAccessKey:()=>"key", csrfToken:"csrf",
  fetchImpl:async()=>({ok:false,status:502,json:async()=>{throw Error("bad JSON");}})});
await assert.rejects(plain("/api/projects"), /^Error: HTTP 502$/);
console.log("PASS configured error translation and invalid JSON");

let unauthorizedCount = 0;
const unauthorized = create({getAccessKey:()=>"key", csrfToken:"csrf",
  includeErrorCode:true,
  onUnauthorized:()=>{unauthorizedCount++; return "Lokal API-nyckel krävs.";},
  fetchImpl:async()=>({ok:false,status:401,
    json:async()=>({error:{code:"ACCESS_KEY_REQUIRED",message:"server detail"}})}),
});
await assert.rejects(unauthorized("/api/projects"),
  /^Error: ACCESS_KEY_REQUIRED: Lokal API-nyckel krävs\.$/);
assert.equal(unauthorizedCount, 1);
console.log("PASS workspace authentication callback");

const guarded = create({getAccessKey:()=>"key", csrfToken:"csrf",
  validatePath:path=>/^\/api\/[a-zA-Z0-9_/-]+$/.test(path), fetchImpl:okFetch});
await assert.rejects(guarded("/api/projects?x=1"), /Ogiltig lokal API-väg/);
console.log("PASS optional route constraint");
