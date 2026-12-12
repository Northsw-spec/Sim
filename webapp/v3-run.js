"use strict";
/* v3 real-engine run lifecycle and evidence status presentation.
 * No generated packet data or substituted engine success is produced here.
 */
(() => {
  function create({ $, api, state, clone, statusText, ensureUnchanged }) {
    let submitting = false;
    const pending = new Set(["QUEUED", "PREPARING", "RUNNING"]);
    const isBusy = () => submitting ||
      Boolean(state.run?.active && state.run.epoch === state.epoch);
    function updateButton() {
      $("run").disabled = !state.readiness?.compilable || state.busy || isBusy();
    }
    function current(token) {
      return state.run === token && state.epoch === token.epoch &&
        JSON.stringify(state.document) === token.fingerprint;
    }
    async function doRun() {
      if (!state.readiness?.compilable || state.busy || isBusy()) return;
      const epoch = state.epoch;
      submitting = true;
      updateButton();
      let fingerprint;
      try {
        const documentSnapshot = clone(state.document);
        fingerprint = JSON.stringify(documentSnapshot);
        const result = await api("/api/runs", {document: documentSnapshot});
        ensureUnchanged(epoch);
        // An unchanged epoch alone cannot authorize a receipt for source
        // content that was mutated directly while the request was pending.
        if (JSON.stringify(state.document) !== fingerprint) return;
        if (!result || typeof result.id !== "string" || !result.id ||
            typeof result.status !== "string")
          throw Error("Motorstart saknar giltigt körnings-ID eller status.");
        const token = {id: result.id, epoch, fingerprint, active: true};
        state.run = token;
        $("run-status").textContent = "Körning köad: " + result.id +
          "\nStatus: " + result.status;
        statusText("Verklig motorstart begärd. Körresultat är ännu inte verifierat.");
        // The native engine is asynchronous. Status is not proof of traffic.
        void pollRun(token);
      } catch (error) {
        if (state.epoch === epoch &&
            (fingerprint === undefined ||
             JSON.stringify(state.document) === fingerprint)) {
          statusText("Motorstart avvisad: " + error.message);
        }
      } finally {
        submitting = false;
        updateButton();
      }
    }
    async function pollRun(token) {
      if (!current(token) || !token.active) return;
      try {
        const run = await api("/api/runs/" + encodeURIComponent(token.id));
        if (!current(token)) return;
        // A successful HTTP response is not evidence that it belongs to
        // this run. Reject cross-run or malformed receipts before proof UI.
        if (!run || run.id !== token.id || typeof run.status !== "string")
          throw Error("Körningsstatus tillhör inte den begärda INET-körningen.");
        const proof = globalThis.SimRunProof.describe(run.status, run.manifest || null);
        $("run-status").textContent = JSON.stringify({
          id: run.id, status: run.status, verification: run.verificationStatus || null,
          evidenceLevel: proof.level, evidenceExplanation: proof.text,
          scenarioId: run.scenarioId || null,
          engineStatus: run.engineStatus || null, error: run.error || null
        }, null, 2);
        if (pending.has(run.status)) {
          setTimeout(() => { void pollRun(token); }, 1300);
        } else {
          token.active = false;
          updateButton();
          statusText("Körning avslutad: " + run.status +
            ". Läs observerad evidens och körstatus separat.");
        }
      } catch (error) {
        if (!current(token)) return;
        token.active = false;
        updateButton();
        statusText("Kunde inte läsa körstatus: " + error.message);
      }
    }
    return Object.freeze({doRun, isBusy, updateButton});
  }
  globalThis.SimV3Run = Object.freeze({create});
})();
