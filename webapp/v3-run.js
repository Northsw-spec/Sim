"use strict";
/* v3 real-engine run lifecycle and evidence status presentation.
 * No generated packet data or substituted engine success is produced here.
 */
(() => {
  function create({ $, api, download, state, clone, statusText, ensureUnchanged }) {
    let submitting = false;
    const pending = new Set(["QUEUED", "PREPARING", "RUNNING"]);
    const observable = new Set([
      "ENGINE_TESTED", "SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED",
      "REPAIR_OUTCOME_PASSED", "SCENARIO_REJECTED", "CUSTOM_ASSERTIONS_FAILED",
      "REPAIR_OUTCOME_FAILED",
    ]);
    const isBusy = () => submitting ||
      Boolean(state.run?.active && state.run.epoch === state.epoch);
    function updateButton() {
      $("run").disabled = !state.readiness?.compilable || state.busy || isBusy();
      const token = state.run;
      const settled = Boolean(token && !token.active && token.status && current(token));
      $("run-observe").hidden = !settled || !observable.has(token.status);
      $("run-observe").disabled = Boolean(token?.reading);
      $("run-export").hidden = !settled;
      $("run-export").disabled = Boolean(token?.exporting);
      if (!settled) {
        $("run-observations").hidden = true;
        $("run-observations").textContent = "";
      }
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
          token.status = run.status;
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
    async function showObservations() {
      const token = state.run;
      if (!token || !current(token) || !observable.has(token.status) || token.reading) return;
      token.reading = true;
      updateButton();
      const report = $("run-observations");
      report.hidden = false;
      report.textContent = "Kontrollerar råbevis …";
      try {
        const reply = await api("/api/runs/" + encodeURIComponent(token.id) + "/observations");
        if (!current(token)) return;
        if (reply.runId !== token.id || reply.status !== token.status ||
            reply.claim !== "ENGINE_VECTOR_OBSERVATION_ONLY" || !Array.isArray(reply.observations)) {
          throw Error("Observationssvaret motsvarar inte den aktuella körningen.");
        }
        const lines = reply.observations.map(sample =>
          sample.simTimeSeconds + " s · " + sample.engineModule + " · " +
          sample.signal + " = " + sample.rawValue + " (rad " + sample.sourceLine + ")");
        report.textContent = [
          "Verifierade råa vektorvärden från OMNeT++/INET",
          "Signalerna kan läsas som motorobservationer. Paketleverans kräver egna beteendeassertioner.",
          "Manifest SHA-256: " + reply.manifestSha256,
          "Visar " + lines.length + " av " + reply.matchingSamples + " matchande mätvärden.",
          ...lines,
        ].join("\n");
      } catch (error) {
        if (current(token)) report.textContent = "Motorsignaler kunde inte verifieras: " + error.message;
      } finally {
        token.reading = false;
        if (current(token)) updateButton();
      }
    }

    async function exportEvidence() {
      const token = state.run;
      if (!token || !current(token) || !token.status || token.exporting) return;
      token.exporting = true;
      updateButton();
      try {
        const bytes = await download("/api/runs/" + encodeURIComponent(token.id) + "/evidence");
        if (!current(token)) return;
        const url = URL.createObjectURL(bytes);
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = "sim-evidence-" + token.id + ".tar.gz";
        document.body.append(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (error) {
        if (current(token)) statusText("Råbevis kunde inte exporteras: " + error.message);
      } finally {
        token.exporting = false;
        if (current(token)) updateButton();
      }
    }

    return Object.freeze({doRun, isBusy, updateButton, showObservations, exportEvidence});
  }
  globalThis.SimV3Run = Object.freeze({create});
})();
