"use strict";
/* v3 real-engine run lifecycle and evidence status presentation.
 * No generated packet data or substituted engine success is produced here.
 */
(() => {
  function create({ $, api, download, state, clone, statusText, ensureUnchanged }) {
    let submitting = false;
    let submittingLive = false;
    const pending = new Set(["QUEUED", "PREPARING", "RUNNING"]);
    const observable = new Set([
      "ENGINE_TESTED", "SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED",
      "REPAIR_OUTCOME_PASSED", "SCENARIO_REJECTED", "CUSTOM_ASSERTIONS_FAILED",
      "REPAIR_OUTCOME_FAILED",
    ]);
    const isBusy = () => submitting ||
      Boolean(state.run?.active && state.run.epoch === state.epoch);
    const isLiveBusy = () => submittingLive || Boolean(state.run?.active && state.run.controlToken);
    function updateButton() {
      $("run").disabled = !state.readiness?.compilable || state.busy || isBusy();
      $("run-live").disabled = $("run").disabled;
      const token = state.run;
      $("live-controls").hidden = !token?.controlToken || !current(token);
      for (const button of $("live-controls").querySelectorAll("[data-live-command]"))
        button.disabled = !token?.active || token.sending
          || !token.live?.commands.includes(button.dataset.liveCommand);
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
    async function doRun(interactive = false) {
      if (!state.readiness?.compilable || state.busy || isBusy()) return;
      const epoch = state.epoch;
      submitting = true;
      submittingLive = interactive === true;
      updateButton();
      let fingerprint;
      try {
        const documentSnapshot = clone(state.document);
        fingerprint = JSON.stringify(documentSnapshot);
        const request = {document: documentSnapshot};
        if (interactive === true) request.interactive = true;
        const result = await api("/api/runs", request);
        ensureUnchanged(epoch);
        // An unchanged epoch alone cannot authorize a receipt for source
        // content that was mutated directly while the request was pending.
        if (JSON.stringify(state.document) !== fingerprint) return;
        if (!result || typeof result.id !== "string" || !result.id ||
            typeof result.status !== "string")
          throw Error("Motorstart saknar giltigt körnings-ID eller status.");
        const token = {id: result.id, epoch, fingerprint, active: true,
          controlToken: result.controlToken};
        $("live-status").textContent = token.controlToken ? "Körning köad" : "";
        showNetwork(null);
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
        submittingLive = false;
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
        if (token.controlToken) {
          await readLive(token);
          if (!current(token)) return;
        }
        if (pending.has(run.status)) {
          setTimeout(() => { void pollRun(token); }, token.controlToken ? 350 : 1300);
        } else {
          token.active = false;
          token.status = run.status;
          updateButton();
          statusText("Körning avslutad: " + run.status +
            ". Läs observerad evidens och körstatus separat.");
        }
      } catch (error) {
        if (!current(token)) return;
        statusText("Kunde inte läsa körstatus: " + error.message);
        if (token.controlToken) {
          showNetwork(null);
          setTimeout(() => { void pollRun(token); }, 1300);
        } else {
          token.active = false;
          updateButton();
        }
      }
    }
    function liveUrl(token) {
      return "/api/runs/" + encodeURIComponent(token.id) + "/live";
    }

    function showNetwork(live) {
      const box = $("live-network");
      if (!box) return;
      const select = $("live-node");
      const details = $("live-details");
      box.hidden = !live;
      if (!live) {
        details.textContent = "";
        return;
      }
      const nodes = live.nodes || [];
      select.hidden = !nodes.length;
      if (!nodes.length) {
        box.dataset.snapshot = "";
        details.textContent = live.networkInspection === "UNSUPPORTED"
          ? "UNSUPPORTED · Ingen entydig IPv4-profil för denna topologi."
          : "STALE · Väntar på en bekräftad paus. Tidigare värden är inte aktuella.";
        return;
      }
      if (box.dataset.snapshot === live.observation.snapshotSha256 && details.textContent) return;
      box.dataset.snapshot = live.observation.snapshotSha256;
      const previous = select.value;
      select.replaceChildren(...nodes.map(node => new Option(node.elementId, node.elementId)));
      if (nodes.some(node => node.elementId === previous)) select.value = previous;
      select.onchange = () => {
        const node = nodes.find(item => item.elementId === select.value);
        const ports = node.interfaces;
        const ids = new Set(ports.map(port => port.elementId).filter(Boolean));
        const configured = state.document.facts.filter(fact =>
          (ids.has(fact.ownerId) && fact.kind === "network.ipv4.address") ||
          (fact.ownerId === node.elementId && fact.kind === "network.ipv4.static-route"));
        const row = live.observation;
        details.textContent = [
          "CONFIGURED · " + live.documentId + " · revision " + live.documentRevision,
          ...state.document.elements.filter(item => ids.has(item.id)).map(item =>
            item.id + " · admin " + (item.properties.adminState ?? "—")),
          ...configured.map(fact => fact.ownerId + " · " + (fact.data.address
            ? fact.data.address + "/" + fact.data.prefixLength
            : fact.data.destination + " via " + fact.data.nextHop)),
          "", "OBSERVED · " + node.module + " · " + live.runId,
          "Sekvens " + row.sequence + " · händelse " + row.executedEvents +
            " · " + row.simTimeSeconds + " s", "", "Gränssnitt",
          ...ports.map(p => "#" + p.interfaceId + " " + p.name + " · " + (p.elementId || "lokalt") +
            " · " + p.state + " · bärvåg " + (p.carrier ? "ja" : "nej") +
            "\n  " + p.module + " · " + (p.ipv4 ? p.ipv4 + " / " + p.netmask : "—") +
            " · MAC " + (p.mac || "—")),
          "", "Installerade IPv4-rutter (" + node.routes.length + ")",
          ...node.routes.map(r => r.destination + " via " +
            (r.nextHop === "0.0.0.0" ? "direkt" : r.nextHop) + " · " +
            ports.find(p => p.interfaceId === r.interfaceId).name +
            " · källa " + r.source + " · metrik " + r.metric)
        ].join("\n");
      };
      select.onchange();
    }

    async function readLive(token) {
      const live = await api(liveUrl(token));
      if (!current(token)) return;
      if (live.runId !== token.id) throw Error("Fel körnings-ID i motorobservationen.");
      if (token.live?.observation?.sequence > live.observation?.sequence) return;
      if (live.pending || (live.observation?.sequence < token.awaiting && token.active)) {
        showNetwork({networkInspection: "STALE"});
        if (live.state === "PAUSED" || live.state === "RUNNING") {
          token.live = {...live, commands: []};
          updateButton();
          return;
        }
      }
      token.live = live;
      showNetwork(live);
      const row = live.observation;
      $("live-status").textContent = [
        live.state + (token.sending || live.pending ? " · väntar på motorn" : ""),
        row ? "Senast observerat · " + row.simTimeSeconds + " s · " +
          row.executedEvents + " händelser · " + row.confirmedCommand : "",
        row?.nextModule ? "Nästa i händelsekön · " + row.nextModule : "",
        row?.nextEvent || "",

      ].filter(Boolean).join("\n");
      updateButton();
    }

    async function commandLive(command) {
      const token = state.run;
      if (!token?.controlToken || !token.active || !current(token) || token.sending
          || !token.live?.commands.includes(command)) return;
      token.sending = true;
      token.awaiting = token.live.observation.sequence + 1;
      showNetwork({networkInspection: "STALE"});
      updateButton();
      try {
        const result = await api(liveUrl(token), {
          command, sequence: token.live.observation.sequence, controlToken: token.controlToken
        });
        if (!current(token)) return;
        if (result.runId !== token.id) throw Error("Fel körnings-ID i styrkvittot.");
        await readLive(token);
      } catch (error) {
        token.awaiting = 0;
        if (current(token)) statusText("Styrkommando avvisat: " + error.message);
      } finally {
        token.sending = false;
        if (current(token)) updateButton();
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

    return Object.freeze({doRun, commandLive, isBusy, isLiveBusy, updateButton, showObservations, exportEvidence});
  }
  globalThis.SimV3Run = Object.freeze({create});
})();
