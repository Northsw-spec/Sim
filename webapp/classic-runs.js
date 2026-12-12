/* Owns classic-editor run lifecycle, evidence history, and run-result rendering.
   Document validity is checked by the workspace before native execution starts. */
(() => {
  "use strict";

  function createClassicRuns({
    $, state, api, terminalStatuses, activeRunContextMatches,
    validateCurrentDocument, activeNetwork, validateCandidate, selectTab,
    openDialog, closeDialog, makeEmpty, toast, downloadFile, slug,
  }) {
  async function startRun(request) {
    if (state.runStartPending) { toast("En körning förbereds redan.", true); return; }
    const epoch = state.workspaceEpoch;
    const sourceDocument = request.document ? state.document : null;
    const fingerprint = JSON.stringify(state.document);
    const snapshot = request.document ? structuredClone(request.document) : null;
    if (!request.scenarioId && !activeNetwork().modules.length) {
      toast("Lägg till minst en nätverksenhet innan simulering.", true);
      return;
    }
    state.runStartPending = true;
    try {
      if (snapshot) validateCurrentDocument();
      if (snapshot?.schemaVersion === 2) {
        const checked = await validateCandidate(snapshot);
        if (!checked.engineCompilable) throw new Error("Endast dokument: " + (checked.engineBlocker?.message || "typen saknar verifierad INET-bindning"));
      }
      const currentSnapshotMatches = () =>
        epoch === state.workspaceEpoch && JSON.stringify(state.document) === fingerprint &&
        (!sourceDocument || state.document === sourceDocument);
      if (!currentSnapshotMatches()) throw new Error("Nätverksdokumentet ändrades innan körningen kunde startas.");
      const submitted = snapshot ? { ...request, document: snapshot } : request;
      selectTab("run");
      $("#run-empty").hidden = false;
      $("#run-empty").innerHTML = `<span class="run-glyph-large">⟳</span><p>Förbereder verklig OMNeT++/INET-körning…</p>`;
      $("#run-detail").hidden = true;
      const started = await api("/api/runs", { method: "POST", body: submitted });
      if (!currentSnapshotMatches()) {
        toast("Körning startad i en tidigare dokumentversion. Nuvarande arbetsyta är inte verifierad.");
        return;
      }
      // A reference run is catalogue evidence and is not associated with the
      // edited workspace. Every student/custom run is bound to the exact content.
      const context = {
        runId: started.id, workspaceEpoch: epoch,
        documentFingerprint: snapshot ? fingerprint : null,
      };
      clearTimeout(state.runPollTimer);
      state.currentRun = started;
      state.runDocumentSource = sourceDocument;
      state.runContext = context;
      $("#run-count").textContent = String(++state.lastRunCount);
      if (request.scenarioId) $("#scenario-dialog").close();
      pollRun(started.id, context);
    } catch (error) { toast(error.message, true); }
    finally { state.runStartPending = false; }
  }

  async function pollRun(runId, context) {
    if (!activeRunContextMatches(context)) return;
    clearTimeout(state.runPollTimer);
    try {
      const result = await api(`/api/runs/${encodeURIComponent(runId)}`);
      // Must re-check *after* await: an edit, project replacement, or a newer
      // run can invalidate the request while the HTTP response is in flight.
      if (!activeRunContextMatches(context)) return;
      state.currentRun = result;
      renderRun(result);
      if (!terminalStatuses.has(result.status)) state.runPollTimer = setTimeout(() => pollRun(runId, context), 700);
      else {
        recordRunEvidence(result);
        if (result.status === "SCENARIO_VERIFIED") toast("Referensscenario verifierat av OMNeT++/INET.");
        else if (result.status === "REPAIR_OUTCOME_PASSED") toast("Elevens nätverk klarade utfallsassertions. Avsedd felorsak är inte automatiskt bevisad.");
        else if (result.status === "REPAIR_OUTCOME_FAILED") toast("Reparationsutfallet uppfyllde inte rubriken.", true);
        else if (result.status === "CUSTOM_ASSERTIONS_PASSED") toast("Användarens assertions passerade, men är inte ett katalogverifierat scenario.");
        else if (result.status === "CUSTOM_ASSERTIONS_FAILED") toast("Egna assertions misslyckades; motorbeviset har spelats upp oberoende.", true);
        else if (result.status === "ENGINE_TESTED") toast("Motorkörning klar. Inga förväntade resultat angavs.");
        else toast(`Körstatus: ${result.status}`, result.status !== "CANCELLED");
      }
    } catch (error) {
      if (activeRunContextMatches(context)) toast(error.message, true);
    }
  }

  async function exportArchivedRunEvidence(runId) {
    const response = await fetch("/api/runs/" + encodeURIComponent(runId) + "/evidence", {
      headers: { "X-Sim-Access-Key": accessKey() }, cache: "no-store",
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      throw new Error(data.error?.message || "Det gick inte att exportera råbeviset.");
    }
    const bytes = await response.blob();
    const url = URL.createObjectURL(bytes);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = "sim-evidence-" + runId + ".tar.gz";
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function archivedRunRow(run, refresh) {
    const row = document.createElement("div");
    row.className = "typed-record";
    const details = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = run.id.slice(0, 10) + " · " + run.status;
    const subtitle = document.createElement("small");
    subtitle.textContent = (run.scenarioId || "Eget nätverk") + " · " +
      (run.evaluationMode || "UNKNOWN") + " · " + (run.createdAt || "Okänd tid");
    details.append(title, subtitle);
    const actions = document.createElement("div");
    actions.className = "record-buttons";
    const inspect = document.createElement("button");
    inspect.type = "button";
    inspect.className = "secondary-button";
    inspect.textContent = "Inspektera";
    inspect.addEventListener("click", async () => {
      try {
        const result = await api("/api/runs/" + encodeURIComponent(run.id));
        state.currentRun = result;
        state.runDocumentSource = null; // Archive view, not evidence for the current workspace.
      state.runContext = null;
        renderRun(result);
        selectTab("run");
        closeDialog("run-history-dialog");
      } catch (error) { $("#run-history-error").textContent = error.message; }
    });
    const exportEvidence = document.createElement("button");
    exportEvidence.type = "button";
    exportEvidence.className = "secondary-button";
    exportEvidence.textContent = "Hämta råbevis";
    exportEvidence.disabled = !terminalStatuses.has(run.status);
    exportEvidence.addEventListener("click", async () => {
      exportEvidence.disabled = true;
      try {
        await exportArchivedRunEvidence(run.id);
        toast("Körarkiv exporterat för oberoende granskning. Statusen är oförändrad.");
      } catch (error) {
        $("#run-history-error").textContent = error.message;
      } finally { exportEvidence.disabled = false; }
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary-button danger-button";
    remove.textContent = "Radera bevis";
    remove.disabled = !terminalStatuses.has(run.status);
    remove.addEventListener("click", async () => {
      if (!window.confirm("Radera hela körarkivet för " + run.id + " permanent? Det raderar även motorbevis och kan inte ångras.")) return;
      remove.disabled = true;
      try {
        await api("/api/runs/" + encodeURIComponent(run.id) + "/delete", { method: "POST", body: {} });
        for (const entry of state.trainingHistory) if (entry.id === run.id) entry.evidenceRemoved = true;
        if (state.currentRun?.id === run.id) {
          state.currentRun = null;
          state.runDocumentSource = null;
          $("#run-detail").hidden = true;
          $("#run-empty").hidden = false;
          $("#run-empty").textContent = "Körbeviset har raderats permanent.";
        }
        await refresh();
        toast("Körbevis permanent raderat på uttrycklig begäran.");
      } catch (error) {
        $("#run-history-error").textContent = error.message;
        remove.disabled = false;
      }
    });
    actions.append(inspect, exportEvidence, remove);
    row.append(details, actions);
    return row;
  }

  async function refreshRunHistory() {
    $("#run-history-error").textContent = "";
    const list = $("#run-history-list");
    list.replaceChildren();
    try {
      const result = await api("/api/runs");
      if (!result.items.length) list.append(makeEmpty("Inga sparade körningar."));
      for (const record of result.items) list.append(archivedRunRow(record, refreshRunHistory));
    } catch (error) { $("#run-history-error").textContent = error.message; }
  }

  function openRunHistory() {
    openDialog("run-history-dialog");
    refreshRunHistory();
  }

  function resetTrainingHistory() {
    clearTimeout(state.runPollTimer);
    state.runPollTimer = null;
    state.currentRun = null;
    state.runDocumentSource = null;
    state.trainingHistory = [];
    $("#diagnosis-notes").value = "";
    $("#intervention-notes").value = "";
  }

  function recordRunEvidence(run) {
    if (state.trainingHistory.some((entry) => entry.id === run.id)) return;
    const manifest = run.manifest || {};
    state.trainingHistory.push({
      id: run.id,
      status: run.status,
      evaluationMode: run.evaluationMode || "UNKNOWN",
      scenarioId: run.scenarioId || null,
      documentSha256: manifest.documentSha256 || null,
      expectationsSha256: manifest.expectationsSha256 || null,
      sourceCommit: manifest.commitSha || null,
      seed: manifest.seed ?? null,
      assertionResults: manifest.assertions || [],
      assertionCount: manifest.assertionCount ?? 0,
      scalarCount: manifest.scalarCount ?? 0,
      engineVersion: manifest.omnetppVersion || null,
      manifestPath: run.manifestPath || null,
      finishedAt: run.finishedAt || null,
      error: run.error || null,
    });
    if (state.trainingHistory.length > 50) state.trainingHistory.shift();
  }

  function exportIncidentReport() {
    if (!state.trainingHistory.length) {
      toast("Kör minst ett nätverkstest innan du exporterar en incidentrapport.", true);
      return;
    }
    const report = {
      schemaVersion: 1,
      kind: "sim-incident-training-report",
      exportedAt: new Date().toISOString(),
      project: { id: state.projectId, name: state.projectName, revision: state.document.revision },
      trainingScenarioId: state.trainingScenarioId,
      studentNotes: {
        diagnosis: $("#diagnosis-notes").value.slice(0, 4000),
        intervention: $("#intervention-notes").value.slice(0, 4000),
        provenance: "UNVERIFIED_STUDENT_NOTES",
      },
      evidence: state.trainingHistory,
      evidenceNotice: "Run statuses describe recorded observations; raw OMNeT++/INET evidence is retained separately and must be independently verified. An absent engine or failed assertion is not a successful repair.",
    };
    downloadFile("incident-report-" + slug(state.projectName) + ".json", JSON.stringify(report, null, 2), "application/json");
    toast("Incidentrapport exporterad med separata elevanteckningar och körreferenser.");
  }

  function renderRun(run) {
    const empty = $("#run-empty");
    const detail = $("#run-detail");
    detail.replaceChildren();
    $("#run-count").textContent = String(state.lastRunCount);
    if (!terminalStatuses.has(run.status)) {
      empty.hidden = false;
      empty.innerHTML = `<span class="run-glyph-large">⟳</span><p>${run.status === "PREPARING" ? "Kontrollerar modell och observerbarhet…" : run.status === "RUNNING" ? "OMNeT++ simulerar nätverket…" : "Körningen står i kö…"}</p><div class="run-actions"><button id="cancel-run" class="secondary-button danger-button" type="button">Stoppa körning</button></div>`;
      $("#cancel-run", empty).addEventListener("click", () => api(`/api/runs/${run.id}/cancel`, { method: "POST", body: {} }).then(() => toast("Avbryt begärt.")).catch((error) => toast(error.message, true)));
      detail.hidden = true;
      return;
    }
    empty.hidden = true;
    detail.hidden = false;
    const manifest = run.manifest || {};
    const statusClass = ["SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "REPAIR_OUTCOME_PASSED"].includes(run.status) ? "good" : ["SCENARIO_REJECTED", "CUSTOM_ASSERTIONS_FAILED", "REPAIR_OUTCOME_FAILED", "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT"].includes(run.status) ? "bad" : "neutral";
    const box = document.createElement("div");
    box.className = "run-status";
    box.innerHTML = `<div><strong></strong><small></small></div><span class="status-chip ${statusClass}"></span>`;
    $("strong", box).textContent = run.status;
    $("small", box).textContent = `${manifest.omnetppVersion || "OMNeT++"} · ${manifest.inetVersionMetadata || "INET 4.7.0"} · exit ${manifest.exitCode ?? run.exitCode ?? "?"}`;
    $(".status-chip", box).textContent = run.status;
    detail.append(box);
    const proof=window.SimRunProof.describe(run.status,manifest);
    appendResultRow(detail, "Bevisnivå", proof.text);
    if (run.evaluationMode) appendResultRow(detail, "Körningstyp", run.evaluationMode === "REPAIR" ? "Elevens ändrade nätverk" : run.evaluationMode === "REFERENCE" ? "Referensfixtur" : "Eget nätverk");

    if (manifest.loadedInetLibrary) appendResultRow(detail, "Laddat INET-bibliotek", manifest.loadedInetLibrary.split("/").slice(-3).join("/"));
    if (manifest.productExtensions?.length) appendResultRow(detail, "Produktobservatör", manifest.productExtensions.map((item) => item.loaded ? `${item.name} · laddad` : `${item.name} · ej laddad`).join(", "));
    if (manifest.assertions?.length) {
      addSectionTitle(detail, "SCENARIOKRAV");
      for (const assertion of manifest.assertions) appendResultRow(detail, `${assertion.scalar} ${assertion.operator} ${assertion.expected}`, assertion.actual === null ? "saknas" : assertion.actual, assertion.passed);
    }
    if (manifest.scalars?.length) {
      addSectionTitle(detail, "FAKTISKA MOTORSKALÄRER");
      const scalars = manifest.scalars.slice(0, 40);
      for (const scalar of scalars) appendResultRow(detail, `${scalar.module.split(".").slice(-2).join(".")} · ${scalar.name}`, scalar.rawValue);
      if (manifest.scalars.length > scalars.length) appendResultRow(detail, "Visade skalärer", `${scalars.length} av ${manifest.scalars.length}`);
    } else if (manifest.status) {
      addSectionTitle(detail, "MOTORUTFALL");
      appendResultRow(detail, "Status", manifest.status);
    }
    if (run.error) {
      addSectionTitle(detail, "FELINFORMATION");
      appendResultRow(detail, "Detalj", run.error.slice(0, 1000));
    }
    if (manifest.runDirectory) appendResultRow(detail, "Bevismapp", manifest.runDirectory.split("/").slice(-2).join("/"));
  }

  function appendResultRow(parent, name, value, passed = undefined) {
    const row = document.createElement("div");
    row.className = "result-row";
    const label = document.createElement("span");
    const output = document.createElement("strong");
    label.textContent = name;
    output.textContent = value;
    if (passed !== undefined) output.style.color = passed ? "#8ee1c8" : "#f1a7ad";
    row.append(label, output);
    parent.append(row);
  }

  function addSectionTitle(parent, label) {
    const title = document.createElement("div");
    title.className = "result-section-title";
    title.textContent = label;
    parent.append(title);
  }
    return Object.freeze({
      startRun, pollRun, refreshRunHistory, openRunHistory, resetTrainingHistory,
      recordRunEvidence, exportIncidentReport, renderRun,
    });
  }

  globalThis.SimClassicRuns = Object.freeze({ create: createClassicRuns });
})();
