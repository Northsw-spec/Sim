/* Project save/open/import lifecycle with optimistic workspace guards. */
(() => {
  "use strict";

  function createClassicProjects({
    $, state, api, validateCandidate, isV2, markDirty, markSaved, setProjectTitle, renderAll,
    toast, openDialog, closeDialog, resetTrainingHistory, freshDocument,
    downloadFile, slug, selectTab, openTypedEditor,
  }) {
  async function saveProject() {
    if (state.savePending) { toast("En sparning pågår redan.", true); return; }
    const epoch = state.workspaceEpoch;
    const snapshot = JSON.stringify({ document: state.document, viewLayout: state.viewLayout, name: state.projectName });
    const body = { name: state.projectName, document: structuredClone(state.document), viewLayout: structuredClone(state.viewLayout) };
    if (state.projectId) {
      body.projectId = state.projectId;
      body.baseRevision = state.baseRevision;
      // A view object is not authoritative for the last server version.
      body.baseLayoutRevision = state.baseLayoutRevision ??
        state.viewLayout.layoutRevision ?? 0;
      body.viewLayout.layoutRevision = body.baseLayoutRevision;
    }
    state.savePending = true;
    try {
      const result = await api("/api/projects/save", { method: "POST", body });
      if (state.workspaceEpoch !== epoch) {
        toast("Ett tidigare projekt sparades, men arbetsytan har bytts. Aktuellt projekt är oförändrat.");
        return;
      }
      state.projectId = result.id;
      state.baseRevision = result.revision;
      state.baseLayoutRevision = result.viewLayout.layoutRevision ?? 0;
      if (JSON.stringify({ document: state.document, viewLayout: state.viewLayout, name: state.projectName }) === snapshot) {
        state.document = result.document;
        state.viewLayout = result.viewLayout;
        markSaved();
        toast("Projektet sparat atomiskt på den här datorn.");
      } else {
        state.document.revision = result.revision;
        // Retain later unsaved positions; adopt only the committed generation.
        state.viewLayout.layoutRevision = state.baseLayoutRevision;
        markDirty("Nya ändringar efter senaste sparning är inte sparade");
        toast("En äldre revision sparades. Senare ändringar finns kvar och måste sparas igen.");
      }
      setProjectTitle();
    } catch (error) { toast(error.message, true); }
    finally { state.savePending = false; }
  }

  async function showOpenProject() {
    try {
      const { items } = await api("/api/projects");
      const select = $("#saved-projects");
      select.replaceChildren();
      for (const item of items) {
        const option = document.createElement("option");
        option.value = item.id;
        option.textContent = `${item.name} · revision ${item.revision}`;
        select.append(option);
      }
      if (!items.length) {
        const option = document.createElement("option");
        option.value = "";
        option.textContent = "Inga sparade projekt ännu";
        select.append(option);
      }
      $("#open-error").textContent = "";
      openDialog("open-dialog");
    } catch (error) { toast(error.message, true); }
  }

  async function confirmOpenProject() {
    const id = $("#saved-projects").value;
    if (!id) { $("#open-error").textContent = "Välj ett sparat projekt."; return; }
    if (state.dirty && !window.confirm("Osparade ändringar försvinner om du öppnar ett projekt. Fortsätta?")) return;
    try {
      const prior = state.document, epoch = state.workspaceEpoch, fingerprint = JSON.stringify(state.document);
      const project = await api(`/api/projects/${encodeURIComponent(id)}`);
      if (![1, 2].includes(project.document.schemaVersion)) throw new Error("Okänd NetworkDocument-version.");
      // The persisted record is authoritative for the concurrency token.
      // Revalidation may canonicalize positions but must not reset its version.
      const persistedLayoutRevision = project.viewLayout.layoutRevision ?? 0;
      const checked = await validateCandidate(project.document, project.viewLayout);
      if ((checked.viewLayout.layoutRevision ?? 0) !== persistedLayoutRevision) {
        throw new Error("Valideringen förlorade layoutrevisionen. Projektet har inte öppnats.");
      }
      if (state.workspaceEpoch !== epoch || state.document !== prior || JSON.stringify(state.document) !== fingerprint) throw new Error("Arbetsytan ändrades under projektöppningen. Inga ändringar skrevs över.");
      state.workspaceEpoch++;
      resetTrainingHistory();
      state.trainingScenarioId = project.document.provenance?.trainingScenarioId || null;
      state.projectId = project.id;
      state.baseRevision = project.document.revision;
      state.baseLayoutRevision = persistedLayoutRevision;
      state.document = checked.document;
      state.viewLayout = checked.viewLayout;
      state.engineReadiness = { compilable: checked.engineCompilable, blocker: checked.engineBlocker };
      state.projectName = project.name;
      state.selected = null;
      markSaved();
      renderAll();
      closeDialog("open-dialog");
      toast("Projekt öppnat från lokal lagring.");
    } catch (error) { $("#open-error").textContent = error.message; }
  }

  function exportProject() {
    const project = { schemaVersion: 1, name: state.projectName, document: state.document, viewLayout: state.viewLayout };
    downloadFile(`${slug(state.projectName)}.sim`, JSON.stringify(project, null, 2), "application/json");
    toast("Projektfil exporterad.");
  }

  async function importProjectFile(file) {
    const prior = state.document, epoch = state.workspaceEpoch, fingerprint = JSON.stringify(state.document);
    try {
      const imported = JSON.parse(await file.text());
      if (state.dirty && !window.confirm("Osparade ändringar försvinner om du importerar ett projekt. Fortsätta?")) return;
      const project = imported.document ? imported : { document: imported, viewLayout: {} };
      if (![1, 2].includes(project.document?.schemaVersion)) throw new Error("Okänd NetworkDocument-version.");
      const validated = await api("/api/projects/validate", { method: "POST", body: { project } });
      if (state.workspaceEpoch !== epoch || state.document !== prior || JSON.stringify(state.document) !== fingerprint) throw new Error("Arbetsytan ändrades under filimporten. Ingen information skrevs över.");
      state.workspaceEpoch++;
      resetTrainingHistory();
      state.trainingScenarioId = validated.document.provenance?.trainingScenarioId || null;
      state.document = validated.document;
      state.viewLayout = validated.viewLayout;
      state.engineReadiness = { compilable: validated.engineCompilable, blocker: validated.engineBlocker };
      state.projectId = null;
      state.baseRevision = null;
      state.baseLayoutRevision = null;
      state.projectName = project.name || file.name.replace(/\.(sim|json)$/i, "");
      state.selected = null;
      markDirty("Importerad · ej sparat lokalt");
      renderAll();
      toast("Projektfil validerad och öppnad.");
    } catch (error) { toast(error.message, true); }
  }


  async function migrateCurrentToV2() {
    if (isV2()) return;
    if (!window.confirm("Migrera nätverksdokumentet till v2? Råa INET-inställningar bevaras oförändrade, och projektet kan exporteras före sparning.")) return;
    const source = state.document, epoch = state.workspaceEpoch;
    try {
      const migrated = await api("/api/projects/migrate", { method: "POST", body: { document: source } });
      if (state.document !== source || state.workspaceEpoch !== epoch) throw new Error("Nätverket ändrades under migreringen. Inget har skrivits över.");
      const checked = await validateCandidate(migrated.document);
      if (state.document !== source || state.workspaceEpoch !== epoch) throw new Error("Nätverket ändrades under valideringen. Inget har skrivits över.");
      state.document = checked.document;
      state.viewLayout = checked.viewLayout;
      state.engineReadiness = { compilable: checked.engineCompilable, blocker: checked.engineBlocker };
      state.workspaceEpoch++;
      resetTrainingHistory();
      state.selected = null;
      markDirty("Migrerad till v2 · inte sparad");
      renderAll();
      toast("NetworkDocument v2 skapat. Ursprungliga INET-inställningar finns kvar.");
      openTypedEditor();
    } catch (error) { toast(error.message, true); }
  }

  function resetProject() {
    if (state.dirty && !window.confirm("Osparade ändringar försvinner när du skapar ett nytt projekt. Fortsätta?")) return;
    state.workspaceEpoch++;
    resetTrainingHistory();
    state.trainingScenarioId = null;
    state.document = freshDocument();
    state.engineReadiness = null;
    state.viewLayout = { positions: {}, zoom: 1 };
    state.projectId = null;
    state.baseRevision = null;
    state.baseLayoutRevision = null;
    state.projectName = "Nytt nätverkslabb";
    state.selected = null;
    state.currentRun = null;
    markDirty();
    renderAll();
    $("#run-empty").hidden = false;
    $("#run-detail").hidden = true;
    selectTab("inspector");
  }

    return Object.freeze({
      saveProject, showOpenProject, confirmOpenProject, exportProject,
      importProjectFile, migrateCurrentToV2, resetProject,
    });
  }

  globalThis.SimClassicProjects = Object.freeze({create:createClassicProjects});
})();
