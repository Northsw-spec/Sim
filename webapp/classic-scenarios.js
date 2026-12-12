/* Scenario catalogue and workspace-loading flow. */
(() => {
  "use strict";

  function createClassicScenarios({
    $, state, api, twoDigits, resetTrainingHistory, ensurePosition,
    markDirty, renderAll, selectTab, toast,
  }) {
  function renderScenarioList() {
    const list = $("#scenario-list");
    list.replaceChildren();
    $("#scenario-total").textContent = twoDigits(state.scenarios.length);
    for (const [index, scenario] of state.scenarios.entries()) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "scenario-row";
      button.innerHTML = `<span class="scenario-number"></span><span class="scenario-title"><strong></strong><small></small></span>`;
      $(".scenario-number", button).textContent = String(index + 1).padStart(2, "0");
      $(".scenario-title strong", button).textContent = scenario.title;
      $(".scenario-title small", button).textContent = `${scenario.category} · Nivå ${scenario.difficulty}`;
      button.addEventListener("click", () => openScenario(scenario.id));
      list.append(button);
    }
  }

  function openScenario(id) {
    const scenario = state.scenarios.find((item) => item.id === id);
    if (!scenario) return;
    state.currentScenario = scenario;
    $("#scenario-category").textContent = scenario.category.toUpperCase();
    $("#scenario-dialog-title").textContent = scenario.title;
    $("#scenario-incident").textContent = scenario.incident;
    $("#scenario-task").textContent = scenario.task;
    $("#scenario-difficulty").textContent = `Nivå ${scenario.difficulty}`;
    $("#scenario-status").textContent = scenario.status;
    $("#scenario-run").textContent = state.trainingScenarioId === scenario.id ? "Testa min åtgärd" : "Kör referensscenario";
    $("#scenario-dialog").showModal();
  }

  async function loadScenarioIntoWorkspace() {
    if (!state.currentScenario) return;
    if (state.dirty && !window.confirm("Osparade ändringar ersätts när du laddar scenariot. Fortsätta?")) return;
    try {
      const prior = state.document, epoch = state.workspaceEpoch, fingerprint = JSON.stringify(state.document);
      const data = await api(`/api/scenarios/${encodeURIComponent(state.currentScenario.id)}/document`);
      if (state.document !== prior || state.workspaceEpoch !== epoch || JSON.stringify(state.document) !== fingerprint) throw new Error("Arbetsytan ändrades under hämtningen. Ingen information skrevs över.");
      state.document = data.document;
      state.engineReadiness = null;
      state.trainingScenarioId = state.currentScenario.id;
      state.document.provenance = { ...(state.document.provenance && !Array.isArray(state.document.provenance) ? state.document.provenance : {}), trainingScenarioId: state.trainingScenarioId };
      state.workspaceEpoch++;
      resetTrainingHistory();
      state.viewLayout = { positions: {}, zoom: 1 };
      state.projectName = state.currentScenario.title;
      state.projectId = null;
      state.baseRevision = null;
      state.baseLayoutRevision = null;
      state.selected = null;
      state.document.modules.forEach((module, index) => ensurePosition(module, index));
      markDirty("Scenario laddat · ej sparat");
      renderAll();
      $("#scenario-dialog").close();
      selectTab("inspector");
      toast("Scenario kopierat till arbetsytan. Kör det separat för verifierat facit.");
    } catch (error) { toast(error.message, true); }
  }
    return Object.freeze({renderScenarioList, openScenario, loadScenarioIntoWorkspace});
  }

  globalThis.SimClassicScenarios = Object.freeze({create:createClassicScenarios});
})();
