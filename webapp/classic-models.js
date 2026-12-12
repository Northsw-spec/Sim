/* Model catalogue search, pagination, and source-contract display. */
(() => {
  "use strict";

  function createClassicModels({ $, api, openDialog }) {
    const MODEL_PAGE_SIZE=100;
    let modelPageOffset=0;
  async function searchModels(query, limit = MODEL_PAGE_SIZE, filters = {}, offset = 0) {
    const params = new URLSearchParams({ q: query, limit: String(limit), offset: String(offset) });
    if (filters.kind) params.set("kind", filters.kind);
    if (filters.contextStatus) params.set("contextStatus", filters.contextStatus);
    const data = await api(`/api/models?${params}`);
    return data;
  }

  async function fillModelDatalist() {
    const type = $("#expert-model-type").value.trim();
    if (type.length < 2) { $("#model-search-note").textContent = "Skriv minst två tecken för att söka."; return; }
    try {
      const result = await searchModels(type, 20);
      const list = $("#model-types");
      list.replaceChildren();
      for (const item of result.items) { const option = document.createElement("option"); option.value = item.type; list.append(option); }
      $("#model-search-note").textContent = `${result.total} träffar. Källklassificering och faktisk motorkörning redovisas separat.`;
    } catch (error) { $("#model-search-note").textContent = error.message; }
  }

  async function openModelsDialog() {
    $("#model-search").value = "";
    $("#model-kind-filter").value = "";
    $("#model-context-filter").value = "";
    modelPageOffset = 0;
    $("#model-results").replaceChildren();
    $("#model-pagination").textContent = "";
    openDialog("models-dialog");
    await Promise.all([renderModelCoverage(), renderModelResults("")]);
  }

  async function renderModelCoverage() {
    try {
      const result = await api("/api/models/coverage");
      const coverage = result.coverage;
      $("#model-coverage").textContent = `${coverage.declarationCount.toLocaleString("sv-SE")} deklarationer i INET ${result.inetVersion} · ${coverage.genericModuleInstanceReady.toLocaleString("sv-SE")} modul-/nätverksinstanser och ${coverage.genericConnectionChannelReady.toLocaleString("sv-SE")} kopplingskanaler har source-bundna scheman. Native-kompilering och beteende verifieras separat.`;
    } catch (error) {
      $("#model-coverage").textContent = error.message;
    }
  }

  async function renderModelResults(query, offset = 0) {
    try {
      modelPageOffset = offset;
      const result = await searchModels(query, MODEL_PAGE_SIZE, {
        kind: $("#model-kind-filter").value,
        contextStatus: $("#model-context-filter").value,
      }, offset);
      const container = $("#model-results");
      container.replaceChildren();
      for (const model of result.items) {
        const row = document.createElement("div");
        row.className = "model-row";
        const details = document.createElement("div");
        const code = document.createElement("code"); code.textContent = model.type;
        const context = model.classification?.contextCoverage?.[0];
        const small = document.createElement("small");
        small.textContent = `${model.kind} · ${model.source || "produktbunden modell"}${context ? ` · ${context.status} · native ${model.classification.compileStatus}` : ""}`;
        details.append(code, small);
        const actions = document.createElement("div");
        const status = context?.status || model.classification?.status || model.status;
        const chip = document.createElement("span"); chip.className = `status-chip ${model.status === "SCENARIO_VERIFIED" ? "good" : "neutral"}`; chip.textContent = status;
        actions.append(chip);
        if (model.classification) {
          const inspect = document.createElement("button");
          inspect.type = "button"; inspect.className = "secondary-button";
          inspect.textContent = "Visa kontrakt";
          const panel = document.createElement("pre");
          panel.className = "model-detail"; panel.hidden = true;
          inspect.addEventListener("click", async () => {
            if (!panel.hidden) { panel.hidden = true; inspect.textContent = "Visa kontrakt"; return; }
            try {
              const response = await api(`/api/models/${encodeURIComponent(model.type)}`);
              const contract = response.classification;
              panel.textContent = JSON.stringify({
                status: contract.status,
                configurationStatus: contract.configurationStatus,
                generalConfigurationEligible: contract.generalConfigurationEligible,
                genericInstantiationEligible: contract.genericInstantiationEligible,
                genericChannelEligible: contract.genericChannelEligible,
                contextCoverage: contract.contextCoverage,
                sourceStatus: contract.sourceStatus,
                compileStatus: contract.compileStatus,
                engineStatus: contract.engineStatus,
                behaviorStatus: contract.behaviorStatus,
                requiredParameters: contract.requiredParameters,
                unsupportedParameterTypes: contract.unsupportedParameterTypes,
                parameters: contract.effective.parameters,
                gates: contract.effective.gates,
                submoduleDependencies: contract.submoduleDependencies,
                blockers: contract.blockers,
              }, null, 2);
              panel.hidden = false; inspect.textContent = "Dölj kontrakt";
            } catch (error) { panel.textContent = error.message; panel.hidden = false; }
          });
          actions.append(inspect);
          row.append(details, actions, panel);
        } else row.append(details, actions);
        container.append(row);
      }
      const first = result.items.length ? offset + 1 : 0;
      const last = offset + result.items.length;
      $("#model-pagination").textContent = `${first}–${last} av ${result.total} matchande deklarationer.`;
      $("#model-prev").disabled = offset <= 0;
      $("#model-next").disabled = offset + result.items.length >= result.total;
    } catch (error) { $("#model-pagination").textContent = error.message; }
  }

  function previousModelPage() {
    return renderModelResults($("#model-search").value.trim(),
      Math.max(0, modelPageOffset - MODEL_PAGE_SIZE));
  }

  function nextModelPage() {
    return renderModelResults($("#model-search").value.trim(),
      modelPageOffset + MODEL_PAGE_SIZE);
  }

  function scheduleModelResults(query) {
    clearTimeout(renderModelResults.timer);
    renderModelResults.timer = setTimeout(() => renderModelResults(query, 0), 180);
  }

  function resetModelBrowser() {
    $("#model-search").value = "";
    $("#model-kind-filter").value = "";
    $("#model-context-filter").value = "";
    modelPageOffset = 0;
  }
    return Object.freeze({
      searchModels, fillModelDatalist, openModelsDialog, renderModelResults,
      previousModelPage, nextModelPage, scheduleModelResults, resetModelBrowser,
    });
  }

  globalThis.SimClassicModels = Object.freeze({create:createClassicModels});
})();
