"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const accessKeyName = "sim-local-access-key";
const terminalStatuses = new Set(["SCENARIO_VERIFIED", "CUSTOM_ASSERTIONS_PASSED", "CUSTOM_ASSERTIONS_FAILED", "SCENARIO_REJECTED", "REPAIR_OUTCOME_PASSED", "REPAIR_OUTCOME_FAILED", "ENGINE_TESTED", "ENGINE_ERROR", "INVALID_MODEL", "TIMEOUT", "NOT_OBSERVABLE", "CANCELLED", "RESOURCE_LIMIT", "INTERRUPTED"]);
const knownProfiles = {};
const state = {
  document: freshDocument(),
  viewLayout: { positions: {}, zoom: 1 },
  projectId: null,
  baseRevision: null,
  // Last confirmed view generation survives local validation/redraws.
  baseLayoutRevision: null,
  projectName: "Nytt nätverkslabb",
  dirty: true,
  selected: null,
  scenarios: [],
  currentScenario: null,
  trainingScenarioId: null,
  workspaceEpoch: 0,
  savePending: false,
  currentRun: null,
  runDocumentSource: null,
  runContext: null,
  runStartPending: false,
  trainingHistory: [],
  engineReadiness: null,
  runPollTimer: null,
  inspectedFiles: [],
  encodedImportFiles: [],
  pendingImport: null,
  suppressClick: false,
  drag: null,
  canvasNodeElements: new Map(),
  canvasLinkElements: new Map(),
  viewWidth: 0,
  viewHeight: 0,
  lastRunCount: 0,
};

function freshDocument() {
  return { schemaVersion: 1, id: `network-${Math.random().toString(36).slice(2, 9)}`, revision: 0, simTimeLimit: "10s", seed: 1, modules: [], links: [], settings: [] };
}

const csrfToken = document.body.dataset.csrfToken;
function accessKey() { return sessionStorage.getItem(accessKeyName) || ""; }
const api = window.SimApiClient.create({
  getAccessKey: accessKey,
  csrfToken,
});
const {
  nextFreeId, moduleWithoutId, getV2Interface, reconcileInterfaces,
} = window.SimClassicDocument;
const isV2 = (documentValue = state.document) =>
  window.SimClassicDocument.isV2(documentValue);
const activeNetwork = (documentValue = state.document) =>
  window.SimClassicDocument.activeNetwork(documentValue);

function toast(message, error = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error", error);
  element.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => element.classList.remove("show"), 3300);
}

// A run is evidence for one immutable network snapshot, never whatever happens
// to be visible when a delayed HTTP response arrives. Context object identity
// also invalidates older polling requests when a new run is selected.
function activeRunContextMatches(context) {
  return Boolean(context && state.runContext === context &&
    state.currentRun?.id === context.runId &&
    state.workspaceEpoch === context.workspaceEpoch &&
    (context.documentFingerprint === null ||
      JSON.stringify(state.document) === context.documentFingerprint));
}

function markDirty(message = "Osparade ändringar") {
  state.dirty = true;
  $("#save-status").textContent = message;
  $("#dirty-dot").classList.add("dirty");
}

function markSaved() {
  state.dirty = false;
  $("#save-status").textContent = "Sparat lokalt";
  $("#dirty-dot").classList.remove("dirty");
}

function setProjectTitle() {
  $("#project-name-label").textContent = state.projectName;
}

function refreshSelectionStyles() {
  for (const row of $$("#device-list .object-row")) {
    row.classList.toggle("selected",
      state.selected?.kind === "module" && row.dataset.moduleId === state.selected.id);
  }
  for (const row of $$("#link-list .object-row")) {
    row.classList.toggle("selected",
      state.selected?.kind === "link" && row.dataset.linkId === state.selected.id);
  }
  for (const [id, node] of state.canvasNodeElements)
    node.classList.toggle("selected", state.selected?.kind === "module" && state.selected.id === id);
  for (const [id, elements] of state.canvasLinkElements)
    elements.line.classList.toggle("selected", state.selected?.kind === "link" && state.selected.id === id);
}

function selectItem(kind, id) {
  state.selected = { kind, id };
  refreshSelectionStyles();
  renderInspector();
}


const classicDocumentController = window.SimClassicDocumentController.create({
  state, validateCandidate: (...args) => classicInspector.validateCandidate(...args),
  isV2, markDirty, renderAll, toast,
  clone: value => structuredClone(value),
});
const {commitDocumentCandidate, applyV2Mutation} = classicDocumentController;

function getModule(id) { return activeNetwork().modules.find((item) => item.id === id); }
function getLink(id) { return activeNetwork().links.find((item) => item.id === id); }
function typeTitle(type) { return knownProfiles[type]?.kind || (type.toLowerCase().includes("switch") ? "switch" : type.toLowerCase().includes("router") ? "router" : "host"); }
function shortType(type) { return String(type || "").split(".").at(-1) || "Model"; }
function twoDigits(value) { return String(value).padStart(2, "0"); }

function makeEmpty(text) {
  const element = document.createElement("div");
  element.className = "list-empty";
  element.textContent = text;
  return element;
}

const classicCanvas = window.SimClassicCanvas.create({
  $, state, activeNetwork, isV2, knownProfiles, selectItem,
  openTypedEditor: (...args) => openTypedEditor(...args),
  renderTypedFields: (...args) => renderTypedFields(...args),
  makeEmpty, typeTitle, shortType, twoDigits,
});
const {
  renderInventory, ensurePosition, updateViewBox, updateDraggedDevicePosition,
  renderCanvas, svgPoint, linkGeometry,
} = classicCanvas;

const classicInspector = window.SimClassicInspector.create({
  $, state, api, activeNetwork, isV2, knownProfiles, getModule, getLink,
  commitDocumentCandidate, applyV2Mutation, reconcileInterfaces, markDirty,
  renderAll, selectItem, toast,
});
const {
  renderInspector, validateCandidate, applyModuleEdit, applyLinkEdit,
  validateCurrentDocument, deleteSelection,
} = classicInspector;

function renderAll() {
  if (state.runContext && !activeRunContextMatches(state.runContext)) {
    clearTimeout(state.runPollTimer);
    state.currentRun = null;
    state.runDocumentSource = null;
    state.runContext = null;
    $("#run-detail").hidden = true;
    $("#run-empty").hidden = false;
    $("#run-empty").textContent = "Nätverket har ändrats efter föregående körning. Testa den nya versionen igen; gamla resultat verifierar inte detta dokument.";
  }
  setProjectTitle();
  const typed = isV2();
  $("#migrate-v2").hidden = typed;
  $("#typed-editor-open").hidden = !typed;
  $("#canvas-mode").textContent = typed ? "NETWORKDOCUMENT V2" : "REDIGERING · V1";
  $("#layout-note").textContent = typed ? "TYPAT DOKUMENT · PORTREFERENSER ÄR EXPLICITA" : "POSITIONER ÄR ENDAST PRESENTATION";
  renderInventory();
  renderCanvas();
  renderInspector();
}

const classicRunController = window.SimClassicRuns.create({
  $, state, api, terminalStatuses, activeRunContextMatches,
  validateCurrentDocument, activeNetwork, validateCandidate, selectTab,
  openDialog, closeDialog, makeEmpty, toast, downloadFile, slug,
});
const {
  startRun, pollRun, refreshRunHistory, openRunHistory, resetTrainingHistory,
  recordRunEvidence, exportIncidentReport, renderRun,
} = classicRunController;

const classicScenarios = window.SimClassicScenarios.create({
  $, state, api, twoDigits, resetTrainingHistory, ensurePosition,
  markDirty, renderAll, selectTab, toast,
});
const {renderScenarioList, openScenario, loadScenarioIntoWorkspace} = classicScenarios;

function selectTab(name) {
  const inspector = name === "inspector";
  $("#tab-inspector").classList.toggle("active", inspector);
  $("#tab-inspector").setAttribute("aria-selected", String(inspector));
  $("#tab-run").classList.toggle("active", !inspector);
  $("#tab-run").setAttribute("aria-selected", String(!inspector));
  $("#inspector-content").hidden = !inspector;
  $("#run-content").hidden = inspector;
}

function openDialog(id) { const dialog = $(`#${id}`); if (dialog && !dialog.open) dialog.showModal(); }
function closeDialog(id) { const dialog = $(`#${id}`); if (dialog?.open) dialog.close(); }

function openAddDeviceDialog() {
  if (!knownProfiles["inet.node.inet.StandardHost"]) { toast("Enhetsprofiler har ännu inte laddats.", true); return; }
  $("#device-id").value = nextFreeId("node", activeNetwork().modules);
  $("#device-name").value = "";
  $("#device-profile").value = "inet.node.inet.StandardHost";
  $("#device-gates").value = JSON.stringify(knownProfiles["inet.node.inet.StandardHost"].gates, null, 2);
  $("#device-parameters").value = "{}";
  $("#expert-model-fields").hidden = true;
  $("#device-error").textContent = "";
  openDialog("device-dialog");
}

function updateProfileForm() {
  const profileType = $("#device-profile").value;
  const expert = profileType === "expert";
  $("#expert-model-fields").hidden = !expert;
  if (!expert) {
    $("#device-gates").value = JSON.stringify(knownProfiles[profileType].gates, null, 2);
    $("#device-parameters").value = JSON.stringify(knownProfiles[profileType].parameters, null, 2);
  }
}

async function addDevice() {
  try {
    const id = $("#device-id").value.trim();
    const type = $("#device-profile").value === "expert" ? $("#expert-model-type").value.trim() : $("#device-profile").value;
    const gates = JSON.parse($("#device-gates").value);
    const parameters = JSON.parse($("#device-parameters").value);
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new Error("ID får innehålla ASCII-bokstäver, siffror, _ och -.");
    if (activeNetwork().modules.some((module) => module.id === id)) throw new Error(`ID ${id} finns redan.`);
    if (!/^(?:[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(type)) throw new Error("Ange ett fullständigt INET NED-typnamn.");
    if (!gates || Array.isArray(gates) || typeof gates !== "object" || !parameters || Array.isArray(parameters) || typeof parameters !== "object") throw new Error("Gate-storlekar och parametrar måste vara JSON-objekt.");
    const module = { id, nedType: type, gateSizes: gates, parameters };
    const nedName = $("#device-name").value.trim();
    if (nedName) module.nedName = nedName;
    if (isV2()) {
      await applyV2Mutation((candidate) => {
        candidate.devices.push({ id, binding: { engine: "inet", ...moduleWithoutId(module) } });
        reconcileInterfaces(candidate, id, gates);
      });
    } else {
      const candidate = structuredClone(state.document);
      candidate.modules.push(module);
      await commitDocumentCandidate(candidate);
    }
    ensurePosition(module, activeNetwork().modules.length - 1);
    state.selected = { kind: "module", id };
    markDirty();
    renderAll();
    closeDialog("device-dialog");
    toast(knownProfiles[type] ? "Enhet tillagd med förvald modellprofil." : "Enhet tillagd; NED-typ är inventerad men ej automatiskt verifierad.");
  } catch (error) { $("#device-error").textContent = error.message; }
}

function fillModuleSelect(selector) {
  const select = $(selector);
  select.replaceChildren();
  for (const module of activeNetwork().modules) {
    const option = document.createElement("option");
    option.value = module.id;
    option.textContent = `${module.nedName || module.id} · ${shortType(module.nedType)}`;
    select.append(option);
  }
}

function openLinkDialog() {
  if (activeNetwork().modules.length < 2) { toast("Skapa minst två enheter först.", true); return; }
  fillModuleSelect("#link-source");
  fillModuleSelect("#link-destination");
  if (activeNetwork().modules.length > 1) $("#link-destination").selectedIndex = 1;
  $("#link-source-index").value = "0";
  $("#link-destination-index").value = "0";
  $("#link-error").textContent = "";
  openDialog("link-dialog");
}

async function addLink() {
  try {
    const sourceId = $("#link-source").value;
    const destinationId = $("#link-destination").value;
    const sourceGate = $("#link-source-gate").value.trim();
    const destinationGate = $("#link-destination-gate").value.trim();
    const sourceIndex = Number($("#link-source-index").value);
    const destinationIndex = Number($("#link-destination-index").value);
    const channelType = $("#link-channel").value.trim();
    const channelParameters = JSON.parse($("#link-channel-parameters").value);
    if (sourceId === destinationId) throw new Error("Välj två olika enheter.");
    if (!Number.isInteger(sourceIndex) || sourceIndex < 0 || !Number.isInteger(destinationIndex) || destinationIndex < 0) throw new Error("Portindex måste vara positiva heltal.");
    if (!channelParameters || Array.isArray(channelParameters) || typeof channelParameters !== "object") throw new Error("Kanalparametrar måste vara ett JSON-objekt.");
    if (Object.keys(channelParameters).length > 0 && !channelType) throw new Error("Ange en kanaltyp när kanalparametrar används.");
    const link = {
      id: nextFreeId("link", activeNetwork().links),
      source: { moduleId: sourceId, gate: sourceGate, index: sourceIndex },
      destination: { moduleId: destinationId, gate: destinationGate, index: destinationIndex },
    };
    if (channelType) { link.channelType = channelType; link.channelParameters = channelParameters; }
    const occupied = activeNetwork().links.some((item) => [[item.source.moduleId, item.source.gate, item.source.index], [item.destination.moduleId, item.destination.gate, item.destination.index]].some(([moduleId, gate, port]) => (moduleId === sourceId && gate === sourceGate && port === sourceIndex) || (moduleId === destinationId && gate === destinationGate && port === destinationIndex)));
    if (occupied) throw new Error("En vald port är redan ansluten. Kontrollera portindex.");
    if (isV2()) {
      await applyV2Mutation((candidate) => {
        const source = getV2Interface(candidate, sourceId, sourceGate, sourceIndex);
        const destination = getV2Interface(candidate, destinationId, destinationGate, destinationIndex);
        if (!source || !destination) throw new Error("Den valda fysiska porten finns inte. Kontrollera gate och portindex.");
        const { id, source: ignoredSource, destination: ignoredDestination, ...binding } = link;
        candidate.links.push({ id, sourceInterfaceId: source.id, destinationInterfaceId: destination.id, binding });
      });
    } else {
      const candidate = structuredClone(state.document);
      candidate.links.push(link);
      await commitDocumentCandidate(candidate);
    }
    state.selected = { kind: "link", id: link.id };
    markDirty();
    renderAll();
    closeDialog("link-dialog");
    toast("Explicit fysisk länk skapad.");
  } catch (error) { $("#link-error").textContent = error.message; }
}

function openSettingDialog() {
  fillModuleSelect("#setting-module");
  $("#setting-scope").value = "pattern";
  $("#setting-path").value = "";
  $("#setting-value").value = '"PingApp"';
  $("#setting-pattern").value = "**";
  $("#setting-error").textContent = "";
  updateSettingForm();
  openDialog("setting-dialog");
}

function updateSettingForm() {
  const scope = $("#setting-scope").value;
  $("#setting-module-row").hidden = scope !== "module";
  $("#setting-pattern-row").hidden = scope !== "pattern";
}

async function addSetting() {
  try {
    const scope = $("#setting-scope").value;
    const path = $("#setting-path").value.trim();
    const value = JSON.parse($("#setting-value").value);
    const setting = { scope, path, value };
    if (scope === "module") setting.moduleId = $("#setting-module").value;
    else if (scope === "pattern") setting.pattern = $("#setting-pattern").value.trim();
    if (scope === "global") setting.scope = "global";
    if (isV2()) {
      await applyV2Mutation((candidate) => { candidate.inetOverrides.settings.push(setting); });
    } else {
      const candidate = structuredClone(state.document);
      candidate.settings.push(setting);
      await commitDocumentCandidate(candidate);
    }
    state.selected = { kind: "setting", id: String(activeNetwork().settings.length - 1) };
    markDirty();
    renderAll();
    closeDialog("setting-dialog");
    toast("INI-inställning sparad i dokumentet; motorutfall återstår att köra.");
  } catch (error) { $("#setting-error").textContent = error.message; }
}

const classicProjects = window.SimClassicProjects.create({
  $, state, api, validateCandidate, isV2, markDirty, markSaved, setProjectTitle, renderAll,
  toast, openDialog, closeDialog, resetTrainingHistory, freshDocument,
  downloadFile, slug, selectTab,
  openTypedEditor: (...args) => openTypedEditor(...args),
});
const {
  saveProject, showOpenProject, confirmOpenProject, exportProject,
  importProjectFile, migrateCurrentToV2, resetProject,
} = classicProjects;

function slug(value) { return String(value).toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "sim-project"; }

function downloadFile(name, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const classicImport = window.SimClassicImport.create({
  $, $$, state, api, isV2, activeNetwork, markDirty, renderAll, toast, closeDialog,
});
const {
  inspectUpload, previewOrApplyImport, clearImportCandidate,
  mappingFields, suggestedColumn, currentMappings,
} = classicImport;

const classicModels = window.SimClassicModels.create({$,api,openDialog});
const {
  searchModels, fillModelDatalist, openModelsDialog, renderModelResults,
  previousModelPage, nextModelPage, scheduleModelResults, resetModelBrowser,
} = classicModels;

async function updateEngineStatus() {
  try {
    const result = await api("/api/health");
    const engine = result.engine;
    $("#engine-status").textContent = engine.available ? engine.engineArtifactsMatchInventory ? "OMNeT++ / INET tillgängliga · motorfiler matchar referenshashar" : "Motorfiler finns men en eller flera referenshashar avviker" : "OMNeT++ / INET saknas eller är ofullständiga";
    $("#engine-status").style.color = engine.available && engine.engineArtifactsMatchInventory ? "#93d9c9" : "#e7ae68";
    $("#version-label").textContent = `${engine.omnetpp} · INET ${engine.inet}`;
  } catch (error) {
    $("#engine-status").textContent = error.message;
    $("#engine-status").style.color = "#ef8f94";
  }
}

async function loadStartupData() {
  try {
    const [scenarios, capabilities] = await Promise.all([api("/api/scenarios"), api("/api/capabilities")]);
    state.scenarios = scenarios.items;
    Object.assign(knownProfiles, capabilities.profiles || {});
    renderScenarioList();
    $("#training-note").textContent = `${state.scenarios.length} verkliga scenariofiler i aktuell omfattning. ${scenarios.statusNote}`;
    $("#capability-count").textContent = `${capabilities.discoveredDeclarationCount.toLocaleString("sv-SE")} upptäckta NED-typer`;
    updateEngineStatus();
  } catch (error) { toast(error.message, true); }
}

async function unlock() {
  const key = $("#access-key").value.trim();
  if (!key) { $("#access-error").textContent = "Klistra in åtkomstnyckeln från terminalen."; return; }
  sessionStorage.setItem(accessKeyName, key);
  try {
    await api("/api/auth/check", { method: "POST", body: {} });
    window.dispatchEvent(new Event("sim-authenticated"));
    closeDialog("access-dialog");
    await loadStartupData();
    renderAll();
  } catch (error) {
    sessionStorage.removeItem(accessKeyName);
    $("#access-error").textContent = "Nyckeln accepterades inte. Kontrollera terminalen och försök igen.";
  }
}

function autoLayout() {
  const width = Math.max(580, $("#topology").clientWidth || 820);
  const columns = Math.max(1, Math.floor((width - 80) / 180));
  const modules = activeNetwork().modules;
  modules.forEach((module, index) => {
    const column = index % columns;
    const row = Math.floor(index / columns);
    state.viewLayout.positions[module.id] = { x: 80 + column * 180, y: 80 + row * 135 };
  });
  state.viewLayout.zoom = 1;
  markDirty("Vy ändrad · nätverksfakta oförändrade");
  renderCanvas();
}

function zoom(delta) {
  state.viewLayout.zoom = Math.max(0.4, Math.min(2.4, Number((state.viewLayout.zoom + delta).toFixed(2))));
  markDirty("Vy ändrad · nätverksfakta oförändrade");
  updateViewBox();
}

function fitToContent() {
  if (!activeNetwork().modules.length) { state.viewLayout.zoom = 1; renderCanvas(); return; }
  const positions = activeNetwork().modules.map((module, index) => ensurePosition(module, index));
  const minX = Math.min(...positions.map((point) => point.x));
  const maxX = Math.max(...positions.map((point) => point.x));
  const minY = Math.min(...positions.map((point) => point.y));
  const maxY = Math.max(...positions.map((point) => point.y));
  const width = Math.max(320, $("#topology").clientWidth || 820);
  const height = Math.max(240, $("#topology").clientHeight || 580);
  state.viewLayout.zoom = Math.max(0.4, Math.min(2.1, Math.min(width / (maxX - minX + 220), height / (maxY - minY + 180))));
  markDirty("Vy ändrad · nätverksfakta oförändrade");
  updateViewBox();
}

function bindCanvasDrag() {
  const svg = $("#topology");
  svg.addEventListener("pointerdown", (event) => {
    // Interactive interface pins must receive their own click, not be replaced by
    // a pointerdown-driven canvas render before the click event can dispatch.
    if (event.target.closest?.("[data-interface-id]")) return;
    const node = event.target.closest?.("[data-module-id]");
    if (!node || event.button !== 0) return;
    const id = node.dataset.moduleId;
    selectItem("module", id);
    const point = svgPoint(event);
    const position = state.viewLayout.positions[id];
    state.drag = { id, pointerId: event.pointerId, startX: point.x, startY: point.y, x: position.x, y: position.y, moved: false };
    svg.setPointerCapture(event.pointerId);
  });
  svg.addEventListener("pointermove", (event) => {
    if (!state.drag || state.drag.pointerId !== event.pointerId) return;
    const point = svgPoint(event);
    const dx = point.x - state.drag.startX;
    const dy = point.y - state.drag.startY;
    if (Math.abs(dx) + Math.abs(dy) > 2) state.drag.moved = true;
    if (!state.drag.moved) return;
    state.viewLayout.positions[state.drag.id] = { x: state.drag.x + dx, y: state.drag.y + dy };
    state.suppressClick = true;
    updateDraggedDevicePosition(state.drag.id);
  });
  svg.addEventListener("pointerup", (event) => {
    if (!state.drag || state.drag.pointerId !== event.pointerId) return;
    if (state.drag.moved) markDirty("Vy ändrad · nätverksfakta oförändrade");
    state.drag = null;
    setTimeout(() => { state.suppressClick = false; }, 0);
  });
  svg.addEventListener("pointercancel", () => { state.drag = null; state.suppressClick = false; });
  svg.addEventListener("click", (event) => { if (event.target === svg) { state.selected = null; refreshSelectionStyles(); renderInspector(); } });
}

function bindEvents() {
  $("#new-project").addEventListener("click", resetProject);
  $("#add-device").addEventListener("click", openAddDeviceDialog);
  $("#empty-add-device").addEventListener("click", openAddDeviceDialog);
  $("#connect-devices").addEventListener("click", openLinkDialog);
  $("#add-setting").addEventListener("click", openSettingDialog);
  $("#import-inventory").addEventListener("click", () => { $("#import-error").textContent = ""; openDialog("import-dialog"); });
  $("#confirm-add-device").addEventListener("click", addDevice);
  $("#confirm-add-link").addEventListener("click", addLink);
  $("#confirm-add-setting").addEventListener("click", addSetting);
  $("#device-profile").addEventListener("change", updateProfileForm);
  $("#setting-scope").addEventListener("change", updateSettingForm);
  $("#search-models").addEventListener("click", fillModelDatalist);
  $("#run-current").addEventListener("click", () => startRun(state.trainingScenarioId ? { scenarioId: state.trainingScenarioId, document: state.document } : { document: state.document }));
  $("#save-project").addEventListener("click", saveProject);
  $("#open-project").addEventListener("click", showOpenProject);
  $("#confirm-open-project").addEventListener("click", confirmOpenProject);
  $("#import-project").addEventListener("click", () => $("#project-file").click());
  $("#project-file").addEventListener("change", (event) => { const file = event.target.files?.[0]; if (file) importProjectFile(file); event.target.value = ""; });
  $("#export-project").addEventListener("click", exportProject);
  $("#migrate-v2").addEventListener("click", migrateCurrentToV2);
  $("#export-incident-report").addEventListener("click", exportIncidentReport);
  $("#run-history-open").addEventListener("click", openRunHistory);
  $("#run-history-refresh").addEventListener("click", refreshRunHistory);
  $("#tab-inspector").addEventListener("click", () => selectTab("inspector"));
  $("#tab-run").addEventListener("click", () => selectTab("run"));
  $("#scenario-load").addEventListener("click", loadScenarioIntoWorkspace);
  $("#scenario-run").addEventListener("click", () => {
    if (!state.currentScenario) return;
    const id = state.currentScenario.id;
    startRun(state.trainingScenarioId === id ? { scenarioId: id, document: state.document } : { scenarioId: id });
  });
  $("#browse-models").addEventListener("click", openModelsDialog);
  $("#load-first-lesson").addEventListener("click", () => state.scenarios.length && openScenario(state.scenarios[0].id));
  $("#inspect-import").addEventListener("click", inspectUpload);
  $("#apply-import").addEventListener("click", previewOrApplyImport);
  $("#zoom-in").addEventListener("click", () => zoom(0.1));
  $("#zoom-out").addEventListener("click", () => zoom(-0.1));
  $("#zoom-fit").addEventListener("click", fitToContent);
  $("#auto-layout").addEventListener("click", autoLayout);
  $("#unlock-app").addEventListener("click", unlock);
  $("#access-key").addEventListener("keydown", (event) => { if (event.key === "Enter") unlock(); });
  $("#model-search").addEventListener("input", (event) => scheduleModelResults(event.target.value.trim()));
  $("#model-kind-filter").addEventListener("change", () => renderModelResults($("#model-search").value.trim(), 0));
  $("#model-context-filter").addEventListener("change", () => renderModelResults($("#model-search").value.trim(), 0));
  $("#model-prev").addEventListener("click", previousModelPage);
  $("#model-next").addEventListener("click", nextModelPage);
  $("#models-dialog").addEventListener("close", () => {
    resetModelBrowser();
  });
  $("#import-dialog").addEventListener("close", () => clearImportCandidate());
  $("#confirm-cancel").addEventListener("click", () => closeDialog("confirm-dialog"));
  for (const button of $$('[data-close]')) button.addEventListener("click", () => closeDialog(button.dataset.close));
  for (const dialog of $$('dialog')) dialog.addEventListener("click", (event) => { if (event.target === dialog) dialog.close(); });
  bindCanvasDrag();
  window.addEventListener("resize", renderCanvas);
}

async function bootstrap() {
  bindEvents();
  renderAll();
  updateEngineStatus();
  const key = accessKey();
  if (!key) { openDialog("access-dialog"); return; }
  try {
    await api("/api/auth/check", { method: "POST", body: {} });
    await loadStartupData();
  } catch { sessionStorage.removeItem(accessKeyName); openDialog("access-dialog"); }
}

document.addEventListener("DOMContentLoaded", bootstrap);
