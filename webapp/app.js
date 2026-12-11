"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const svgNS = "http://www.w3.org/2000/svg";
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

function nextFreeId(prefix, items) {
  const ids = new Set(items.map((item) => item.id));
  let index = 1;
  while (ids.has(`${prefix}-${index}`)) index++;
  return `${prefix}-${index}`;
}

function freshDocument() {
  return { schemaVersion: 1, id: `network-${Math.random().toString(36).slice(2, 9)}`, revision: 0, simTimeLimit: "10s", seed: 1, modules: [], links: [], settings: [] };
}

const csrfToken = document.body.dataset.csrfToken;
function accessKey() { return sessionStorage.getItem(accessKeyName) || ""; }
function requestHeaders() {
  return { "Content-Type": "application/json", "X-Sim-CSRF": csrfToken, "X-Sim-Access-Key": accessKey() };
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body !== undefined) Object.assign(headers, requestHeaders());
  else if (path.startsWith("/api/") && path !== "/api/health") headers["X-Sim-Access-Key"] = accessKey();
  const response = await fetch(path, { ...options, headers, body: options.body === undefined ? undefined : JSON.stringify(options.body), cache: "no-store" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = data.error || {};
    throw new Error(error.message || `HTTP ${response.status}`);
  }
  return data;
}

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


function isV2(documentValue = state.document) { return documentValue?.schemaVersion === 2; }

// Read-only v1-compatible view: v2 remains the sole authoritative document.
// Editing functions must mutate v2 directly, never this projected view.
function activeNetwork(net = state.document) {
  if (!isV2(net)) return net;
  const byInterface = new Map(net.interfaces.map((port) => [port.id, port]));
  const endpoint = (id) => {
    const port = byInterface.get(id);
    if (!port) throw new Error("Nätverksdokumentet innehåller en okänd interface-referens.");
    return { moduleId: port.deviceId, gate: port.binding.gate, index: port.binding.index };
  };
  return {
    modules: net.devices.map((device) => ({ id: device.id, ...device.binding })),
    links: net.links.map((link) => ({
      id: link.id, source: endpoint(link.sourceInterfaceId),
      destination: endpoint(link.destinationInterfaceId), ...link.binding,
    })),
    settings: net.inetOverrides.settings,
  };
}

function moduleWithoutId(module) { const { id, ...binding } = module; return binding; }

function getV2Interface(documentValue, deviceId, gate, index) {
  return documentValue.interfaces.find((port) =>
    port.deviceId === deviceId && port.binding.gate === gate && port.binding.index === index);
}

function reconcileInterfaces(candidate, deviceId, gateSizes) {
  const existing = candidate.interfaces.filter((port) => port.deviceId === deviceId);
  const desired = new Set();
  for (const [gate, count] of Object.entries(gateSizes)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(gate) || !Number.isInteger(count) || count < 0 || count > 8192) {
      throw new Error("Gate-storlekar måste bestå av giltiga NED-gates med heltalsstorlek.");
    }
    for (let index = 0; index < count; index++) desired.add(gate + ":" + index);
  }
  for (const port of existing) {
    if (desired.has(port.binding.gate + ":" + port.binding.index)) continue;
    const occupied = candidate.links.some((link) => link.sourceInterfaceId === port.id || link.destinationInterfaceId === port.id);
    const typed = candidate.ipv4Addresses.some((item) => item.interfaceId === port.id) ||
      candidate.vlans.some((vlan) => vlan.memberships.some((member) => member.interfaceId === port.id)) ||
      candidate.staticRoutes.some((route) => route.outgoingInterfaceId === port.id) ||
      candidate.ospfInstances.some((instance) => instance.interfaceIds.includes(port.id)) ||
      candidate.faults.some((fault) => fault.target.entity === "interface" && fault.target.id === port.id);
    if (occupied || typed) throw new Error("Port " + port.id + " används av nätverksfakta. Koppla bort och ta bort referenserna innan gate-storleken ändras.");
  }
  candidate.interfaces = candidate.interfaces.filter((port) =>
    port.deviceId !== deviceId || desired.has(port.binding.gate + ":" + port.binding.index));
  for (const [gate, count] of Object.entries(gateSizes)) for (let index = 0; index < count; index++) {
    if (getV2Interface(candidate, deviceId, gate, index)) continue;
    candidate.interfaces.push({
      id: nextFreeId("if", candidate.interfaces),
      deviceId, kind: gate === "ethg" ? "ethernet" : "other",
      adminState: "up", binding: { gate, index },
    });
  }
}

async function commitDocumentCandidate(candidate, intendedLayout = state.viewLayout) {
  const original = state.document;
  const epoch = state.workspaceEpoch;
  const sourceFingerprint = JSON.stringify(original);
  const beforeLayout = JSON.stringify(state.viewLayout);
  const verified = await validateCandidate(candidate, intendedLayout);
  if (state.workspaceEpoch !== epoch || original !== state.document ||
      JSON.stringify(state.document) !== sourceFingerprint) {
    throw new Error("Projektet eller nätverket ändrades medan valideringen pågick. Uppdateringen har inte tillämpats.");
  }
  state.document = verified.document;
  // Preserve presentation-only drag/zoom that happened during network validation.
  if (JSON.stringify(state.viewLayout) === beforeLayout) {
    state.viewLayout = verified.viewLayout;
  } else {
    const ids = new Set((isV2(verified.document) ? verified.document.devices : verified.document.modules).map((item) => item.id));
    const positions = Object.fromEntries(
      Object.entries(state.viewLayout.positions || {}).filter(([id]) => ids.has(id)));
    // Source validation may complete after a presentation-only drag.
    // Preserve the saved generation even when stale route caches are pruned.
    state.viewLayout = {
      positions, zoom: state.viewLayout.zoom,
      ...(state.baseLayoutRevision !== null
        ? { layoutRevision: state.baseLayoutRevision } : {}),
    };
  }
  state.engineReadiness = { compilable: verified.engineCompilable, blocker: verified.engineBlocker };
  return verified;
}

async function applyV2Mutation(change, successMessage) {
  if (!isV2()) throw new Error("Den här åtgärden kräver NetworkDocument v2.");
  const candidate = structuredClone(state.document);
  change(candidate);
  await commitDocumentCandidate(candidate);
  markDirty();
  renderAll();
  if (successMessage) toast(successMessage);
}

function getModule(id) { return activeNetwork().modules.find((item) => item.id === id); }
function getLink(id) { return activeNetwork().links.find((item) => item.id === id); }
function typeTitle(type) { return knownProfiles[type]?.kind || (type.toLowerCase().includes("switch") ? "switch" : type.toLowerCase().includes("router") ? "router" : "host"); }
function shortType(type) { return String(type || "").split(".").at(-1) || "Model"; }
function twoDigits(value) { return String(value).padStart(2, "0"); }

function renderInventory() {
  const network = activeNetwork();
  const modules = network.modules;
  const links = network.links;
  $("#device-count").textContent = modules.length;
  $("#link-count").textContent = links.length;
  $("#setting-count").textContent = network.settings.length + (isV2() ? ["ipv4Addresses", "vlans", "staticRoutes", "ospfInstances", "services", "traffic", "faults"].reduce((count, key) => count + state.document[key].length, 0) : 0);
  $("#device-total").textContent = twoDigits(modules.length);
  $("#link-total").textContent = twoDigits(links.length);
  $("#link-count").textContent = links.length;

  const deviceList = $("#device-list");
  deviceList.replaceChildren();
  if (!modules.length) deviceList.append(makeEmpty("Inga enheter ännu."));
  for (const module of modules) {
    const type = typeTitle(module.nedType);
    const profile = knownProfiles[module.nedType];
    const row = document.createElement("button");
    row.type = "button";
    row.dataset.moduleId = module.id;
    row.className = `object-row ${state.selected?.kind === "module" && state.selected.id === module.id ? "selected" : ""}`;
    row.innerHTML = `<span class="object-icon ${type === "switch" ? "switch" : ""}"></span><span class="object-copy"><strong></strong><small></small></span><i class="row-status ${profile ? "supported" : "discovered"}" title="${profile ? "Profil förvald" : "NED-typ upptäckt; produktbindning ej verifierad"}"></i>`;
    $(".object-icon", row).textContent = profile?.icon || "◇";
    $(".object-copy strong", row).textContent = module.nedName || module.id;
    $(".object-copy small", row).textContent = shortType(module.nedType);
    row.addEventListener("click", () => selectItem("module", module.id));
    deviceList.append(row);
  }

  const linkList = $("#link-list");
  linkList.replaceChildren();
  if (!links.length) linkList.append(makeEmpty("Inga fysiska länkar."));
  for (const link of links) {
    const row = document.createElement("button");
    row.type = "button";
    row.dataset.linkId = link.id;
    row.className = `object-row ${state.selected?.kind === "link" && state.selected.id === link.id ? "selected" : ""}`;
    row.innerHTML = `<span class="object-icon">⌁</span><span class="object-copy"><strong></strong><small></small></span>`;
    $(".object-copy strong", row).textContent = link.id;
    $(".object-copy small", row).textContent = `${link.source.moduleId} ↔ ${link.destination.moduleId}`;
    row.addEventListener("click", () => selectItem("link", link.id));
    linkList.append(row);
  }
}

function makeEmpty(text) {
  const element = document.createElement("div");
  element.className = "list-empty";
  element.textContent = text;
  return element;
}

function ensurePosition(module, index) {
  if (!state.viewLayout.positions[module.id]) {
    const width = Math.max(580, $("#topology").clientWidth || 820);
    const height = Math.max(400, $("#topology").clientHeight || 580);
    const columns = Math.max(1, Math.floor((width - 100) / 190));
    const column = index % columns;
    const row = Math.floor(index / columns);
    state.viewLayout.positions[module.id] = { x: 90 + column * 190, y: 90 + row * 145 };
  }
  return state.viewLayout.positions[module.id];
}

function svgElement(name, attrs = {}) {
  const element = document.createElementNS(svgNS, name);
  for (const [key, value] of Object.entries(attrs)) element.setAttribute(key, value);
  return element;
}

function pointFor(module, endpoint, side, index) {
  const position = state.viewLayout.positions[module.id];
  const gateSize = Number(module.gateSizes?.[endpoint.gate] || 1);
  const yOffset = gateSize < 2 ? 0 : (endpoint.index - (gateSize - 1) / 2) * Math.min(9, 25 / gateSize);
  return { x: position.x + (side === "right" ? 70 : -70), y: position.y + yOffset, side };
}

function updateViewBox() {
  const svg = $("#topology");
  const width = svg.clientWidth || 800;
  const height = svg.clientHeight || 600;
  state.viewWidth = width;
  state.viewHeight = height;
  const zoom = Math.min(3, Math.max(0.35, state.viewLayout.zoom || 1));
  const viewWidth = width / zoom;
  const viewHeight = height / zoom;
  const x = (width - viewWidth) / 2;
  const y = (height - viewHeight) / 2;
  svg.setAttribute("viewBox", `${x} ${y} ${viewWidth} ${viewHeight}`);
  $("#zoom-label").textContent = `${Math.round(zoom * 100)}%`;
}

function linkGeometry(link, moduleById) {
  const source = moduleById.get(link.source.moduleId);
  const destination = moduleById.get(link.destination.moduleId);
  if (!source || !destination) return null;
  const sourcePosition = state.viewLayout.positions[source.id];
  const destinationPosition = state.viewLayout.positions[destination.id];
  const leftToRight = destinationPosition.x >= sourcePosition.x;
  const start = pointFor(source, link.source, leftToRight ? "right" : "left");
  const end = pointFor(destination, link.destination, leftToRight ? "left" : "right");
  const midX = (start.x + end.x) / 2;
  return { path: `M ${start.x} ${start.y} C ${midX} ${start.y}, ${midX} ${end.y}, ${end.x} ${end.y}`,
           x: midX, y: (start.y + end.y) / 2 - 7 };
}

// Pointer moves update only the dragged node and incident links. Rebuilding
// 200+ SVG nodes during every mouse event is unnecessary and drops focus.
function updateDraggedDevicePosition(deviceId) {
  const node = state.canvasNodeElements.get(deviceId);
  const position = state.viewLayout.positions[deviceId];
  if (!node || !position) return;
  node.setAttribute("transform", `translate(${position.x} ${position.y})`);
  const moduleById = new Map(activeNetwork().modules.map((item) => [item.id, item]));
  for (const elements of state.canvasLinkElements.values()) {
    if (elements.link.source.moduleId !== deviceId && elements.link.destination.moduleId !== deviceId) continue;
    const geometry = linkGeometry(elements.link, moduleById);
    if (!geometry) continue;
    elements.hit.setAttribute("d", geometry.path);
    elements.line.setAttribute("d", geometry.path);
    elements.label.setAttribute("x", geometry.x);
    elements.label.setAttribute("y", geometry.y);
  }
}

function renderCanvas() {
  const svg = $("#topology");
  if (!svg) return;
  updateViewBox();
  const { modules, links } = activeNetwork();
  const moduleById = new Map(modules.map((module) => [module.id, module]));
  const typedPortsByDevice = new Map();
  if (isV2()) for (const port of state.document.interfaces) {
    if (!typedPortsByDevice.has(port.deviceId)) typedPortsByDevice.set(port.deviceId, []);
    typedPortsByDevice.get(port.deviceId).push(port);
  }
  modules.forEach((module, index) => ensurePosition(module, index));
  svg.replaceChildren();
  state.canvasNodeElements = new Map();
  state.canvasLinkElements = new Map();
  $("#empty-state").hidden = modules.length > 0;

  const linkGroup = svgElement("g", { class: "links-layer" });
  for (const link of links) {
    const geometry = linkGeometry(link, moduleById);
    if (!geometry) continue;
    const selected = state.selected?.kind === "link" && state.selected.id === link.id;
    const hit = svgElement("path", { d: geometry.path, class: "link-hit", fill: "none", stroke: "transparent", "stroke-width": "14", "data-link-id": link.id });
    hit.style.cursor = "pointer";
    hit.addEventListener("click", (event) => { event.stopPropagation(); if (!state.suppressClick) selectItem("link", link.id); });
    const line = svgElement("path", { d: geometry.path, class: `link-line ${selected ? "selected" : ""}`, "pointer-events": "none" });
    const label = svgElement("text", { x: geometry.x, y: geometry.y, class: "link-label", "text-anchor": "middle" });
    label.textContent = `${shortType(link.channelType || "wire")} · ${link.source.index}↔${link.destination.index}`;
    linkGroup.append(hit, line, label);
    state.canvasLinkElements.set(link.id, { link, hit, line, label });
  }
  svg.append(linkGroup);

  const nodesGroup = svgElement("g", { class: "nodes-layer" });
  modules.forEach((module, index) => {
    const position = ensurePosition(module, index);
    const kind = typeTitle(module.nedType);
    const profile = knownProfiles[module.nedType];
    const group = svgElement("g", { class: `node-card ${kind === "switch" ? "switch-node" : ""} ${state.selected?.kind === "module" && state.selected.id === module.id ? "selected" : ""}`, transform: `translate(${position.x} ${position.y})`, "data-module-id": module.id, tabindex: "0", role: "button", "aria-label": `${module.nedName || module.id}, ${shortType(module.nedType)}` });
    group.append(svgElement("rect", { x: -67, y: -35, width: 134, height: 70, rx: 9, class: "node-body" }));
    group.append(svgElement("rect", { x: -54, y: -23, width: 29, height: 29, rx: 7, class: "node-icon-box" }));
    const icon = svgElement("text", { x: -39.5, y: -8.5, class: "node-icon" });
    icon.textContent = profile?.icon || "◇";
    const title = svgElement("text", { x: -17, y: -9, class: "node-title" });
    title.textContent = module.nedName || module.id;
    const type = svgElement("text", { x: -17, y: 7, class: "node-type" });
    type.textContent = shortType(module.nedType);
    const status = svgElement("circle", { cx: 53, cy: -22, r: 3, class: profile ? "node-status" : "node-status discovered" });
    group.append(icon, title, type, status);
    // Real configured gates, never generic decorative "ports".
    const v2Ports = typedPortsByDevice.get(module.id) || [];
    const configured = [];
    let configuredCount = 0;
    if (isV2()) {
      configuredCount = v2Ports.length;
      for (const port of v2Ports) configured.push({
        id: port.id, gate: port.binding.gate, index: port.binding.index, adminState: port.adminState,
      });
    } else {
      for (const [gate, size] of Object.entries(module.gateSizes || {})) {
        const count = Number(size) || 0;
        configuredCount += count;
        for (let index = 0; index < count && configured.length < 14; index++)
          configured.push({ gate, index });
      }
    }
    configured.sort((a, b) => a.gate.localeCompare(b.gate) || a.index - b.index);
    const visiblePorts = configured.slice(0, 14);
    visiblePorts.forEach((port, index) => {
      const position = visiblePorts.length === 1 ? 0 : -51 + index * 102 / (visiblePorts.length - 1);
      const attrs = { cx: position, cy: 26, r: 3.2,
        class: "node-port physical-port" + (port.adminState === "down" ? " is-down" : ""),
        "aria-label": module.id + " · " + port.gate + "[" + port.index + "]" +
          (port.adminState === "down" ? " (administrativt down)" : ""),
        tabindex: "0", role: "button" };
      if (port.id) attrs["data-interface-id"] = port.id;
      const circle = svgElement("circle", attrs);
      const details = svgElement("title");
      details.textContent = module.id + "." + port.gate + "[" + port.index + "]" +
        (port.id ? " · interface " + port.id : " · konfigurerad NED-gate") +
        (port.adminState === "down" ? " · DOWN" : "");
      circle.append(details);
      if (port.id) {
        const inspectPort = (event) => {
          event.stopPropagation();
          selectItem("module", module.id);
          openTypedEditor();
          $("#typed-kind").value = "interfaceAdmin";
          renderTypedFields();
          $("#typed-field-interfaceId").value = port.id;
        };
        circle.addEventListener("click", inspectPort);
        circle.addEventListener("keydown", (event) => {
          if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inspectPort(event); }
        });
      }
      group.append(circle);
    });
    if (configuredCount > visiblePorts.length) {
      const extra = svgElement("text", { x: 52, y: 29, class: "node-type" });
      extra.textContent = "+" + (configuredCount - visiblePorts.length);
      group.append(extra);
    }
    const titleNode = svgElement("title");
    titleNode.textContent = `${module.nedType} · ${JSON.stringify(module.gateSizes || {})}`;
    group.append(titleNode);
    group.addEventListener("click", (event) => { event.stopPropagation(); if (!state.suppressClick) selectItem("module", module.id); });
    group.addEventListener("keydown", (event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); selectItem("module", module.id); } });
    nodesGroup.append(group);
    state.canvasNodeElements.set(module.id, group);
  });
  svg.append(nodesGroup);
}

function svgPoint(event) {
  const svg = $("#topology");
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  return point.matrixTransform(svg.getScreenCTM().inverse());
}

function renderInspector() {
  const content = $("#inspector-detail");
  content.replaceChildren();
  const selection = state.selected;
  if (!selection) {
    $("#inspector-empty").hidden = false;
    content.hidden = true;
    return;
  }
  let title = "";
  let subtitle = "";
  let summary = {};
  if (selection.kind === "module") {
    const module = getModule(selection.id);
    if (!module) { state.selected = null; renderInspector(); return; }
    title = module.nedName || module.id;
    subtitle = module.nedType;
    summary = { "Internt ID": module.id, "NED-typ": module.nedType, "Gate-storlekar": JSON.stringify(module.gateSizes || {}), "Profilstatus": knownProfiles[module.nedType] ? "Förvald användarprofil" : "DISCOVERED_UPSTREAM" };
    content.innerHTML = `<section class="inspector-section"><div class="inspector-title"><div><span class="eyebrow">ENHETSINSPEKTÖR</span><h2></h2><small></small></div></div><label class="field-label" for="inspect-module-name">Visningsnamn</label><input id="inspect-module-name" class="text-input"><label class="field-label" for="inspect-module-gates">Gate-storlekar · JSON</label><textarea id="inspect-module-gates" class="text-input code-input" rows="3"></textarea><label class="field-label" for="inspect-module-parameters">NED-parametrar · JSON</label><textarea id="inspect-module-parameters" class="text-input code-input" rows="5"></textarea><div class="inspector-actions"><button id="apply-module-edit" class="primary-button" type="button">Tillämpa ändring</button><button id="delete-selected" class="secondary-button danger-button" type="button">Ta bort</button></div><p id="inspector-error" class="form-error" role="status" aria-live="polite"></p></section><section class="inspector-section"><div class="eyebrow">KONFIGURERAT</div><div class="inspector-grid"></div></section>`;
    $(".inspector-title h2", content).textContent = title;
    $(".inspector-title small", content).textContent = subtitle;
    $("#inspect-module-name", content).value = module.nedName || "";
    $("#inspect-module-gates", content).value = JSON.stringify(module.gateSizes || {}, null, 2);
    $("#inspect-module-parameters", content).value = JSON.stringify(module.parameters || {}, null, 2);
    $("#apply-module-edit", content).addEventListener("click", applyModuleEdit);
    $("#delete-selected", content).addEventListener("click", () => deleteSelection("module", module.id));
  } else if (selection.kind === "link") {
    const link = getLink(selection.id);
    if (!link) { state.selected = null; renderInspector(); return; }
    title = link.id;
    subtitle = `${link.source.moduleId}.${link.source.gate}[${link.source.index}] ↔ ${link.destination.moduleId}.${link.destination.gate}[${link.destination.index}]`;
    summary = { "Kanaltyp": link.channelType || "direkt NED-anslutning", "Källport": `${link.source.moduleId}.${link.source.gate}[${link.source.index}]`, "Målport": `${link.destination.moduleId}.${link.destination.gate}[${link.destination.index}]`, "Kanalparametrar": JSON.stringify(link.channelParameters || {}) };
    content.innerHTML = `<section class="inspector-section"><div class="inspector-title"><div><span class="eyebrow">LÄNKINSPEKTÖR</span><h2></h2><small></small></div></div><label class="field-label" for="inspect-channel-type">INET-kanaltyp</label><input id="inspect-channel-type" class="text-input"><label class="field-label" for="inspect-channel-parameters">Kanalparametrar · JSON</label><textarea id="inspect-channel-parameters" class="text-input code-input" rows="3"></textarea><div class="inspector-actions"><button id="apply-link-edit" class="primary-button" type="button">Tillämpa ändring</button><button id="delete-selected" class="secondary-button danger-button" type="button">Ta bort</button></div><p id="inspector-error" class="form-error" role="status" aria-live="polite"></p></section><section class="inspector-section"><div class="eyebrow">KONFIGURERAT</div><div class="inspector-grid"></div></section>`;
    $(".inspector-title h2", content).textContent = title;
    $(".inspector-title small", content).textContent = subtitle;
    $("#inspect-channel-type", content).value = link.channelType || "";
    $("#inspect-channel-parameters", content).value = JSON.stringify(link.channelParameters || {}, null, 2);
    $("#apply-link-edit", content).addEventListener("click", applyLinkEdit);
    $("#delete-selected", content).addEventListener("click", () => deleteSelection("link", link.id));
  } else {
    const setting = activeNetwork().settings[Number(selection.id)];
    if (!setting) { state.selected = null; renderInspector(); return; }
    title = setting.path;
    subtitle = setting.scope === "module" ? `Modul · ${setting.moduleId}` : setting.scope === "pattern" ? `Mönster · ${setting.pattern}` : "Global INI";
    summary = { "Omfattning": setting.scope, "Modul/mönster": setting.moduleId || setting.pattern || "Global", "Värde": JSON.stringify(setting.value), "Konfiguration": "Skickas till OMNeT++/INET via INI" };
    content.innerHTML = `<section class="inspector-section"><div class="inspector-title"><div><span class="eyebrow">INI-INSTÄLLNING</span><h2></h2><small></small></div></div><div class="inspector-actions"><button id="delete-selected" class="secondary-button danger-button" type="button">Ta bort inställning</button></div></section><section class="inspector-section"><div class="eyebrow">KONFIGURERAT</div><div class="inspector-grid"></div></section>`;
    $(".inspector-title h2", content).textContent = title;
    $(".inspector-title small", content).textContent = subtitle;
    $("#delete-selected", content).addEventListener("click", () => deleteSelection("setting", selection.id));
  }
  const grid = $(".inspector-grid", content);
  for (const [label, value] of Object.entries(summary)) {
    const card = document.createElement("div");
    card.className = "inspector-kv";
    card.innerHTML = "<small></small><strong></strong>";
    $("small", card).textContent = label;
    $("strong", card).textContent = value;
    grid.append(card);
  }
  $("#inspector-empty").hidden = true;
  content.hidden = false;
}

async function validateCandidate(document, viewLayout = state.viewLayout) {
  const moduleIds = new Set((isV2(document) ? document.devices : document.modules).map((module) => module.id));
  const positions = Object.fromEntries(Object.entries(viewLayout.positions || {}).filter(([id]) => moduleIds.has(id)));
  // A validated view is not a new layout generation. Carry forward the
  // server-issued revision while pruning positions for deleted modules.
  // Never synthesize a revision for a genuinely unsaved new workspace.
  const validatedLayout = { positions, zoom: viewLayout.zoom || 1 };
  if (Object.prototype.hasOwnProperty.call(viewLayout, "layoutRevision")) {
    validatedLayout.layoutRevision = viewLayout.layoutRevision;
  }
  return api("/api/projects/validate", { method: "POST", body: { project: { document, viewLayout: validatedLayout } } });
}

async function applyModuleEdit() {
  const module = getModule(state.selected?.id);
  if (!module) return;
  try {
    const gates = JSON.parse($("#inspect-module-gates").value);
    const parameters = JSON.parse($("#inspect-module-parameters").value);
    if (!gates || Array.isArray(gates) || typeof gates !== "object" || !parameters || Array.isArray(parameters) || typeof parameters !== "object") throw new Error("Gate-storlekar och parametrar måste vara JSON-objekt.");
    if (isV2()) {
      await applyV2Mutation((candidate) => {
        const binding = candidate.devices.find((item) => item.id === module.id).binding;
        binding.gateSizes = gates;
        binding.parameters = parameters;
        const name = $("#inspect-module-name").value.trim();
        if (name) binding.nedName = name; else delete binding.nedName;
        reconcileInterfaces(candidate, module.id, gates);
      });
    } else {
      const candidate = structuredClone(state.document);
      const edited = candidate.modules.find((item) => item.id === module.id);
      edited.gateSizes = gates;
      edited.parameters = parameters;
      const name = $("#inspect-module-name").value.trim();
      if (name) edited.nedName = name; else delete edited.nedName;
      await commitDocumentCandidate(candidate);
    }
    markDirty();
    renderAll();
    selectItem("module", module.id);
    toast("Enhetskonfiguration uppdaterad.");
  } catch (error) {
    $("#inspector-error").textContent = error.message;
  }
}

async function applyLinkEdit() {
  const link = getLink(state.selected?.id);
  if (!link) return;
  try {
    const channelType = $("#inspect-channel-type").value.trim();
    const channelParameters = JSON.parse($("#inspect-channel-parameters").value);
    if (!channelParameters || Array.isArray(channelParameters) || typeof channelParameters !== "object") throw new Error("Kanalparametrar måste vara ett JSON-objekt.");
    if (Object.keys(channelParameters).length > 0 && !channelType) throw new Error("Ange en kanaltyp när kanalparametrar används.");
    if (isV2()) {
      await applyV2Mutation((candidate) => {
        const binding = candidate.links.find((item) => item.id === link.id).binding;
        if (channelType) binding.channelType = channelType; else delete binding.channelType;
        binding.channelParameters = channelParameters;
      });
    } else {
      const candidate = structuredClone(state.document);
      const edited = candidate.links.find((item) => item.id === link.id);
      if (channelType) edited.channelType = channelType; else delete edited.channelType;
      edited.channelParameters = channelParameters;
      await commitDocumentCandidate(candidate);
    }
    markDirty();
    renderAll();
    selectItem("link", link.id);
    toast("Länkkonfiguration uppdaterad.");
  } catch (error) { $("#inspector-error").textContent = error.message; }
}

function validateCurrentDocument() {
  if (!state.document || ![1, 2].includes(state.document.schemaVersion)) throw new Error("Projektets NetworkDocument är ogiltigt.");
  for (const module of activeNetwork().modules) {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(module.id)) throw new Error(`Ogiltigt enhets-ID ${module.id}.`);
    if (!/^(?:[A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/.test(module.nedType)) throw new Error(`Ogiltig NED-typ ${module.nedType}.`);
  }
}

async function deleteSelection(kind, id) {
  try {
    const candidate = structuredClone(state.document);
    const layout = structuredClone(state.viewLayout);
    if (isV2()) {
      if (kind === "module") {
        const affected = new Set(candidate.interfaces.filter((port) => port.deviceId === id).map((port) => port.id));
        const settings = candidate.inetOverrides.settings;
        if (settings.some((setting) => setting.moduleId === id || JSON.stringify(setting).includes("{{module:" + id + "}}"))) {
          throw new Error("Enheten används av ett INET-override. Ta först bort referensen.");
        }
        candidate.devices = candidate.devices.filter((item) => item.id !== id);
        candidate.interfaces = candidate.interfaces.filter((port) => port.deviceId !== id);
        candidate.links = candidate.links.filter((item) => !affected.has(item.sourceInterfaceId) && !affected.has(item.destinationInterfaceId));
        delete layout.positions[id];
      } else if (kind === "link") {
        candidate.links = candidate.links.filter((item) => item.id !== id);
      } else if (kind === "setting") {
        candidate.inetOverrides.settings.splice(Number(id), 1);
      }
    } else if (kind === "module") {
      const referenced = candidate.settings.some((setting) => setting.moduleId === id || (typeof setting.value?.value === "string" && setting.value.value.includes("{{module:" + id + "}}")));
      if (referenced) throw new Error("Enheten används av en INI-inställning. Ta bort eller ändra den referensen först.");
      candidate.modules = candidate.modules.filter((item) => item.id !== id);
      candidate.links = candidate.links.filter((item) => item.source.moduleId !== id && item.destination.moduleId !== id);
      delete layout.positions[id];
    } else if (kind === "link") {
      candidate.links = candidate.links.filter((item) => item.id !== id);
    } else if (kind === "setting") {
      candidate.settings.splice(Number(id), 1);
    }
    await commitDocumentCandidate(candidate, layout);
    state.selected = null;
    markDirty();
    renderAll();
    toast("Valt objekt borttaget.");
  } catch (error) { toast(error.message, true); }
}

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

async function inspectUpload() {
  const files = [...$("#import-files").files];
  if (!files.length) { $("#import-error").textContent = "Välj minst ett CSV-, XLSX- eller ODS-dokument."; return; }
  try {
    $("#import-error").textContent = "Inspekterar dokument lokalt…";
    state.encodedImportFiles = await Promise.all(files.map(async (file) => ({ fileName: file.name, contentBase64: await fileToBase64(file) })));
    const response = await api("/api/import/inspect", { method: "POST", body: { files: state.encodedImportFiles } });
    state.inspectedFiles = response.files;
    state.pendingImport = null;
    renderImportInspection();
    $("#import-error").textContent = "";
    $("#apply-import").disabled = false;
    $("#apply-import").textContent = "Förhandsgranska import";
  } catch (error) {
    $("#import-error").textContent = error.message;
    $("#apply-import").disabled = true;
  }
}

async function fileToBase64(file) {
  const buffer = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < buffer.length; offset += chunkSize) binary += String.fromCharCode(...buffer.subarray(offset, Math.min(buffer.length, offset + chunkSize)));
  return btoa(binary);
}

function normalizedHeader(value) { return String(value || "").toLowerCase().replace(/[^a-z0-9]/g, ""); }
function suggestedColumn(headers, candidates) {
  const normalized = headers.map(normalizedHeader);
  const index = normalized.findIndex((value) => candidates.includes(value));
  return index < 0 ? "" : String(index);
}

function mappingFields(target) {
  const specs = {
    devices: [["id", ["id", "deviceid", "hostname"]], ["nedType", ["nedtype", "modeltype", "model", "type"]], ["nedName", ["nedname", "name", "hostname"]], ["gateSizes", ["gatesizes", "portsjson"]], ["parameters", ["parameters", "parametersjson"]]],
    links: [["id", ["id", "linkid", "cableid"]], ["sourceModuleId", ["sourcemoduleid", "source", "fromdevice"]], ["sourceGate", ["sourcegate", "fromgate"]], ["sourceIndex", ["sourceindex", "sourceport", "fromport"]], ["destinationModuleId", ["destinationmoduleid", "destination", "todevice"]], ["destinationGate", ["destinationgate", "togate"]], ["destinationIndex", ["destinationindex", "destinationport", "toport"]], ["channelType", ["channeltype", "channel"]], ["channelParameters", ["channelparameters", "channelparametersjson"]]],
    ipv4Addresses: [["id", ["id", "addressid"]], ["interfaceId", ["interfaceid", "portid"]], ["address", ["address", "ipv4", "ipaddress"]], ["prefixLength", ["prefixlength", "prefix", "cidr"]]],
    vlans: [["id", ["id", "vlanobjectid"]], ["vlanId", ["vlanid", "vlan", "vid"]], ["interfaceId", ["interfaceid", "portid"]], ["mode", ["mode", "portmode", "tagging"]]],
    staticRoutes: [["id", ["id", "routeid"]], ["deviceId", ["deviceid", "routerid", "host"]], ["destination", ["destination", "network", "prefix"]], ["nextHop", ["nexthop", "gateway"]], ["outgoingInterfaceId", ["outgoinginterfaceid", "outinterface"]], ["metric", ["metric", "cost"]]],
    ospfInstances: [["id", ["id", "ospfid"]], ["deviceId", ["deviceid", "host", "router"]], ["routerId", ["routerid", "rid"]], ["areaId", ["areaid", "area"]], ["interfaceIds", ["interfaceids", "portsjson"]]],
  };
  return specs[target] || [];
}

function makeColumnSelect(headers, field, candidates) {
  const select = document.createElement("select");
  select.className = "text-input mapping-select";
  select.dataset.field = field;
  const empty = document.createElement("option");
  empty.value = "";
  empty.textContent = "Välj kolumn…";
  select.append(empty);
  headers.forEach((header, index) => {
    const option = document.createElement("option");
    option.value = String(index);
    option.textContent = `${header || `(kolumn ${index + 1})`} · ${index + 1}`;
    select.append(option);
  });
  select.value = suggestedColumn(headers, candidates);
  return select;
}

function renderImportInspection() {
  const preview = $("#import-preview");
  const candidatePreview = $("#import-candidate-preview");
  const mappings = $("#import-mappings");
  preview.replaceChildren();
  candidatePreview.replaceChildren();
  candidatePreview.hidden = true;
  mappings.replaceChildren();
  preview.hidden = false;
  for (const report of state.inspectedFiles) {
    const card = document.createElement("section");
    card.className = "mapping-card";
    const fileHeader = document.createElement("header");
    fileHeader.innerHTML = "<span></span><code></code>";
    $("span", fileHeader).textContent = `${report.fileName} · ${report.sizeBytes} byte`;
    $("code", fileHeader).textContent = report.sha256;
    card.append(fileHeader);
    for (const table of report.tables) {
      const section = document.createElement("div");
      section.className = "preview-table-section";
      const heading = document.createElement("div");
      heading.className = "preview-heading";
      heading.textContent = `${table.name} · ${table.rows.length} datarader · ${table.headers.length} kolumner`;
      section.append(heading);
      const tableElement = document.createElement("table");
      tableElement.className = "preview-table";
      const thead = document.createElement("thead");
      const headerRow = document.createElement("tr");
      for (const header of table.headers) { const cell = document.createElement("th"); cell.textContent = header || "(tom rubrik)"; headerRow.append(cell); }
      thead.append(headerRow);
      tableElement.append(thead);
      const tbody = document.createElement("tbody");
      for (const row of table.rows.slice(0, 4)) {
        const tr = document.createElement("tr");
        row.values.forEach((value, index) => { const td = document.createElement("td"); td.textContent = row.formulas?.[index] !== undefined ? "FORMULA · EJ KÖRD" : value ?? ""; td.title = row.cells[index] || ""; tr.append(td); });
        tbody.append(tr);
      }
      tableElement.append(tbody);
      section.append(tableElement);
      card.append(section);

      const targetSelect = document.createElement("select");
      targetSelect.className = "text-input import-target";
      targetSelect.innerHTML = `<option value="ignore">Ignorera tabell</option><option value="devices">Mappa till Devices</option><option value="links">Mappa till Links</option>`;
      if (isV2()) for (const [value, label] of Object.entries({ ipv4Addresses: "IPv4-adresser", vlans: "VLAN-medlemskap", staticRoutes: "Statiska routes", ospfInstances: "OSPF-instans" })) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = "Mappa till " + label;
        targetSelect.append(option);
      }
      const tableNormalized = normalizedHeader(table.name);
      targetSelect.value = tableNormalized.includes("device") || tableNormalized.includes("node") ? "devices" : tableNormalized.includes("link") || tableNormalized.includes("cable") ? "links" : isV2() && (tableNormalized.includes("vlan")) ? "vlans" : isV2() && (tableNormalized.includes("ipv4") || tableNormalized.includes("address")) ? "ipv4Addresses" : isV2() && (tableNormalized.includes("route")) ? "staticRoutes" : isV2() && tableNormalized.includes("ospf") ? "ospfInstances" : "ignore";
      const mapping = document.createElement("section");
      mapping.className = "mapping-card mapping-row";
      mapping.dataset.fileName = report.fileName;
      mapping.dataset.tableIndex = String(report.tables.indexOf(table));
      const mapHeader = document.createElement("header");
      const left = document.createElement("span"); left.textContent = `${report.fileName} · ${table.name}`;
      const right = document.createElement("div"); right.append(targetSelect);
      mapHeader.append(left, right);
      mapping.append(mapHeader);
      const grid = document.createElement("div"); grid.className = "mapping-grid";
      function populateMap() {
        grid.replaceChildren();
        if (targetSelect.value === "ignore") return;
        for (const [field, candidates] of mappingFields(targetSelect.value)) {
          const label = document.createElement("label");
          label.textContent = field;
          label.append(makeColumnSelect(table.headers, field, candidates));
          grid.append(label);
        }
      }
      targetSelect.addEventListener("change", populateMap);
      populateMap();
      mapping.append(grid);
      mappings.append(mapping);
    }
  }
  $("#import-hash-note").textContent = "SHA-256 för varje fil sparas i importkvitto. Källblad, rad och cell följer importerade objekt.";
}

function currentMappings() {
  const mappings = [];
  for (const row of $$(".mapping-row", $("#import-mappings"))) {
    const target = $(".import-target", row).value;
    if (target === "ignore") continue;
    const columns = {};
    for (const select of $$(".mapping-select", row)) if (select.value !== "") columns[select.dataset.field] = Number(select.value);
    mappings.push({ fileName: row.dataset.fileName, tableIndex: Number(row.dataset.tableIndex), target, columns });
  }
  return mappings;
}

async function previewOrApplyImport() {
  if (state.pendingImport) {
    if (JSON.stringify(state.document) !== state.pendingImport.baseDocumentFingerprint) {
      clearImportCandidate();
      $("#import-error").textContent = "Projektet ändrades efter förhandsvisningen. Granska importen igen mot den aktuella versionen.";
      return;
    }
    state.document = state.pendingImport.document;
    state.engineReadiness = { compilable: state.pendingImport.engineCompilable, blocker: state.pendingImport.engineBlocker };
    state.selected = null;
    markDirty("Import tillämpad · ej sparad");
    renderAll();
    const added = state.pendingImport.added;
    state.pendingImport = null;
    closeDialog("import-dialog");
    toast("Importerade " + Object.values(added).reduce((sum, amount) => sum + amount, 0) + " explicita poster atomiskt.");
    return;
  }
  const mappings = currentMappings();
  if (!mappings.length) { $("#import-error").textContent = "Välj minst en tabell och mappa den till Devices eller Links."; return; }
  try {
    $("#import-error").textContent = "Validerar hela importkandidaten…";
    const source = state.document, epoch = state.workspaceEpoch, fingerprint = JSON.stringify(source);
    const result = await api("/api/import/apply", { method: "POST", body: { document: source, files: state.encodedImportFiles, mappings } });
    if (source !== state.document || epoch !== state.workspaceEpoch || fingerprint !== JSON.stringify(state.document)) throw new Error("Arbetsytan ändrades under inspektionen. Förhandsgranska importen igen.");
    state.pendingImport = { ...result, baseDocumentFingerprint: fingerprint };
    const count = Object.values(result.added).reduce((sum, amount) => sum + amount, 0);
    renderImportCandidate(result);
    $("#import-error").textContent = "Granskad kandidat: " + count + " importerade poster. Inget har ändrats ännu. Granska varje rad och alla portreferenser." + (result.engineCompilable === false ? " INET-bindning saknas för en eller flera poster." : "");
    $("#apply-import").textContent = "Tillämpa " + count + " poster";
    for (const select of $$(".mapping-select, .import-target", $("#import-mappings"))) select.disabled = true;
    toast("Importkandidat validerad. Granska objekten och källcellerna innan Apply.");
  } catch (error) { $("#import-error").textContent = error.message; }
}

function renderImportCandidate(result) {
  const preview = $("#import-candidate-preview");
  preview.replaceChildren();
  preview.hidden = false;
  const heading = document.createElement("h3");
  heading.textContent = "Objekt som kommer att läggas till";
  preview.append(heading);
  const note = document.createElement("p");
  note.textContent = isV2(result.document) ? "Typade dokumentfakta och explicita referenser validerades; detta är ingen INET-protokollverifiering. Källceller sparas i importkvittot. Ingen automatisk kabeldragning." : "Nätverksfakta validerades mot INET-inventariet och källcellernas adresser sparas i importkvittot. Koordinater och automatisk kabeldragning importeras inte.";
  preview.append(note);
  const importedNetwork = activeNetwork(result.document);
  const modules = new Map(importedNetwork.modules.map((item) => [item.id, item]));
  const list = document.createElement("ul");
  for (const object of result.receipt.objects) {
    const row = document.createElement("li");
    const source = Object.values(object.sourceCells || {}).join(", ") || `${object.fileName}!rad ${object.sourceRow}`;
    if (object.target === "devices") {
      const module = modules.get(object.objectId);
      row.textContent = `Enhet ${module?.id || object.objectId} · ${module?.nedType || "okänd modell"} · ${object.fileName} · ${source}`;
    } else if (object.target === "links") {
      const link = importedNetwork.links.find((item) => item.id === object.objectId);
      row.textContent = `Länk ${link?.id || object.objectId} · ${link?.source.moduleId}.${link?.source.gate}[${link?.source.index}] ↔ ${link?.destination.moduleId}.${link?.destination.gate}[${link?.destination.index}] · ${object.fileName} · ${source}`;
    } else {
      const target = result.document[object.target]?.find((item) => item.id === object.objectId);
      row.textContent = object.target + " · " + object.objectId + " · " + (target ? JSON.stringify(target).slice(0, 130) : "avtaliderad") + " · " + object.fileName + " · " + source;
    }
    list.append(row);
  }
  if (!list.children.length) {
    const row = document.createElement("li");
    row.textContent = "Inga datarader mappades till objekt.";
    list.append(row);
  }
  preview.append(list);
}

function clearImportCandidate() {
  state.pendingImport = null;
  const candidatePreview = $("#import-candidate-preview");
  candidatePreview.replaceChildren();
  candidatePreview.hidden = true;
  for (const select of $$(".mapping-select, .import-target", $("#import-mappings"))) select.disabled = false;
  $("#apply-import").textContent = "Förhandsgranska import";
}

const MODEL_PAGE_SIZE = 100;
let modelPageOffset = 0;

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
  $("#model-search").addEventListener("input", (event) => { clearTimeout(renderModelResults.timer); renderModelResults.timer = setTimeout(() => renderModelResults(event.target.value.trim(), 0), 180); });
  $("#model-kind-filter").addEventListener("change", () => renderModelResults($("#model-search").value.trim(), 0));
  $("#model-context-filter").addEventListener("change", () => renderModelResults($("#model-search").value.trim(), 0));
  $("#model-prev").addEventListener("click", () => renderModelResults(
    $("#model-search").value.trim(), Math.max(0, modelPageOffset - MODEL_PAGE_SIZE)));
  $("#model-next").addEventListener("click", () => renderModelResults(
    $("#model-search").value.trim(), modelPageOffset + MODEL_PAGE_SIZE));
  $("#models-dialog").addEventListener("close", () => {
    $("#model-search").value = "";
    $("#model-kind-filter").value = "";
    $("#model-context-filter").value = "";
    modelPageOffset = 0;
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
