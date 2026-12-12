/* Classic topology projection and pointer-level canvas updates.
   This module renders explicit document facts; layout coordinates stay in view state. */
(() => {
  "use strict";

  function createClassicCanvas({
    $, state, activeNetwork, isV2, knownProfiles, selectItem,
    openTypedEditor, renderTypedFields, makeEmpty, typeTitle, shortType, twoDigits,
  }) {
    const svgNS = "http://www.w3.org/2000/svg";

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
    return Object.freeze({
      renderInventory, ensurePosition, updateViewBox, updateDraggedDevicePosition,
      renderCanvas, svgPoint, linkGeometry,
    });
  }

  globalThis.SimClassicCanvas = Object.freeze({ create: createClassicCanvas });
})();
