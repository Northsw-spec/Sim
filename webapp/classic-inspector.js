/* Classic inspector projection, candidate validation and edit transactions. */
(() => {
  "use strict";

  function createClassicInspector({
    $, state, api, activeNetwork, isV2, knownProfiles, getModule, getLink,
    commitDocumentCandidate, applyV2Mutation, reconcileInterfaces, markDirty,
    renderAll, selectItem, toast,
  }) {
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
    return Object.freeze({
      renderInspector, validateCandidate, applyModuleEdit, applyLinkEdit,
      validateCurrentDocument, deleteSelection,
    });
  }

  globalThis.SimClassicInspector = Object.freeze({create:createClassicInspector});
})();
