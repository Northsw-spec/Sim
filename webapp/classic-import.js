/* Spreadsheet import inspection, explicit mapping, review and atomic apply. */
(() => {
  "use strict";

  function createClassicImport({
    $, $$, state, api, isV2, activeNetwork, markDirty, renderAll, toast, closeDialog,
  }) {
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
        targetSelect.innerHTML = `<option value="">Välj uttryckligen…</option><option value="ignore">Exkludera hela tabellen</option><option value="devices">Mappa till Devices</option><option value="links">Mappa till Links</option>`;
        if (isV2()) for (const [value, label] of Object.entries({ ipv4Addresses: "IPv4-adresser", vlans: "VLAN-medlemskap", staticRoutes: "Statiska routes", ospfInstances: "OSPF-instans" })) {
          const option = document.createElement("option");
          option.value = value;
          option.textContent = "Mappa till " + label;
          targetSelect.append(option);
        }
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
        const exclusions = document.createElement("div");
        exclusions.className = "mapping-column-exclusions";
        function populateMap() {
          grid.replaceChildren();
          exclusions.replaceChildren();
          if (targetSelect.value === "ignore" || !targetSelect.value) return;
          for (const [field, candidates] of mappingFields(targetSelect.value)) {
            const label = document.createElement("label");
            label.textContent = field;
            const select = makeColumnSelect(table.headers, field, candidates);
            select.addEventListener("change", renderColumnExclusions);
            label.append(select);
            grid.append(label);
          }
          renderColumnExclusions();
        }
        function renderColumnExclusions() {
          const previouslyExcluded = new Set(JSON.parse(mapping.dataset.excludedColumns || "[]"));
          const mapped = new Set($$(".mapping-select", mapping)
            .filter(select => select.value !== "").map(select => Number(select.value)));
          for (const column of mapped) previouslyExcluded.delete(column);
          mapping.dataset.excludedColumns = JSON.stringify([...previouslyExcluded]);
          exclusions.replaceChildren();
          table.headers.forEach((header, columnIndex) => {
            const populated = table.rows.filter(row => row.values[columnIndex] !== null
              && row.values[columnIndex] !== ""
              || Object.hasOwn(row.formulas || {}, columnIndex)).length;
            if (mapped.has(columnIndex) || (!header && !populated)) return;
            const label = document.createElement("label");
            const checkbox = document.createElement("input");
            checkbox.type = "checkbox"; checkbox.dataset.exclusion = "column";
            checkbox.dataset.columnIndex = String(columnIndex);
            checkbox.checked = previouslyExcluded.has(columnIndex);
            checkbox.addEventListener("change", () => {
              const next = new Set(JSON.parse(mapping.dataset.excludedColumns || "[]"));
              checkbox.checked ? next.add(columnIndex) : next.delete(columnIndex);
              mapping.dataset.excludedColumns = JSON.stringify([...next]);
            });
            label.append(checkbox, document.createTextNode(
              `Exkludera kolumn ${columnIndex + 1} · ${header || "utan rubrik"} (${populated} celler)`));
            exclusions.append(label);
          });
        }
        targetSelect.addEventListener("change", populateMap);
        populateMap();
        mapping.append(grid);
        mapping.append(exclusions);
        mappings.append(mapping);
      }
    }
    $("#import-hash-note").textContent = "SHA-256 för varje fil sparas i importkvitto. Källblad, rad och cell följer importerade objekt.";
  }

  function currentMappings() {
    const mappings = [];
    for (const row of $$(".mapping-row", $("#import-mappings"))) {
      const target = $(".import-target", row).value;
      if (target === "ignore" || !target) continue;
      const columns = {};
      for (const select of $$(".mapping-select", row)) if (select.value !== "") columns[select.dataset.field] = Number(select.value);
      mappings.push({ fileName: row.dataset.fileName, tableIndex: Number(row.dataset.tableIndex), target, columns });
    }
    return mappings;
  }

  function sourceDecisions() {
    const tableDecisions = [], columnDecisions = [];
    for (const row of $$(".mapping-row", $("#import-mappings"))) {
      const target = $(".import-target", row).value;
      const fileName = row.dataset.fileName, tableIndex = Number(row.dataset.tableIndex);
      if (!target) throw new Error("Välj uttryckligen en måltyp eller exkludera hela källtabellen.");
      if (target === "ignore") {
        tableDecisions.push({fileName, tableIndex, action:"exclude"});
        continue;
      }
      for (const columnIndex of JSON.parse(row.dataset.excludedColumns || "[]")) {
        columnDecisions.push({fileName, tableIndex, columnIndex, action:"exclude"});
      }
    }
    return {tableDecisions, columnDecisions};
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
      const decisions = sourceDecisions();
      $("#import-error").textContent = "Validerar hela importkandidaten…";
      const source = state.document, epoch = state.workspaceEpoch, fingerprint = JSON.stringify(source);
      const result = await api("/api/import/apply", { method: "POST", body: { document: source, files: state.encodedImportFiles, mappings, ...decisions } });
      if (source !== state.document || epoch !== state.workspaceEpoch || fingerprint !== JSON.stringify(state.document)) throw new Error("Arbetsytan ändrades under inspektionen. Förhandsgranska importen igen.");
      state.pendingImport = { ...result, baseDocumentFingerprint: fingerprint };
      const count = Object.values(result.added).reduce((sum, amount) => sum + amount, 0);
      renderImportCandidate(result);
      $("#import-error").textContent = "Granskad kandidat: " + count + " importerade poster, " + (result.receipt.excludedTables || []).length + " exkluderade tabeller och " + (result.receipt.excludedColumns || []).length + " exkluderade kolumner. Inget har ändrats ännu. Granska varje rad och alla portreferenser." + (result.engineCompilable === false ? " INET-bindning saknas för en eller flera poster." : "");
      $("#apply-import").textContent = "Tillämpa " + count + " poster";
      for (const control of $$(".mapping-select, .import-target, [data-exclusion]", $("#import-mappings"))) control.disabled = true;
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
    for (const control of $$(".mapping-select, .import-target, [data-exclusion]", $("#import-mappings"))) control.disabled = false;
    $("#apply-import").textContent = "Förhandsgranska import";
  }
    return Object.freeze({
      inspectUpload, previewOrApplyImport, clearImportCandidate,
      mappingFields, suggestedColumn, currentMappings,
    });
  }

  globalThis.SimClassicImport = Object.freeze({create:createClassicImport});
})();
