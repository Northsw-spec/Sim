"use strict";

/* Native typed NetworkDocument v2 editor. Does not infer engine behavior from
 * a semantic declaration. All mutations are validated server-side before
 * updating the authoritative document and never edit the v1 view projection.
 */

const TYPED_COLLECTIONS = Object.freeze({
  ipv4Addresses: "IPv4",
  vlans: "VLAN",
  staticRoutes: "Statisk route",
  ospfInstances: "OSPF-instans",
  services: "Nätverkstjänst",
  traffic: "Trafik",
  faults: "Fel/incident",
});
let typedEditing = null;

function typedOptions(items, label) { return items.map((item) => [item.id, label(item)]); }
function typedPortOptions(data) {
  return typedOptions(data.interfaces, (port) =>
    port.deviceId + " · " + port.binding.gate + "[" + port.binding.index + "] · " + port.id);
}
function typedDeviceOptions(data) {
  return typedOptions(data.devices, (device) => device.binding.nedName || device.id);
}

function typedSelectOptions(kind, data, record) {
  const values = {
    devices: typedDeviceOptions(data),
    ports: typedPortOptions(data),
    vlans: typedOptions(data.vlans, (item) => "VLAN " + item.vlanId + " · " + item.id),
    ospf: typedOptions(data.ospfInstances, (item) => item.deviceId + " · area " + item.areaId),
    targets: [],
  };
  if (kind === "faults") {
    const fault = record?.kind || "interface-down";
    const entity = typedFaultTargetEntity(fault);
    const list = entity === "device" ? data.devices : entity === "link" ? data.links : data.interfaces;
    values.targets = typedOptions(list, (item) => item.id);
  }
  return values;
}

function typedFaultTargetEntity(faultKind) {
  if (faultKind === "link-down") return "link";
  if (faultKind === "ospf-area-mismatch" || faultKind === "route-missing") return "device";
  return "interface";
}

function typedDescriptors(kind, data, record = null) {
  const options = typedSelectOptions(kind, data, record);
  const input = (name, label, type = "text", value = "") =>
    ({ name, label, type, value });
  const choice = (name, label, items, value = null) =>
    ({ name, label, type: "select", options: items, value });
  const device = (name = "deviceId", label = "Enhet") => choice(name, label, options.devices);
  const port = (name = "interfaceId", label = "Interface") => choice(name, label, options.ports);
  switch (kind) {
    case "ipv4Addresses":
      return [port(), input("address", "IPv4-adress", "text", "192.0.2.10"),
              input("prefixLength", "CIDR-prefix (0–32)", "number", 24)];
    case "vlans":
      return [input("vlanId", "VLAN ID (1–4094)", "number", 10), port(),
              choice("mode", "Portläge", [["access", "Access"], ["trunk", "Trunk"]])];
    case "vlanMembership":
      return [choice("vlan", "Befintligt VLAN", options.vlans), port(),
              choice("mode", "Portläge", [["access", "Access"], ["trunk", "Trunk"]])];
    case "staticRoutes":
      return [device(), input("destination", "Destination (CIDR)", "text", "198.51.100.0/24"),
              input("nextHop", "Nästa hopp", "text", "192.0.2.1"),
              choice("outgoingInterfaceId", "Utgående interface (valfritt)", [["", "Auto (ej angivet)"], ...options.ports]),
              input("metric", "Metric (valfritt)", "number", "")];
    case "ospfInstances":
      return [device(), input("routerId", "Router-ID", "text", "1.1.1.1"),
              input("areaId", "OSPF area-ID", "text", "0.0.0.0"),
              port()];
    case "ospfInterface":
      return [choice("instanceId", "OSPF-instans", options.ospf), port()];
    case "services":
      return [device(), choice("kind", "Tjänsttyp", [
        ["dhcp-server", "DHCP-server"], ["dhcp-client", "DHCP-klient"],
        ["dns-server", "DNS-server"], ["ntp-server", "NTP-server"]]),
        input("configuration", "Tjänstkonfiguration (JSON-objekt)", "textarea", "{}")];
    case "traffic":
      return [device("sourceDeviceId", "Källenhet"), device("destinationDeviceId", "Målenhet"),
              choice("kind", "Trafiktyp", [["icmp", "ICMP"], ["tcp", "TCP"], ["udp", "UDP"]]),
              input("parameters", "Trafikparametrar (JSON-objekt)", "textarea", "{}")];
    case "faults":
      return [choice("kind", "Feltyp", [
        ["interface-down", "Interface-down"], ["link-down", "Länk-down"],
        ["wrong-ipv4", "Fel IPv4"], ["wrong-vlan", "Fel VLAN"],
        ["ospf-area-mismatch", "OSPF area-mismatch"], ["route-missing", "Saknad route"]], record?.kind || "interface-down"),
        choice("targetId", "Felobjekt", options.targets),
        input("parameters", "Felparametrar (JSON-objekt)", "textarea", "{}")];
    case "interfaceAdmin":
      return [port(), choice("adminState", "Administrativt läge", [["up", "Up"], ["down", "Down"]])];
    default:
      throw new Error("Okänt typat konfigurationsfält.");
  }
}

function typedValueFor(record, descriptor) {
  if (!record) return descriptor.value;
  if (descriptor.name === "interfaceId" && record.interfaceIds) return record.interfaceIds[0] || "";
  if (descriptor.name === "interfaceId" && record.memberships) return record.memberships[0]?.interfaceId || "";
  if (descriptor.name === "mode" && record.memberships) return record.memberships[0]?.mode || "access";
  if (descriptor.name === "targetId") return record.target?.id || "";
  const value = record[descriptor.name];
  if (descriptor.type === "textarea" && value !== undefined) return JSON.stringify(value, null, 2);
  return value ?? descriptor.value;
}

function renderTypedFields() {
  const data = state.document;
  const kind = $("#typed-kind").value;
  const record = typedEditing?.kind === kind ?
    data[kind]?.find((item) => item.id === typedEditing.id) : null;
  const area = $("#typed-fields");
  area.replaceChildren();
  for (const descriptor of typedDescriptors(kind, data, record)) {
    const label = document.createElement("label");
    label.className = "field-label";
    label.textContent = descriptor.label;
    label.setAttribute("for", "typed-field-" + descriptor.name);
    const field = descriptor.type === "select" ? document.createElement("select") :
      descriptor.type === "textarea" ? document.createElement("textarea") : document.createElement("input");
    field.id = "typed-field-" + descriptor.name;
    field.className = "text-input" + (descriptor.type === "textarea" ? " code-input" : "");
    if (descriptor.type === "select") {
      for (const [value, display] of descriptor.options) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = display;
        field.append(option);
      }
    } else if (descriptor.type !== "textarea") {
      field.type = descriptor.type;
      if (descriptor.type === "number") field.step = "1";
    } else {
      field.rows = 3;
    }
    const value = typedValueFor(record, descriptor);
    if (value !== undefined && value !== null) field.value = String(value);
    label.append(field);
    area.append(label);
  }
  if (kind === "faults") {
    const faultKind = $("#typed-field-kind");
    faultKind.addEventListener("change", () => {
      const current = faultKind.value;
      const entity = typedFaultTargetEntity(current);
      const list = entity === "device" ? data.devices : entity === "link" ? data.links : data.interfaces;
      const select = $("#typed-field-targetId");
      select.replaceChildren();
      for (const item of list) {
        const option = document.createElement("option");
        option.value = item.id;
        option.textContent = item.id;
        select.append(option);
      }
    });
  }
  $("#typed-add-fact").textContent = typedEditing && typedEditing.kind === kind ?
    "Spara ändrat nätverksfaktum" : "Lägg till validerat nätverksfaktum";
}

function typedRead(name) { return $("#typed-field-" + name)?.value ?? ""; }
function typedJson(name) {
  const value = JSON.parse(typedRead(name));
  if (!value || Array.isArray(value) || typeof value !== "object") {
    throw new Error("Fältet " + name + " måste innehålla ett JSON-objekt.");
  }
  return value;
}
function typedInt(name, required = true) {
  const raw = typedRead(name).trim();
  if (!raw && !required) return null;
  if (!/^[0-9]+$/.test(raw)) throw new Error(name + " måste vara ett heltal.");
  return Number(raw);
}

function typedMakeRecord(kind, data, previous) {
  const id = previous?.id || nextFreeId(
    { ipv4Addresses: "ip", vlans: "vlan", staticRoutes: "route",
      ospfInstances: "ospf", services: "svc", traffic: "flow", faults: "fault" }[kind], data[kind]);
  switch (kind) {
    case "ipv4Addresses":
      return { id, interfaceId: typedRead("interfaceId"), address: typedRead("address").trim(),
               prefixLength: typedInt("prefixLength") };
    case "vlans": {
      const oldMembers = previous?.memberships?.slice(1) || [];
      return { id, vlanId: typedInt("vlanId"), memberships: [
        { interfaceId: typedRead("interfaceId"), mode: typedRead("mode") }, ...oldMembers] };
    }
    case "staticRoutes": {
      const result = { id, deviceId: typedRead("deviceId"),
                       destination: typedRead("destination").trim(), nextHop: typedRead("nextHop").trim() };
      if (typedRead("outgoingInterfaceId")) result.outgoingInterfaceId = typedRead("outgoingInterfaceId");
      if (typedRead("metric").trim()) result.metric = typedInt("metric", false);
      return result;
    }
    case "ospfInstances": {
      const other = previous?.interfaceIds?.filter((item) => item !== typedRead("interfaceId")) || [];
      return { id, deviceId: typedRead("deviceId"),
               routerId: typedRead("routerId").trim(), areaId: typedRead("areaId").trim(),
               interfaceIds: [typedRead("interfaceId"), ...other] };
    }
    case "services":
      return { id, kind: typedRead("kind"), deviceId: typedRead("deviceId"),
               configuration: typedJson("configuration") };
    case "traffic":
      return { id, kind: typedRead("kind"),
               sourceDeviceId: typedRead("sourceDeviceId"),
               destinationDeviceId: typedRead("destinationDeviceId"),
               parameters: typedJson("parameters") };
    case "faults":
      return { id, kind: typedRead("kind"),
               target: { entity: typedFaultTargetEntity(typedRead("kind")), id: typedRead("targetId") },
               parameters: typedJson("parameters") };
    default:
      throw new Error("Okänt typat objekt.");
  }
}

async function commitTypedFact() {
  const kind = $("#typed-kind").value;
  const source = state.document;
  try {
    if (!isV2()) throw new Error("Det här projektet är inte migrerat till v2.");
    if (!source.devices.length) throw new Error("Lägg till minst en nätverksenhet innan du konfigurerar nätverksfakta.");
    if (kind === "vlanMembership") {
      const vlanId = typedRead("vlan"), interfaceId = typedRead("interfaceId"), mode = typedRead("mode");
      await applyV2Mutation((candidate) => {
        const vlan = candidate.vlans.find((item) => item.id === vlanId);
        if (!vlan) throw new Error("VLAN måste skapas först.");
        if (vlan.memberships.some((member) => member.interfaceId === interfaceId))
          throw new Error("Interfacet är redan medlem i VLAN:et.");
        vlan.memberships.push({ interfaceId, mode });
      }, "Portmedlemskap tillagt och validerat.");
    } else if (kind === "ospfInterface") {
      const instanceId = typedRead("instanceId"), port = typedRead("interfaceId");
      await applyV2Mutation((candidate) => {
        const instance = candidate.ospfInstances.find((item) => item.id === instanceId);
        if (!instance) throw new Error("OSPF-instansen måste skapas först.");
        if (!instance.interfaceIds.includes(port)) instance.interfaceIds.push(port);
      }, "OSPF-interface tillagt.");
    } else if (kind === "interfaceAdmin") {
      const port = typedRead("interfaceId"), adminState = typedRead("adminState");
      await applyV2Mutation((candidate) => {
        const entry = candidate.interfaces.find((item) => item.id === port);
        if (!entry) throw new Error("Okänt interface.");
        entry.adminState = adminState;
      }, "Interface-läge sparat; down kräver separat verifierad INET-bindning.");
    } else {
      const editingId = typedEditing?.kind === kind ? typedEditing.id : null;
      const current = editingId ? source[kind].find((item) => item.id === editingId) : null;
      const newRecord = typedMakeRecord(kind, source, current);
      await applyV2Mutation((candidate) => {
        const index = candidate[kind].findIndex((item) => item.id === newRecord.id);
        if (index >= 0) candidate[kind][index] = newRecord;
        else candidate[kind].push(newRecord);
      }, "Nätverksfaktum validerat och sparat i arbetsytan.");
    }
    typedEditing = null;
    $("#typed-error").textContent = "";
    renderTypedEditor();
  } catch (error) {
    $("#typed-error").textContent = error.message;
  }
}

function typedDescribe(kind, item) {
  switch (kind) {
    case "ipv4Addresses": return item.address + "/" + item.prefixLength + " · interface " + item.interfaceId;
    case "vlans": return "VLAN " + item.vlanId + " · " + item.memberships.length + " medlemskap";
    case "staticRoutes": return item.deviceId + " · " + item.destination + " via " + item.nextHop;
    case "ospfInstances": return item.deviceId + " · RID " + item.routerId + " · area " + item.areaId;
    case "services": return item.kind + " · " + item.deviceId;
    case "traffic": return item.kind + " · " + item.sourceDeviceId + " → " + item.destinationDeviceId;
    case "faults": return item.kind + " · " + item.target.entity + ": " + item.target.id;
    default: return item.id;
  }
}

function typedEntry(label, description, onEdit, onRemove) {
  const row = document.createElement("div");
  row.className = "typed-record";
  const summary = document.createElement("div");
  const strong = document.createElement("strong");
  strong.textContent = label;
  const detail = document.createElement("small");
  detail.textContent = description;
  summary.append(strong, detail);
  const actions = document.createElement("div");
  actions.className = "record-buttons";
  if (onEdit) {
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "secondary-button";
    edit.textContent = "Redigera";
    edit.addEventListener("click", onEdit);
    actions.append(edit);
  }
  if (onRemove) {
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary-button danger-button";
    remove.textContent = "Ta bort";
    remove.addEventListener("click", onRemove);
    actions.append(remove);
  }
  row.append(summary, actions);
  return row;
}

async function deleteTypedFact(kind, id) {
  if (!window.confirm("Ta bort nätverksfaktum " + id + "? Referenser granskas före borttagning.")) return;
  try {
    await applyV2Mutation((candidate) => {
      candidate[kind] = candidate[kind].filter((item) => item.id !== id);
    }, "Typat nätverksfaktum borttaget.");
    typedEditing = null;
    renderTypedEditor();
  } catch (error) { $("#typed-error").textContent = error.message; }
}

async function deleteTypedOverride(index) {
  if (!window.confirm("Ta bort äldre rå INET-inställning #" + (index + 1) + "? Den kan påverka existerande topologi och protokollbeteende.")) return;
  try {
    await applyV2Mutation((candidate) => {
      candidate.inetOverrides.settings.splice(index, 1);
    }, "Rå INET-inställning borttagen genom uttryckligt val.");
    renderTypedEditor();
  } catch (error) { $("#typed-error").textContent = error.message; }
}

function renderTypedEditor() {
  if (!isV2()) return;
  const data = state.document;
  const readiness = state.engineReadiness;
  $("#typed-binding-status").textContent = readiness?.compilable === false ?
    "DOKUMENT-ONLY · ej kompilerbar: " + (readiness.blocker?.message || "Verifierad INET-bindning saknas") :
    readiness?.compilable === true ?
      "Schema kan kompileras till INET-input. Verklig motorverifiering återstår." :
      "Schemavaliderat dokument. INET-kompatibilitet för aktuell version är ännu inte kontrollerad.";
  renderTypedFields();
  const list = $("#typed-entries");
  list.replaceChildren();
  let total = 0;
  for (const [kind, title] of Object.entries(TYPED_COLLECTIONS)) {
    for (const item of data[kind]) {
      total++;
      const edit = () => {
        typedEditing = { kind, id: item.id };
        $("#typed-kind").value = kind;
        $("#typed-error").textContent = "";
        renderTypedFields();
      };
      list.append(typedEntry(title + " · " + item.id, typedDescribe(kind, item),
        edit, () => deleteTypedFact(kind, item.id)));
    }
  }
  $("#typed-fact-count").textContent = String(total);
  if (!total) list.append(makeEmpty("Inga typade nätverksfakta ännu."));
  const overrides = $("#typed-overrides");
  overrides.replaceChildren();
  $("#typed-override-count").textContent = String(data.inetOverrides.settings.length);
  for (const [index, setting] of data.inetOverrides.settings.entries()) {
    const title = setting.scope + " · " + setting.path;
    overrides.append(typedEntry(title, JSON.stringify(setting).slice(0, 180), null,
      () => deleteTypedOverride(index)));
  }
  if (!data.inetOverrides.settings.length) overrides.append(makeEmpty("Inga äldre råa overrides."));
}

function openTypedEditor() {
  if (!isV2()) return toast("Migrera först till NetworkDocument v2.", true);
  typedEditing = null;
  $("#typed-kind").value = "ipv4Addresses";
  $("#typed-error").textContent = "";
  renderTypedEditor();
  openDialog("typed-dialog");
}

$("#typed-editor-open").addEventListener("click", openTypedEditor);
$("#typed-kind").addEventListener("change", () => {
  typedEditing = null;
  $("#typed-error").textContent = "";
  renderTypedFields();
});
$("#typed-add-fact").addEventListener("click", commitTypedFact);
