/* Pure v1/v2 presentation helpers for the classic editor. */
(() => {
  "use strict";

  function nextFreeId(prefix, items) {
    const ids = new Set(items.map((item) => item.id));
    let index = 1;
    while (ids.has(`${prefix}-${index}`)) index++;
    return `${prefix}-${index}`;
  }

  function isV2(documentValue) {
    return documentValue?.schemaVersion === 2;
  }

  // This is a read-only v1-compatible view. NetworkDocument v2 remains
  // authoritative, and every editor mutation targets that source directly.
  function activeNetwork(documentValue) {
    if (!isV2(documentValue)) return documentValue;
    const byInterface = new Map(documentValue.interfaces.map((port) => [port.id, port]));
    const endpoint = (id) => {
      const port = byInterface.get(id);
      if (!port) throw new Error("Nätverksdokumentet innehåller en okänd interface-referens.");
      return {moduleId:port.deviceId, gate:port.binding.gate, index:port.binding.index};
    };
    return {
      modules:documentValue.devices.map((device) => ({id:device.id, ...device.binding})),
      links:documentValue.links.map((link) => ({
        id:link.id, source:endpoint(link.sourceInterfaceId),
        destination:endpoint(link.destinationInterfaceId), ...link.binding,
      })),
      settings:documentValue.inetOverrides.settings,
    };
  }

  function moduleWithoutId(module) {
    const {id, ...binding} = module;
    return binding;
  }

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
      const occupied = candidate.links.some((link) =>
        link.sourceInterfaceId === port.id || link.destinationInterfaceId === port.id);
      const typed = candidate.ipv4Addresses.some((item) => item.interfaceId === port.id) ||
        candidate.vlans.some((vlan) => vlan.memberships.some((member) => member.interfaceId === port.id)) ||
        candidate.staticRoutes.some((route) => route.outgoingInterfaceId === port.id) ||
        candidate.ospfInstances.some((instance) => instance.interfaceIds.includes(port.id)) ||
        candidate.faults.some((fault) => fault.target.entity === "interface" && fault.target.id === port.id);
      if (occupied || typed) throw new Error("Port " + port.id + " används av nätverksfakta. Koppla bort och ta bort referenserna innan gate-storleken ändras.");
    }
    candidate.interfaces = candidate.interfaces.filter((port) =>
      port.deviceId !== deviceId || desired.has(port.binding.gate + ":" + port.binding.index));
    for (const [gate, count] of Object.entries(gateSizes)) {
      for (let index = 0; index < count; index++) {
        if (getV2Interface(candidate, deviceId, gate, index)) continue;
        candidate.interfaces.push({
          id:nextFreeId("if", candidate.interfaces), deviceId,
          kind:gate === "ethg" ? "ethernet" : "other",
          adminState:"up", binding:{gate, index},
        });
      }
    }
  }

  globalThis.SimClassicDocument = Object.freeze({
    nextFreeId, isV2, activeNetwork, moduleWithoutId,
    getV2Interface, reconcileInterfaces,
  });
})();
