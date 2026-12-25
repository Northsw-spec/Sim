import {nativeControl, portLab} from "./native-control.js";
// Isolated LLDP teaching model. No writes to NetworkDocument or engine evidence.
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {fatal:true});

function tlv(type, bytes) {
  const header = (type << 9) | bytes.length;
  return [header >> 8, header & 255, ...bytes];
}

function identifier(value) {
  const bytes = encoder.encode(value);
  if (!bytes.length || bytes.length > 255)
    throw Error("LLDP kräver identifierare på 1–255 byte.");
  return bytes;
}

// Locally assigned chassis and port IDs. The payload excludes Ethernet headers.
function advertise(endpoint, ttl) {
  const name = encoder.encode(endpoint.node.label);
  return Uint8Array.from([
    ...tlv(1, [7, ...identifier(endpoint.node.id)]),
    ...tlv(2, [7, ...identifier(endpoint.port.id)]),
    ...tlv(3, [ttl >> 8, ttl & 255]),
    ...(name.length <= 255 ? tlv(5, name) : []),
    ...tlv(0, [])
  ]);
}

function receive(payload) {
  const fields = new Map();
  let required = 1;
  for (let i = 0; i + 2 <= payload.length;) {
    const header = payload[i++] * 256 + payload[i++];
    const type = header >> 9, size = header & 511;
    if (i + size > payload.length || (required <= 3 && type !== required)) break;
    if (type === 0) {
      if (size) break;
      const lifetime = fields.get(3);
      return {
        chassis: decoder.decode(fields.get(1).subarray(1)),
        port: decoder.decode(fields.get(2).subarray(1)),
        name: decoder.decode(fields.get(5)),
        ttl: lifetime[0] * 256 + lifetime[1]
      };
    }
    if (type <= 3 && fields.has(type)) break;
    if (type <= 2 && (size < 2 || size > 256 || payload[i] !== 7)) break;
    if (type === 3 && size !== 2) break;
    fields.set(type, payload.subarray(i, i + size));
    if (required <= 3) required++;
    i += size;
  }
  throw Error("Ogiltig LLDPDU.");
}

export function connections(view) {
  const ports = new Map();
  for (const node of view?.nodes || []) {
    if (node.documentationOnly) continue;
    for (const port of node.ports) {
      if (!port.enabled || /wifi|wireless|wlan|802\.11|radio|serial|ppp/i.test(
        [port.mediaKind, port.name].join(" "))) continue;
      ports.set(port.id, {node, port});
    }
  }
  const pairs = [];
  for (const link of view?.links || []) {
    if (!link.enabled || link.documentationOnly) continue;
    const a = ports.get(link.a.port), b = ports.get(link.b.port);
    if (a && b) pairs.push([a,b], [b,a]);
  }
  return pairs;
}

export function attachLldp(state, anchor, api) {
  const open = document.createElement("button");
  open.type = "button";
  open.className = "btn btn-small btn-outline";
  open.textContent = "LLDP";
  anchor.after(open);
  const dialog = document.createElement("dialog");
  document.body.append(dialog);
  open.onclick = () => {
    dialog.replaceChildren();
    function add(tag, text, parent = dialog) {
      const element = document.createElement(tag);
      element.textContent = text;
      parent.append(element);
      return element;
    }
    function action(text, handler, parent) {
      const button = add("button", text, parent);
      button.type = "button";
      button.className = "btn btn-small btn-outline";
      button.onclick = handler;
    }
    action("Stäng", () => dialog.close());
    add("h2", "LLDP · Direktanslutna grannar");
    add("p", "Lokal övning på aktuell topologi. Aktiva kablar med okänt medium antas vara Ethernet. Den lokala klockan är separat från INET.");
    add("p", "01:80:C2:00:00:0E · EtherType 0x88CC · Intervall 30 s · TTL 120 s");
    const pairs = connections(state.view);
    dialog.showModal();
    if (!pairs.length) {
      add("p", "Anslut två aktiva Ethernetportar i topologin och öppna LLDP igen.");
      return;
    }
    const silent = new Set(), neighbors = new Map();
    let now = 0;
    const clock = add("p", "");
    const controls = add("div", "");
    const table = add("table", "");
    const header = table.createTHead().insertRow();
    for (const label of ["Lokal nod / port", "Granne / chassi", "Fjärrport", "TTL", "Fjärrsändare"])
      add("th", label, header);
    const body = table.createTBody();
    const trace = add("pre", "");
    function send(pair, ttl) {
      const bytes = advertise(pair[1], ttl);
      const data = receive(bytes);
      if (data.ttl) neighbors.set(pair, {...data, expires:now + data.ttl, bytes});
      else neighbors.delete(pair);
    }
    function render() {
      clock.textContent = "Tid " + now + " s · " + neighbors.size + " grannposter";
      body.replaceChildren();
      trace.textContent = "";
      for (const pair of pairs) {
        const [local, remote] = pair, entry = neighbors.get(pair);
        const row = body.insertRow();
        row.insertCell().textContent = local.node.label + " / " + local.port.name;
        const identity = row.insertCell();
        if (entry) {
          action((entry.name || entry.chassis) + " / " + entry.chassis, () => {
            trace.textContent = "LLDPDU (hex)\n" + Array.from(entry.bytes,
              byte => byte.toString(16).padStart(2,"0")).join(" ");
          }, identity);
        } else identity.textContent = "Ingen granne";
        row.insertCell().textContent = entry?.port || "–";
        row.insertCell().textContent = entry ? (entry.expires - now) + " s" : "–";
        const buttons = row.insertCell();
        if (silent.has(remote)) {
          action("Starta", () => {
            silent.delete(remote);
            for (const p of pairs) if (p[1] === remote) send(p,120);
            render();
          }, buttons);
        } else {
          action("Pausa", () => { silent.add(remote); render(); }, buttons);
          action("Stoppa (TTL 0)", () => {
            silent.add(remote);
            for (const p of pairs) if (p[1] === remote) send(p,0);
            render();
          }, buttons);
        }
      }
    }
    function tick(seconds) {
      const end = now + seconds;
      do {
        now = Math.min(end, now + 30 - now % 30);
        for (const [pair, entry] of neighbors)
          if (entry.expires <= now) neighbors.delete(pair);
        if (now % 30 === 0)
          for (const pair of pairs) if (!silent.has(pair[1])) send(pair,120);
      } while (now < end);
      render();
    }
    for (const seconds of [1,30,120])
      action("+" + seconds + " s", () => tick(seconds), controls);
    action("Börja om", open.onclick, controls);
    add("p", "Pausa för att se posten åldras. Stoppa skickar TTL 0 direkt. Klicka på grannen för att läsa paketet.");
    nativeControl(dialog,api,1,() => portLab(pairs
      .filter((_,index) => index%2===0)
      .map(pair => pair.map(endpoint => ({endpoint,params:{}})))));
    try { tick(0); }
    catch (error) { controls.replaceChildren(); add("p", error.message); }
  };
}
