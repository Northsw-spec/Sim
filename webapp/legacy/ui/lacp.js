import {nativeControl, portLab} from "./native-control.js";
import {connections} from "./lldp.js";

// One system per node. Equal-speed, full-duplex links and short timeout only.
function actor(endpoint, active) {
  return {endpoint, active, key:1, partner:null, expires:0, sync:false};
}

function reset(link) {
  for (const side of link.sides) {
    side.partner = null;
    side.sync = false;
    side.expires = 0;
  }
}

function identity(side) {
  return {system:side.endpoint.node.id, port:side.endpoint.port.id, key:side.key};
}

function matches(a,b) {
  return a && a.system === b.system && a.port === b.port && a.key === b.key;
}

function advance(link, now) {
  if (!link.up) return;
  const sides = link.sides;
  for (const side of sides) {
    if (side.expires <= now) {
      side.partner = null;
      side.sync = false;
    }
  }
  if (link.loss || !sides.some(side => side.active)) return;
  // Snapshot both directions before delivery. A passive peer only replies
  // after hearing an active actor. Verify the reflected partner information.
  const packets = sides.map(side => side.active || side.partner
    ? {actor:identity(side), partner:side.partner} : null);
  sides.forEach((side, i) => {
    const packet = packets[1-i];
    if (!packet) return;
    side.partner = packet.actor;
    side.expires = now + 3;
    side.sync = Boolean(matches(packet.partner, identity(side)));
  });
}

function status(link) {
  if (!link.up) return "Länk nere";
  if (link.sides.every(side => side.sync)) return "Samlar in och distribuerar";
  if (link.loss) return "Inga LACPDU";
  if (!link.sides.some(side => side.active)) return "Passiv på båda sidor";
  return "Förhandlar";
}

export function attachLacp(state, anchor, api) {
  function add(parent, tag, text = "") {
    const item = document.createElement(tag);
    item.textContent = text;
    parent.append(item);
    return item;
  }
  function button(parent, label, handler) {
    const item = add(parent, "button", label);
    item.type = "button";
    item.className = "btn btn-small btn-outline";
    item.onclick = handler;
    return item;
  }
  const dialog = add(document.body, "dialog");
  const open = button(anchor.parentNode, "LACP", start);
  anchor.after(open);

  function start() {
    dialog.replaceChildren();
    if (!dialog.open) dialog.showModal();
    button(dialog, "Stäng", () => dialog.close());
    add(dialog, "h2", "LACP · Länkaggregering");
    add(dialog, "p", "Lokal förhandsvisning. Aktiva kablar antas vara Ethernet med samma hastighet och full duplex.");
    add(dialog, "p", "Snabbläge · 1 s mellan meddelanden · 3 s timeout. Ändringar gäller bara här.");
    const links = [];
    // connections emits both directions. Keep a consistent system order
    // even when parallel cables were drawn in opposite directions.
    for (const [a,b] of connections(state.view)) {
      if (a.node.id >= b.node.id) continue;
      links.push({sides:[actor(a,true),actor(b,false)], up:true, loss:false});
    }
    if (!links.length) {
      add(dialog, "p", "Anslut två noder med en eller flera aktiva Ethernetkablar och öppna igen.");
      return;
    }
    let now = 0;
    const clock = add(dialog, "p");
    const tools = add(dialog, "div");
    for (const seconds of [1,3,10]) button(tools, "+" + seconds + " s", () => {
      for (let i=0; i<seconds; i++) {
        now++;
        for (const link of links) advance(link,now);
      }
      render();
    });
    button(tools, "Börja om", start);
    add(dialog, "p", "Stega 3 s för att förhandla. Samma lokala nyckel på parallella portar krävs i respektive nod. Nycklarna får skilja sig mellan noderna.");
    const table = add(dialog, "table");
    const header = table.createTHead().insertRow();
    for (const title of ["System A", "System B", "Fel", "Tillstånd", "Grupp"])
      add(header, "th", title);
    const body = table.createTBody();
    const summary = add(dialog, "p");
    for (const link of links) {
      const row = body.insertRow();
      for (const side of link.sides) {
        const cell = row.insertCell();
        const {node,port} = side.endpoint;
        add(cell, "div", node.label + " / " + port.name);
        const mode = add(add(cell,"label","Läge "), "select");
        for (const name of ["Aktiv","Passiv"]) add(mode,"option",name);
        mode.selectedIndex = side.active ? 0 : 1;
        mode.onchange = () => {
          side.active = mode.selectedIndex === 0;
          reset(link);
          render();
        };
        const key = add(add(cell,"label"," Nyckel "), "input");
        key.type = "number";
        key.min = "1";
        key.max = "65535";
        key.value = "1";
        key.onchange = () => {
          if (key.value && key.validity.valid) {
            side.key = key.valueAsNumber;
            reset(link);
            render();
          } else key.value = String(side.key);
        };
        side.timer = add(cell,"div");
      }
      const faults = row.insertCell();
      const cable = button(faults,"Bryt kabel", () => {
        link.up = !link.up;
        cable.textContent = link.up ? "Bryt kabel" : "Återanslut";
        reset(link);
        render();
      });
      const drop = button(faults,"Blockera LACPDU", () => {
        link.loss = !link.loss;
        drop.textContent = link.loss ? "Tillåt LACPDU" : "Blockera LACPDU";
        render();
      });
      link.stateCell = row.insertCell();
      link.groupCell = row.insertCell();
    }
    function render() {
      clock.textContent = "Tid " + now + " s";
      const groups = new Map();
      for (const link of links) {
        link.stateCell.textContent = status(link);
        link.groupCell.textContent = "–";
        for (const side of link.sides)
          side.timer.textContent = side.partner ? "Partner giltig " + (side.expires-now) + " s" : "Ingen partner";
        if (!link.sides.every(side => side.sync)) continue;
        const id = JSON.stringify(link.sides.map(s => [s.endpoint.node.id,s.key]));
        if (!groups.has(id)) groups.set(id, []);
        groups.get(id).push(link);
      }
      const labels = [];
      for (const members of groups.values()) {
        const name = "LAG " + (labels.length+1);
        for (const member of members) member.groupCell.textContent = name;
        labels.push(name + " · " + members.length + " aktiva länkar");
      }
      summary.textContent = labels.join(" | ") || "Inga synkroniserade länkar";
    }
    nativeControl(dialog,api,2,() => portLab(links.map(link =>
      link.sides.map(side => ({endpoint:side.endpoint,params:{
        activeMode:side.active,actorKey:side.key,failure:!link.up ? 3 : link.loss ? 1 : 0
      }})))));
    render();
  }
}
