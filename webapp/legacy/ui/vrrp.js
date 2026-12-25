import {nativeControl, routerLab} from "./native-control.js";
import {connections} from "./lldp.js";

// IPv4 VRRPv3, one virtual router, non-owner participants.
// One second is 256 ticks so the priority skew is exact.
const second = 256;
const skew = r => second - r.priority;
const timeout = r => 3 * second + skew(r);
const seconds = ticks => (ticks / second).toFixed(3) + " s";
const numeric = ip => ip.split(".").reduce((n,b) => n*256 + Number(b),0);
const format = n => [24,16,8,0].map(bits => (n >>> bits) & 255).join(".");

function groups(view) {
  const segments = new Map();
  for (const [a,b] of connections(view)) {
    if (a.node.kind !== "router" || !a.port.ipv4) continue;
    const direct = b.node.kind === "router";
    if (!direct && b.node.kind !== "switch") continue;
    const [ip, length] = a.port.ipv4.split("/");
    const prefix = Number(length);
    if (!Number.isInteger(prefix) || prefix < 1 || prefix > 29) continue;
    const size = 2 ** (32-prefix);
    const network = Math.floor(numeric(ip)/size)*size;
    if (numeric(ip) <= network || numeric(ip) >= network+size-1) continue;
    const segment = direct ? [a.port.id,b.port.id].sort() : [b.node.id];
    const key = JSON.stringify([segment,network,prefix]);
    if (!segments.has(key)) segments.set(key,{network,prefix,members:[]});
    const group = segments.get(key);
    if (!group.members.some(m => m.id === a.node.id || m.ip === ip))
      group.members.push({id:a.node.id,name:a.node.label,ip});
  }
  return [...segments.values()].filter(g => g.members.length >= 2);
}

function election(members, log) {
  let now = 0;
  let preempt = true;
  const routers = members.map((m,i) => ({...m, priority:i ? 100 : 150}));
  function backup(r) {
    r.role = "Backup";
    r.due = now + timeout(r);
  }
  routers.forEach(backup);
  function advertise(sender, priority) {
    for (const r of routers) {
      if (r === sender || r.role === "Nere") continue;
      if (!priority) {
        if (r.role === "Backup") r.due = now + skew(r);
        continue;
      }
      if (r.role === "Master") {
        if (priority > r.priority ||
            (priority === r.priority && numeric(sender.ip) > numeric(r.ip))) {
          backup(r);
          log(now,r.name + " blir Backup");
        }
      } else if (!preempt || priority >= r.priority) {
        r.due = now + timeout(r);
      }
    }
  }
  function advance(duration) {
    const end = now + duration * second;
    while (true) {
      const next = Math.min(...routers.map(r => r.due));
      if (next > end) break;
      now = next;
      // Resolve simultaneous expirations by highest primary IPv4 address.
      const ready = routers.filter(r => r.due === now)
        .sort((a,b) => numeric(b.ip)-numeric(a.ip));
      for (const r of ready) {
        if (r.due !== now) continue;
        if (r.role !== "Master") {
          r.role = "Master";
          log(now,r.name + " tar över gatewayadressen");
        }
        r.due = now + second;
        advertise(r,r.priority);
      }
    }
    now = end;
  }
  function stop(r, graceful) {
    if (graceful && r.role === "Master") advertise(r,0);
    r.role = "Nere";
    r.due = Infinity;
    log(now,r.name + (graceful ? " stängs av (prioritet 0)" : " tappar strömmen"));
  }
  return {routers,advance,stop,backup,get time(){return now;},
    setPreempt(value){preempt=value;}};
}

export function attachVrrp(state, anchor, api) {
  function add(parent,tag,text="") {
    const el = document.createElement(tag);
    el.textContent = text;
    parent.append(el);
    return el;
  }
  function button(parent,label,handler) {
    const el = add(parent,"button",label);
    el.type = "button";
    el.className = "btn btn-small btn-outline";
    el.onclick = handler;
    return el;
  }
  const dialog = add(document.body,"dialog");
  const open = button(anchor.parentNode,"VRRP",() => {
    dialog.replaceChildren();
    button(dialog,"Stäng",() => dialog.close());
    add(dialog,"h2","VRRPv3 · Redundant IPv4-gateway");
    add(dialog,"p","Lokal förhandsvisning utan ändrad routning. Direktkabel eller gemensam switch antas ge ett LAN utan VLAN-filter.");
    const choices = groups(state.view);
    choices.push({network:numeric("192.0.2.0"),prefix:24,example:true,
      members:[{name:"R1",ip:"192.0.2.2"},{name:"R2",ip:"192.0.2.3"}]});
    const select = add(add(dialog,"label","Segment "), "select");
    for (const g of choices) add(select,"option",
      (g.example ? "Fristående exempel · " : "") + format(g.network) + "/" +
      g.prefix + " · " + g.members.map(m => m.name).join(", "));
    const panel = add(dialog,"section");
    function start() {
      panel.replaceChildren();
      const g = choices[select.selectedIndex];
      let vip = g.network+1;
      const used = new Set(g.members.map(m => numeric(m.ip)));
      while (used.has(vip)) vip++;
      if (vip >= g.network + 2 ** (32-g.prefix)-1) {
        add(panel,"p","Ingen ledig virtuell adress bland routrarna.");
        return;
      }
      add(panel,"p","Övningsadress " + format(vip) + " · VRID 1 · 224.0.0.18 · IP 112 · Intervall 1 s");
      add(panel,"p","Stega 4 s för första valet. Bryt strömmen till Master och följ reservens timer. Jämför med planerat stopp.");
      const preempt = add(add(panel,"label","Återta rollen vid högre prioritet "), "input");
      preempt.type = "checkbox";
      preempt.checked = true;
      const clock = add(panel,"p");
      const tools = add(panel,"div");
      const table = add(panel,"table");
      const header = table.createTHead().insertRow();
      for (const label of ["Router","Prioritet","Roll","Nästa utskick / timeout","Åtgärd"])
        add(header,"th",label);
      const body = table.createTBody();
      const events = add(panel,"pre");
      const history = [];
      const sim = election(g.members,(time,msg) => {
        history.unshift(seconds(time) + " · " + msg);
        history.length = Math.min(10,history.length);
        events.textContent = history.join("\n");
      });
      preempt.onchange = () => sim.setPreempt(preempt.checked);
      const rows = sim.routers.map(r => {
        const row = body.insertRow();
        row.insertCell().textContent = r.name + " · " + r.ip;
        const priority = add(row.insertCell(),"input");
        priority.type = "number";
        priority.min = "1";
        priority.max = "254";
        priority.value = String(r.priority);
        priority.onchange = () => {
          if (priority.value && priority.validity.valid) {
            r.priority = priority.valueAsNumber;
            if (r.role === "Backup") sim.backup(r);
            render();
          } else priority.value = String(r.priority);
        };
        const role = row.insertCell(), timer = row.insertCell(), actions = row.insertCell();
        return () => {
          role.textContent = r.role;
          timer.textContent = r.role === "Nere" ? "–" : seconds(r.due-sim.time);
          actions.replaceChildren();
          if (r.role === "Nere") button(actions,"Starta",() => {sim.backup(r);render();});
          else {
            button(actions,"Bryt ström",() => {sim.stop(r,false);render();});
            if (r.role === "Master")
              button(actions,"Planerat stopp",() => {sim.stop(r,true);render();});
          }
        };
      });
      function render() {
        const master = sim.routers.find(r => r.role === "Master");
        clock.textContent = seconds(sim.time) + " · " + (master ? "Master " + master.name : "Ingen aktiv gateway");
        rows.forEach(update => update());
      }
      for (const step of [0.25,1,4,10])
        button(tools,"+" + step + " s",() => {sim.advance(step);render();});
      button(tools,"Återställ",start);
      nativeControl(panel,api,3,() => routerLab(sim.routers,vip,preempt.checked,numeric));
      render();
    }
    select.onchange = start;
    start();
    dialog.showModal();
  });
  anchor.after(open);
}
