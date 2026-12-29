/* Run a separate, explicit NetworkDocument v3 through the normal native worker.
 * Only configuration crosses this boundary. JS lab outcomes are never evidence.
 */
export function controlDocument(protocol, endpoints, cables) {
  const elements = [], relations = [], facts = [], systems = new Map();
  const kind = {1:"network.discovery.lldp",2:"network.aggregation.lacp",
    3:"network.redundancy.vrrp"}[protocol];
  if (!kind) throw Error("Okänt kontrollprotokoll.");
  const bindings = endpoints.map(({system,port,params}, i) => {
    if (!systems.has(system)) systems.set(system,systems.size+1);
    const binding = {
      engine:"inet", nedType:"sim.observers.SimControlPort", nedName:"control"+i,
      gateSizes:{ethg:0}
    };
    const data = {systemId:systems.get(system),portId:i+1,failure:params.failure??0};
    if (protocol===1) Object.assign(data,{chassisId:system,portName:port});
    if (protocol===2) Object.assign(data,{activeMode:params.activeMode,actorKey:params.actorKey});
    if (protocol===3) Object.assign(data,{routerAddress:params.routerAddress,
      virtualAddress:params.virtualAddress,priority:params.priority,preempt:params.preempt});
    elements.push({id:binding.nedName,kind:"network.device",properties:{binding}});
    facts.push({id:"controlFact"+i,kind,kindVersion:1,ownerId:binding.nedName,data,references:[]});
    return binding;
  });
  function gate(index) {
    const node = bindings[index];
    const n = node.gateSizes.ethg++;
    const id = node.nedName+"p"+n;
    elements.push({id,kind:"network.interface",parentId:node.nedName,
      properties:{adminState:"up",mediaKind:"network.ethernet",binding:{gate:"ethg",index:n}}});
    return id;
  }
  for (const [a,b] of cables) relations.push({
    id:"wire"+relations.length,kind:"network.physical-link",
    sourceId:gate(a),targetId:gate(b),properties:{channelType:"inet.node.ethernet.Eth100M"}
  });
  return {schemaVersion:3,id:"nativeControl"+protocol,revision:0,elements,relations,facts,
    simulation:{simTimeLimit:protocol===1 ? "125s" : "12s",seed:1},
    inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
}

export function portLab(links) {
  const endpoints = [], cables = [];
  for (const sides of links) {
    cables.push([endpoints.length,endpoints.length+1]);
    for (const {endpoint:{node,port},params} of sides)
      endpoints.push({system:node.id,port:port.id,label:node.label+" / "+port.name,params});
  }
  return {endpoints,cables};
}

export function routerLab(routers, vip, preempt, numeric) {
  if (routers.length>16) throw Error("Högst 16 routrar per nativt segment.");
  const endpoints = routers.map((r,i) => ({
    system:r.id || "example"+i,port:r.ip,label:r.name+" / "+r.ip,
    params:{routerAddress:r.ip,virtualAddress:[24,16,8,0].map(bits => (vip >>> bits) & 255).join("."),
      priority:r.priority,preempt}
  }));
  const cables = [];
  // A separate copy of each multicast advertisement goes to each peer.
  for (let i=0; i<routers.length; i++)
    for (let j=i+1; j<routers.length; j++) cables.push([i,j]);
  return {endpoints,cables};
}

function report(result, endpoints, protocol) {
  const ports = new Map(Object.entries(result.ports).map(([path,row]) =>
    [path.split(".").pop(),row]));
  if (ports.size!==endpoints.length) throw Error("Antalet motorresultat avviker.");
  const groups = new Map();
  const lines = endpoints.map((endpoint,i) => {
    const row = ports.get("control"+i);
    if (row?.controlProtocol!==protocol) throw Error("Fel protokoll eller saknad motorport.");
    const peer = endpoints[row.controlPeerPort-1];
    let detail;
    if (protocol===1) detail = peer ? "granne "+peer.label : "ingen granne";
    if (protocol===2) {
      detail = "ej synkroniserad";
      if (row.controlCollecting && peer) {
        const key = JSON.stringify([[endpoint.system,endpoint.params.actorKey],
          [peer.system,row.controlPartnerKey]].sort(([a],[b]) => a.localeCompare(b)));
        if (!groups.has(key)) groups.set(key,groups.size+1);
        detail = "LAG "+groups.get(key)+" · partner "+peer.label;
      }
    }
    if (protocol===3) {
      detail = row.controlMaster ? "Master" : endpoint.params.failure ? "Nere" : "Backup";
      if (row.controlElections) detail += " · senast vald "+row.controlLastElection+" s";
    }
    return endpoint.label+" · TX "+row.controlTx+" / RX "+row.controlRx+
      " · timeout "+row.controlTimeouts+" · "+detail;
  });
  return ["Motorresultat · "+result.runId,...lines,"SHA-256 (.sca) "+result.scalarSha256].join("\n");
}

export function nativeControl(parent,api,protocol,configuration) {
  const panel = document.createElement("fieldset");
  parent.append(panel);
  function add(tag,text) {
    const node = document.createElement(tag);
    node.textContent = text;
    panel.append(node);
    return node;
  }
  add("legend","OMNeT++ 6.4 / INET 4.7 · separat körning");
  add("p",protocol===3
    ? "Isolerat LAN med en kopia per mottagare. Prioriteter och återtagande används. Alla startar online."
    : "Isolerade Eth100M-länkar. Körningen börjar vid 0 s, oberoende av den lokala klockan.");
  const options = add("select","");
  options.setAttribute("aria-label","Fel efter sex sekunder");
  for (const name of ["Inget extra fel","Tystnad vid 6 s",...(protocol===2 ? [] :
      [protocol===1 ? "TTL 0 vid 6 s" : "Prioritet 0 vid 6 s"])])
    options.add(new Option(name));
  const target = add("select","");
  target.setAttribute("aria-label","Berörd sändare");
  try {
    for (const endpoint of configuration().endpoints) target.add(new Option(endpoint.label));
  } catch (error) { add("p",error.message); return; }
  const run = add("button","Kör i INET");
  run.type = "button";
  run.className = "btn btn-small btn-outline";
  const output = add("pre","");
  output.setAttribute("aria-live","polite");
  run.onclick = async () => {
    run.disabled = true;
    try {
      const {endpoints,cables} = configuration();
      if (!cables.length || endpoints.length>256) throw Error("Välj 1–128 kablar.");
      if (options.selectedIndex>0 && endpoints[target.selectedIndex].params.failure!==3)
        endpoints[target.selectedIndex].params.failure = options.selectedIndex;
      const model = controlDocument(protocol,endpoints,cables);
      output.textContent = "Skickar till motorn…";
      let job = await api("/api/runs",{document:model});
      const path = "/api/runs/"+job.id;
      while (["QUEUED","PREPARING","RUNNING","VERIFYING"].includes(job.status)) {
        output.textContent = job.id+" · "+job.status;
        await new Promise(resolve => setTimeout(resolve,1200));
        if (!panel.isConnected || !panel.closest("dialog")?.open) return;
        job = await api(path);
      }
      if (!["ENGINE_TESTED","CUSTOM_ASSERTIONS_PASSED"].includes(job.status))
        throw Error(job.id+" · "+job.status+" · "+(job.error || "Inga verifierade mätvärden."));
      const result = await api(path+"/control-ports");
      if (result.runId!==job.id) throw Error("Fel körnings-ID.");
      output.textContent = report(result,endpoints,protocol);
    } catch (error) { output.textContent = "INET · "+error.message; }
    finally { run.disabled = false; }
  };
}
