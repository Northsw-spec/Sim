/* Lossless projection of source network facts into YadiLab's VISUAL schema.
   The source document remains the sole authority. This module never simulates
   forwarding, manufactures IP addresses or changes network relationships. */
const cmp = (a,b) => a < b ? -1 : a > b ? 1 : 0;
const clone = v => structuredClone(v);
const idOf = x => x?.id;

export function projectFromV3(document, viewLayout = {}, name = "Sim") {
  if (!document || document.schemaVersion !== 3 ||
      !Array.isArray(document.elements) || !Array.isArray(document.relations) ||
      !Array.isArray(document.facts)) throw Error("Kan endast visa validerat NetworkDocument v3.");
  const byId = new Map(document.elements.map(e => [e.id,e]));
  if (byId.size !== document.elements.length) throw Error("Duplicerade källresurser.");
  const interfaces = document.elements.filter(e =>
    e.kind === "network.interface" || e.kind === "network.gate");
  const portsByOwner = new Map();
  for (const port of interfaces) {
    if (!portsByOwner.has(port.parentId)) portsByOwner.set(port.parentId,[]);
    portsByOwner.get(port.parentId).push(port);
  }
  const addresses = new Map();
  for (const fact of document.facts) {
    if (fact.kind !== "network.ipv4.address") continue;
    if (!byId.has(fact.ownerId) || !fact.data?.address ||
        !Number.isInteger(fact.data?.prefixLength)) continue;
    if (!addresses.has(fact.ownerId)) addresses.set(fact.ownerId,[]);
    addresses.get(fact.ownerId).push(fact.data.address + "/" + fact.data.prefixLength);
  }
  const visuals = document.elements.filter(e =>
    e.kind === "network.device" || e.kind === "network.module" ||
    (e.kind === "network.group" && (portsByOwner.get(e.id)||[]).length));
  const ownerIds = new Set(visuals.map(x => x.id));
  const zoneSources = document.elements.filter(e => e.kind === "network.group");
  const zones = zoneSources.map(e => ({
    id: e.id, label: e.properties?.label || e.id, sourceKind: e.kind,
  }));
  function zoneOf(e) {
    const seen = new Set();
    let at = e.parentId;
    while (at && !seen.has(at)) {
      seen.add(at);
      if (zoneSources.some(z=>z.id===at)) return at;
      at = byId.get(at)?.parentId;
    }
    return null;
  }
  const sorted = visuals.slice().sort((a,b)=>cmp(a.id,b.id));
  let rowMax = 0, rowY = 100;
  const nodes=sorted.map((element,i) => {
    const type = element.properties?.binding?.nedType || "";
    const kind = /[Ss]witch/.test(type) ? "switch" :
      /[Ff]irewall/.test(type) ? "firewall" :
      /[Rr]outer/.test(type) ? "router" :
      element.kind === "network.group" ? "group" :
      element.kind === "network.module" ? "module" : "host";
    const ports = (portsByOwner.get(element.id)||[])
      .slice().sort((a,b)=>cmp(a.id,b.id))
      .map(e=>{
        const binding=e.properties?.binding||{};
        const suffix=Number.isInteger(binding.index) ? "["+binding.index+"]":"";
        const ips=addresses.get(e.id)||[];
        return {
          id:e.id,
          name:binding.gate?binding.gate+suffix:e.id,
          enabled:e.properties?.adminState!=="down",
          ipv4:ips[0] || null,
          allIpv4:ips,
          sourceKind:e.kind,mediaKind:e.properties?.mediaKind||binding.mediaKind||null,
          direction:e.properties?.direction||null,
        };
      });
    if (i%5===0 && i!==0){rowY+=rowMax+90;rowMax=0;}
    const h=Math.max(96,78+ports.length*23);
    rowMax=Math.max(rowMax,h);
    const pos=viewLayout.positions?.[element.id];
    const valid=pos&&Number.isFinite(pos.x)&&Number.isFinite(pos.y);
    return {
      id:element.id, label:element.properties?.label||element.id, kind,
      x:valid?pos.x:85+(i%5)*305, y:valid?pos.y:rowY,
      zoneId:zoneOf(element),ports,
      sourceKind:element.kind, nedType:type
    };
  });
  const links=[];
  const omitted=[];
  for (const relation of document.relations) {
    const from = byId.get(relation.sourceId);
    const to = byId.get(relation.targetId);
    if (!from || !to || !ownerIds.has(from.parentId) || !ownerIds.has(to.parentId)) {
      omitted.push(relation.id);
      continue;
    }
    links.push({
      id:relation.id,
      a:{node:from.parentId,port:from.id},
      b:{node:to.parentId,port:to.id},
      enabled:relation.properties?.adminState!=="down",
      sourceKind:relation.kind,
      scopeGroupId:relation.properties?.scopeGroupId||null,
    });
  }
  return {
    project: {
      schemaVersion:"1.3",name, zones,nodes, links,
      sourceDocumentId:document.id,
    },
    coverage: {
      sourceDeviceIds:new Set(document.elements.filter(e=>e.kind==="network.device").map(idOf)),
      projectedNodeIds:new Set(nodes.map(idOf)),
      sourcePortIds:new Set(interfaces.filter(e=>ownerIds.has(e.parentId)).map(idOf)),
      projectedPortIds:new Set(nodes.flatMap(n=>n.ports.map(idOf))),
      sourceLinkIds:new Set(document.relations.map(idOf)),
      projectedLinkIds:new Set(links.map(idOf)),
      omittedRelations:omitted,
    }
  };
}

export function positionsFromProjection(project, document, zoom = 1) {
  const validIds=new Set(document.elements.filter(e=>
    ["network.device","network.module","network.group"].includes(e.kind)).map(e=>e.id));
  const positions={};
  for (const node of project.nodes) {
    if (!validIds.has(node.id)) continue;
    if (!Number.isFinite(node.x)||!Number.isFinite(node.y)||
        Math.abs(node.x)>100000||Math.abs(node.y)>100000) throw Error("Ogiltig layoutposition");
    positions[node.id]={x:node.x,y:node.y};
  }
  return {positions,zoom:Math.min(5,Math.max(.1,zoom))};
}

export function addressChoices(document, nodeId) {
  const ownerIds=new Set(document.elements.filter(e=>e.parentId===nodeId &&
    e.kind==="network.interface").map(e=>e.id));
  return document.facts.filter(f=>f.kind==="network.ipv4.address"&&ownerIds.has(f.ownerId))
    .map(f=>({interfaceId:f.ownerId,address:f.data.address,
      prefixLength:f.data.prefixLength}));
}

export function exportedProject(document, viewLayout, name) {
  return {schemaVersion:1,name,document:clone(document),viewLayout:clone(viewLayout)};
}

export function documentedGraphPath(project, start, end) {
  // A documentation-only shortest path; NOT an observation of network traffic.
  const neighbors=new Map(project.nodes.map(n=>[n.id,[]]));
  for(const l of project.links){
    if(!l.enabled)continue;
    neighbors.get(l.a.node)?.push([l.b.node,l.id]);
    neighbors.get(l.b.node)?.push([l.a.node,l.id]);
  }
  if(!neighbors.has(start)||!neighbors.has(end))return null;
  const q=[start],seen=new Set(q),prev=new Map();
  for(let i=0;i<q.length;i++){
    const current=q[i];if(current===end)break;
    for(const [next,link] of neighbors.get(current)){
      if(seen.has(next))continue;
      prev.set(next,{at:current,link});seen.add(next);q.push(next);
    }
  }
  if(!seen.has(end))return null;
  const nodes=[end],links=[];
  while(nodes.at(-1)!==start){
    const p=prev.get(nodes.at(-1));if(!p)return null;
    links.push(p.link);nodes.push(p.at);
  }
  return {nodes:nodes.reverse(),links:links.reverse(),claim:"DOCUMENTED_CONNECTIVITY_ONLY"};
}
