import {documentationPositions} from "./documentation-layout.js";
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
    if (fact.kind !== "network.ipv4.address" || fact.kindVersion !== 1) continue;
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
  const sourceOverview = document.provenance?.documentationOverview;
  const sourceZones = sourceOverview?.scope === "DOCUMENTATION_ONLY" &&
    sourceOverview.identityClaim === "SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE" &&
    Array.isArray(sourceOverview.zones) ? sourceOverview.zones : [];
  const zones = zoneSources.map(e => ({
    id: e.id, label: e.properties?.label || e.id, sourceKind: e.kind,
  }));
  for (const zone of sourceZones) {
    if (!zones.some(item => item.id === zone.id))
      zones.push({id:zone.id,label:zone.label,sourceKind:"documentation.zone"});
  }
  const documentedRelations = document.relations.filter(r =>
    r.kind === "documentation.connection" &&
    r.properties?.scope === "DOCUMENTATION_ONLY");
  const documentedPorts = new Map();
  for (const relation of documentedRelations) {
    for (const ownerId of [relation.sourceId,relation.targetId]) {
      if (!documentedPorts.has(ownerId)) documentedPorts.set(ownerId,[]);
      documentedPorts.get(ownerId).push({
        id:"doc-end-"+relation.id+"-"+ownerId,
        name:"Port ej dokumenterad",enabled:true,
        documentationVirtual:true,sourceKind:"documentation.endpoint"
      });
    }
  }
  function zoneOf(e) {
    if (e.properties?.documentation?.scope === "DOCUMENTATION_ONLY") {
      const zoneId=e.properties.documentation.zoneId;
      if (sourceZones.some(zone=>zone.id===zoneId))return zoneId;
    }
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
    const type = element.properties?.binding?.nedType ||
      element.properties?.documentedType || "";
    const kind = /[Ss]witch/.test(type) ? "switch" :
      /[Ff]irewall/.test(type) ? "firewall" :
      /[Rr]outer/.test(type) ? "router" :
      /[Ss]erver/.test(type) ? "server" :
      element.kind === "network.group" ? "group" :
      element.kind === "network.module" ? "module" : "host";
    const physicalPorts = (portsByOwner.get(element.id)||[])
      .slice().sort((a,b)=>cmp(a.id,b.id))
      .map(e=>{
        const binding=e.properties?.binding||{};
        const suffix=Number.isInteger(binding.index) ? "["+binding.index+"]":"";
        const ips=addresses.get(e.id)||[];
        return {
          id:e.id,
          name:binding.gate?binding.gate+suffix:Number.isInteger(binding.wlanIndex)?"wlan"+binding.wlanIndex:e.id,
          enabled:e.properties?.adminState!=="down",
          ipv4:ips[0] || null,
          allIpv4:ips,
          sourceKind:e.kind,mediaKind:e.properties?.mediaKind||binding.mediaKind||null,
          direction:e.properties?.direction||null,
        };
      });
    const documentationOnly=element.properties?.documentation?.scope === "DOCUMENTATION_ONLY";
    const ports=[...physicalPorts,...(documentedPorts.get(element.id)||[])
      .slice().sort((a,b)=>cmp(a.id,b.id))];
    if (i%5===0 && i!==0){rowY+=rowMax+90;rowMax=0;}
    const h=Math.max(96,78+ports.length*(documentationOnly?12:23));
    rowMax=Math.max(rowMax,h);
    const pos=viewLayout.positions?.[element.id];
    const valid=pos&&Number.isFinite(pos.x)&&Number.isFinite(pos.y);
    return {
      id:element.id, label:element.properties?.label||element.id, kind,
      x:valid?pos.x:85+(i%5)*305, y:valid?pos.y:rowY,
      zoneId:zoneOf(element),ports,
      documentationOnly,sourceKind:element.kind,nedType:type
    };
  });
  const links=[];
  const omitted=[];
  for (const relation of document.relations) {
    if (relation.kind === "documentation.connection" &&
        relation.properties?.scope === "DOCUMENTATION_ONLY") {
      if (!ownerIds.has(relation.sourceId)||!ownerIds.has(relation.targetId)) {
        omitted.push(relation.id);continue;
      }
      links.push({id:relation.id,
        a:{node:relation.sourceId,port:"doc-end-"+relation.id+"-"+relation.sourceId},
        b:{node:relation.targetId,port:"doc-end-"+relation.id+"-"+relation.targetId},
        enabled:true,sourceKind:relation.kind,documentationOnly:true,
        medium:relation.properties.medium||""});
      continue;
    }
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
      enabled:from.properties?.adminState!=="down"&&to.properties?.adminState!=="down",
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
  const documented=document.elements.find(e=>e.id===nodeId)?.properties?.documentation;
  if (documented?.scope==="DOCUMENTATION_ONLY")return (documented.interfaces||[])
    .filter(x=>x.ipv4&&Number.isInteger(x.prefix))
    .map(x=>({interfaceId:x.id,address:x.ipv4,prefixLength:x.prefix}));
  const ownerIds=new Set(document.elements.filter(e=>e.parentId===nodeId &&
    e.kind==="network.interface").map(e=>e.id));
  return document.facts.filter(f=>f.kind==="network.ipv4.address"&&f.kindVersion===1&&ownerIds.has(f.ownerId))
    .map(f=>({interfaceId:f.ownerId,address:f.data.address,
      prefixLength:f.data.prefixLength}));
}

// Source rank and explicit zone membership determine PRESENTATION only.
// This does not claim that a link is cabled, that a node runs INET, or that
// workbook ranks encode physical topology coordinates.
export function documentationGridLayout(document) {
  return documentationPositions(document);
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

// A read-only probe of EXPLICIT documentary relationships. This is never an
// ICMP packet, a simulation, a forwarding decision or a reachability proof.
// All relation endpoints must still match the original validated source.
export function documentedConnectivityProbe(document, project, start, end) {
  const overview=document?.provenance?.documentationOverview;
  if(document?.schemaVersion!==3 ||
    overview?.scope!=="DOCUMENTATION_ONLY" ||
    overview?.identityClaim!=="SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE" ||
    !Array.isArray(document?.elements)||!Array.isArray(document?.relations)||
    !Array.isArray(project?.nodes)||!Array.isArray(project?.links))
    throw Error("Dokumentationsprobe kräver ett källvaliderat dokumentationsnät.");
  const sourceNodes=new Map(document.elements.filter(e=>
    e.kind==="network.device" &&
    e.properties?.documentation?.scope==="DOCUMENTATION_ONLY")
    .map(e=>[e.id,e]));
  if(sourceNodes.size!==project.nodes.length ||
     project.nodes.some(n=>!sourceNodes.has(n.id)||!n.documentationOnly))
    throw Error("Nodvyn skiljer sig från det dokumenterade källnätet.");
  if(!sourceNodes.has(start)||!sourceNodes.has(end))
    throw Error("Källa och mål måste vara befintliga dokumentationsnoder.");
  if(start===end)throw Error("Välj två olika noder för dokumentationsproben.");
  const relations=new Map();
  for(const relation of document.relations){
    if(relation.kind!=="documentation.connection" ||
       relation.properties?.scope!=="DOCUMENTATION_ONLY" ||
       !sourceNodes.has(relation.sourceId)||!sourceNodes.has(relation.targetId)||
       relations.has(relation.id))
      throw Error("Dokumentationsrelationen saknar kontrollerad källidentitet.");
    relations.set(relation.id,relation);
  }
  if(relations.size!==project.links.length)
    throw Error("Visualiserade samband skiljer sig från originalrelationerna.");
  const projectedIds=new Set();
  for(const link of project.links){
    if(projectedIds.has(link.id))
      throw Error("Flera visade samband använder samma käll-ID.");
    projectedIds.add(link.id);
    const original=relations.get(link.id);
    if(!original||link.documentationOnly!==true||
       !((link.a.node===original.sourceId&&link.b.node===original.targetId)||
         (link.b.node===original.sourceId&&link.a.node===original.targetId)))
      throw Error("En ritad länk matchar inte sin dokumenterade källrelation.");
  }
  const path=documentedGraphPath(project,start,end);
  if(path && (path.claim!=="DOCUMENTED_CONNECTIVITY_ONLY"||
      path.nodes.length!==path.links.length+1||
      path.links.some(id=>!relations.has(id))))
    throw Error("Källvägen saknar verifierbar grafidentitet.");
  const addresses=id=>(sourceNodes.get(id).properties.documentation.interfaces||[])
    .filter(x=>typeof x.ipv4==="string"&&x.ipv4.length&&Number.isInteger(x.prefix))
    .map(x=>({interfaceId:x.id,address:x.ipv4,prefixLength:x.prefix}));
  return {
    claim:"DOCUMENTED_CONNECTIVITY_ONLY",
    sourceId:start,targetId:end,sourceLabel:sourceNodes.get(start).properties.label||start,
    targetLabel:sourceNodes.get(end).properties.label||end,
    sourceAddresses:addresses(start),targetAddresses:addresses(end),
    path:path?{nodes:[...path.nodes],links:[...path.links]}:null,
    packetsSent:0,engineExecuted:false,
    result:path?"DOCUMENTED_PATH_EXISTS":"NO_DOCUMENTED_PATH"
  };
}
