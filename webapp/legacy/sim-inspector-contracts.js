/* Capability and schema gates shared by the Sim inspector modules. */
// randomUUID requires a secure context. LAN HTTP still exposes getRandomValues.
export function newUuid(){
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes=crypto.getRandomValues(new Uint8Array(16));
  bytes[6]=(bytes[6]&0x0f)|0x40;
  bytes[8]=(bytes[8]&0x3f)|0x80;
  const hex=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
  return [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join("-");
}

// Compute deletion from canonical source identities, including facts owned by
// relations and other facts. Cross-references are protected, not cascaded.
export function planSourceRemoval(document,elementIds=[],relationIds=[],factIds=[],includeModuleOverrides=false){
  const removed=new Set([...elementIds,...relationIds,...factIds]);
  const relations=document.relations.filter(r=>removed.has(r.id)||
    removed.has(r.sourceId)||removed.has(r.targetId));
  for(const relation of relations)removed.add(relation.id);
  const factsByOwner=new Map();
  for(const fact of document.facts){
    if(!factsByOwner.has(fact.ownerId))factsByOwner.set(fact.ownerId,[]);
    factsByOwner.get(fact.ownerId).push(fact.id);
  }
  const queue=[...removed];
  for(let i=0;i<queue.length;i++){
    for(const id of factsByOwner.get(queue[i])||[]){
      if(!removed.has(id)){removed.add(id);queue.push(id);}
    }
  }
  const dependent=document.facts.find(f=>!removed.has(f.id)&&
    f.references.some(r=>removed.has(r.targetId)));
  if(dependent)throw Error("Faktum "+dependent.id+" refererar till objektet. Ändra referensen först.");
  if(document.elements.some(e=>!removed.has(e.id)&&removed.has(e.parentId)))
    throw Error("Objektet har kvarvarande underordnade nätverksobjekt.");
  const overrideCount=document.inetOverrides.settings.filter(s=>
    s.scope==="module"&&removed.has(s.moduleId)).length;
  if(overrideCount&&!includeModuleOverrides)
    throw Error("Ta bort modulens explicita INET-inställningar först.");
  return {removed,relationCount:relations.length,overrideCount,
    factCount:document.facts.filter(f=>removed.has(f.id)).length};
}

export function applySourceRemoval(document,plan){
  const {removed}=plan;
  document.elements=document.elements.filter(e=>!removed.has(e.id));
  document.relations=document.relations.filter(r=>!removed.has(r.id));
  document.facts=document.facts.filter(f=>!removed.has(f.id));
  if(plan.overrideCount){
    document.inetOverrides.settings=document.inetOverrides.settings.filter(s=>
      s.scope!=="module"||!removed.has(s.moduleId));
    if(!document.inetOverrides.settings.length)document.inetOverrides.status="NO_OVERRIDES";
  }
}

export function boundFactKindsFromCapabilities(capabilities){
  const contracts=capabilities?.graphBindingContracts;
  if(!Array.isArray(contracts)||contracts.length===0)
    throw Error("Sim-motorns protokollregister saknas eller är tomt.");
  const result=new Set();
  for(const contract of contracts){
    if(!Array.isArray(contract?.factKinds)||contract.factKinds.length===0)
      throw Error("Sim-motorns protokollregister är ofullständigt.");
    for(const factKind of contract.factKinds){
      if(typeof factKind!=="string"||!/^network\.[a-z0-9.-]+@[1-9][0-9]*$/.test(factKind))
        throw Error("Sim-motorns protokollregister innehåller en ogiltig faktaversion.");
      result.add(factKind);
    }
  }
  if(!result.size)throw Error("Sim-motorns protokollregister innehåller inga faktaversioner.");
  return result;
}

export function boundFactSchemasFromCapabilities(capabilities,boundFactKinds){
  if(!(boundFactKinds instanceof Set)||boundFactKinds.size===0)
    throw Error("Sim-motorns faktaschema saknar ett verifierat bindningsregister.");
  const schemas=capabilities?.graphFactSchemas;
  if(!schemas||Array.isArray(schemas)||typeof schemas!=="object")
    throw Error("Sim-motorns registrerade faktascheman saknas.");
  const keys=Object.keys(schemas).sort();
  const expected=[...boundFactKinds].sort();
  if(keys.length!==expected.length||keys.some((kind,index)=>kind!==expected[index]))
    throw Error("Sim-motorns faktaschema och protokollregister skiljer sig åt.");
  for(const [kind,schema] of Object.entries(schemas)){
    if(!schema||typeof schema!=="object"||Array.isArray(schema)||
       !Array.isArray(schema.ownerKinds)||!Array.isArray(schema.required)||
       !schema.fields||typeof schema.fields!=="object"||
       Array.isArray(schema.fields)||!schema.roles||typeof schema.roles!=="object"||
       Array.isArray(schema.roles))
      throw Error("Sim-motorns faktaschema är ofullständigt för "+kind+".");
  }
  return schemas;
}

export function areFactKindsBound(boundFactKinds,requiredFactKinds){
  return boundFactKinds instanceof Set&&Array.isArray(requiredFactKinds)&&
    requiredFactKinds.length>0&&requiredFactKinds.every(kind=>boundFactKinds.has(kind));
}

export const PROTOCOL_EDITOR_FACTS=Object.freeze({
  aodvEditor:["network.routing.aodv@1"],
  gpsrEditor:["network.routing.gpsr@1"],
  dsdvEditor:["network.routing.dsdv@1"],
  spanningTreeEditor:["network.layer2.stp.instance@1"],
  mrpEditor:["network.layer2.mrp@1"],
  timingTreeEditor:["network.layer2.gptp@1"],
  sctpEditor:["network.service.sctp-echo@1","network.traffic.sctp-association@1"],
  bfdSessionEditor:["network.routing.bfd.session@1"],
  vxlanEditor:["network.overlay.vxlan.vtep@1"],
  ipfixEditor:["network.traffic.ipfix-export@1","network.service.ipfix-collector@1"],
  ntpEditor:["network.service.ntp-server@2","network.traffic.ntp-query@1"],
  snmpEditor:["network.service.snmp-agent@1","network.traffic.snmp-get@1"],
  syslogEditor:["network.service.syslog-collector@1","network.traffic.syslog-send@1"],
  tftpEditor:["network.service.tftp-server@1","network.traffic.tftp-read@1"],
  stunEditor:["network.service.stun-server@1","network.traffic.stun-binding@1"],
  httpEditor:["network.service.http-server@1","network.traffic.http-get@1"],
  telnetEditor:["network.service.telnet-server@1","network.traffic.telnet-session@1"],
  ldapEditor:["network.service.ldap-server@1","network.traffic.ldap-search@1"],
  ftpEditor:["network.service.ftp-server@1","network.traffic.ftp-retr@1"],
  coapEditor:["network.service.coap-server@1","network.traffic.coap-get@1"],
  modbusEditor:["network.service.modbus-server@1","network.traffic.modbus-read@1"],
  mqttEditor:["network.service.mqtt-broker@1","network.traffic.mqtt-publish@1"],
  smtpEditor:["network.service.smtp-server@1","network.traffic.smtp-send@1"],
  sipEditor:["network.service.sip-server@1","network.traffic.sip-options@1"],
  rtpEditor:["network.service.rtp-receiver@1","network.traffic.rtp-pcmu@1",
    "network.traffic.rtp-rtcp-pcmu@1","network.traffic.rtp-netflow9-pcmu@1",
    "network.traffic.rtp-ipfix-pcmu@1"],
  mdnsEditor:["network.service.mdns-responder@1","network.traffic.mdns-lookup@1"],
  llmnrEditor:["network.service.llmnr-responder@1","network.traffic.llmnr-lookup@1"],
  ssdpEditor:["network.service.ssdp-responder@1","network.traffic.ssdp-search@1"],
  bfdEditor:["network.protocol.bfd@1"],
  arpEditor:["network.ipv4.arp@1"],
  eigrpEditor:["network.routing.eigrp@1"],
  igmpQuerier:["network.ipv4.igmp-querier@1"],
  igmpGroups:["network.ipv4.igmp-membership@1"],
  udpMulticastEditor:["network.service.udp-multicast@1","network.traffic.udp-multicast@1"],
  ripngPort:["network.routing.ripng.instance@1","network.routing.ripng.interface@1"],
  pimPort:["network.routing.pim-dm@1","network.routing.pim-sm@1"],
  inspectorVlanMembership:["network.layer2.vlan@1"],
});

export function isProtocolEditorAvailable(editorName,boundFactKinds){
  const required=PROTOCOL_EDITOR_FACTS[editorName];
  return Boolean(required&&areFactKindsBound(boundFactKinds,required));
}
