/* Owns legacy inventory lists and validated source-fact inspector edits. */
// randomUUID requires a secure context. LAN HTTP still exposes getRandomValues.
function newUuid(){
  if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
  const bytes=crypto.getRandomValues(new Uint8Array(16));
  bytes[6]=(bytes[6]&0x0f)|0x40;
  bytes[8]=(bytes[8]&0x3f)|0x80;
  const hex=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
  return [hex.slice(0,8),hex.slice(8,12),hex.slice(12,16),hex.slice(16,20),hex.slice(20)].join("-");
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
  mrpEditor:["network.layer2.mrp@1","network.layer2.cfm-ccm@1"],
  timingTreeEditor:["network.layer2.gptp@1"],
  sctpEditor:["network.service.sctp-echo@1","network.traffic.sctp-association@1"],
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
  ripngPort:["network.routing.ripng@1"],
  pimPort:["network.routing.pim-dm@1","network.routing.pim-sm@1"],
  inspectorVlanMembership:["network.layer2.vlan@1"],
});

export function isProtocolEditorAvailable(editorName,boundFactKinds){
  const required=PROTOCOL_EDITOR_FACTS[editorName];
  return Boolean(required&&areFactKindsBound(boundFactKinds,required));
}

export function attachSimInspector({$,state,changeSource,select,notice,details,addressChoices}){
  function renderInventory(){
    const view=state.view;if(!view)return;
    $("count-nodes").textContent=view.nodes.length;
    $("count-links").textContent=view.links.length;
    $("count-zones").textContent=view.zones.length;
    $("node-list-size").textContent=view.nodes.length;
    $("link-list-size").textContent=view.links.length;
    const renderList=(id,records,type)=>{
      const parent=$(id);parent.replaceChildren();
      for(const entry of records){
        const button=document.createElement("button");
        button.type="button";button.className="btn btn-ghost object-item";
        button.textContent=(type==="node"?entry.label:entry.id);
        button.title=(type==="node"?"NED: "+(entry.nedType||entry.kind)+" · ":"")+entry.id;
        button.dataset.itemId=entry.id;
        button.addEventListener("click",()=>select({type,id:entry.id}));
        parent.append(button);
      }
    };
    renderList("node-list",view.nodes,"node");
    renderList("link-list",view.links,"link");
    renderList("zone-list",view.zones,"zone");
    const sourceSelect=$("route-source"),selectedSource=sourceSelect.value;
    sourceSelect.replaceChildren();
    for(const node of view.nodes){
      const o=document.createElement("option");o.value=node.id;o.textContent=node.label;
      sourceSelect.append(o);
    }
    if(view.nodes.some(n=>n.id===selectedSource))sourceSelect.value=selectedSource;
    for(const id of ["trace-source","trace-target"]){
      const select=$(id);const current=select.value;
      select.replaceChildren();
      for(const node of view.nodes){
        const o=document.createElement("option");o.value=node.id;o.textContent=node.label;select.append(o);
      }
      if(view.nodes.some(n=>n.id===current))select.value=current;
    }
    $("empty-state").hidden=view.nodes.length>0;
    renderInspector();
  }
  function paragraph(parent,text,css="muted tiny"){
    const p=document.createElement("p");p.className=css;p.textContent=text;parent.append(p);return p;
  }
  function runBoundEditor(editorName,render){
    if(!isProtocolEditorAvailable(editorName,state.boundFactKinds))return false;
    render();return true;
  }
  function action(parent,label,callback){
    const b=document.createElement("button");b.type="button";
    b.className="btn btn-outline full";b.textContent=label;
    b.addEventListener("click",()=>Promise.resolve().then(callback)
      .catch(error=>details("Åtgärd avvisad: "+error.message)));
    parent.append(b);return b;
  }

  function registeredFactEditor(container,owner){
    if(!state.factSchemas||!state.boundFactKinds)return;
    const ownerKind=owner?.kind;
    const dedicated=new Set([
      "network.ipv4.address@1","network.ipv4.static-route@1",
      "network.layer2.vlan.policy@1",
      ...Object.entries(PROTOCOL_EDITOR_FACTS)
        .filter(([name])=>isProtocolEditorAvailable(name,state.boundFactKinds))
        .flatMap(([,kinds])=>kinds),
    ]);
    const kinds=Object.entries(state.factSchemas).filter(([identity,schema])=>
      !dedicated.has(identity)&&(owner?
        schema.ownerKinds.includes(ownerKind):schema.ownerKinds.length===0));
    const eligible=new Set(kinds.map(([identity])=>identity));
    const current=state.document.facts.filter(f=>
      eligible.has(f.kind+"@"+f.kindVersion)&&
      (owner?f.ownerId===owner.id:f.ownerId===undefined));
    if(!kinds.length&&!current.length)return;

    const panel=document.createElement("details");
    panel.className="panel-section";
    const summary=document.createElement("summary");
    summary.textContent="Övriga registrerade protokollfakta ("+kinds.length+")";
    panel.append(summary);
    function schemaDescription(target,schema){
      const required=Array.isArray(schema.required)?schema.required:[];
      target.replaceChildren();
      paragraph(target,"Krävda datafält: "+(required.join(", ")||"inga"));
      const roles=Object.entries(schema.roles||{}).map(([role,rule])=>
        role+" (min "+(rule.minimum??0)+", max "+(rule.maximum??"obegränsat")+
        "; "+(rule.targetKinds||[]).join(" eller ")+")");
      paragraph(target,"Referensroller: "+(roles.join(" · ")||"inga"));
      paragraph(target,"Fältschema: "+JSON.stringify(schema.fields),"muted tiny");
    }
    function parseJson(text,label,expected){
      let value;
      try{value=JSON.parse(text);}
      catch{throw Error(label+" måste vara giltig JSON.");}
      if(expected==="object"&&(!value||Array.isArray(value)||typeof value!=="object"))
        throw Error(label+" måste vara ett JSON-objekt.");
      if(expected==="array"&&!Array.isArray(value))
        throw Error(label+" måste vara en JSON-lista.");
      return value;
    }
    for(const fact of current){
      const schema=state.factSchemas[fact.kind+"@"+fact.kindVersion];
      const editor=document.createElement("fieldset");
      const title=document.createElement("legend");
      title.textContent=fact.kind+"@"+fact.kindVersion;
      const schemaInfo=document.createElement("div");
      editor.append(title,schemaInfo);schemaDescription(schemaInfo,schema);
      const dataLabel=document.createElement("label");
      dataLabel.textContent="Data som JSON";
      const data=document.createElement("textarea");
      data.className="control";data.rows=5;data.value=JSON.stringify(fact.data,null,2);
      dataLabel.append(data);
      const refsLabel=document.createElement("label");
      refsLabel.textContent="Referenser som JSON";
      const references=document.createElement("textarea");
      references.className="control";references.rows=3;
      references.value=JSON.stringify(fact.references||[],null,2);
      refsLabel.append(references);editor.append(dataLabel,refsLabel);
      action(editor,"Spara "+fact.kind,()=>{
        const nextData=parseJson(data.value,"Data","object");
        const nextReferences=parseJson(references.value,"Referenser","array");
        return changeSource(d=>{
          const target=d.facts.find(f=>f.id===fact.id);
          target.data=nextData;target.references=nextReferences;
        });
      });
      action(editor,"Ta bort "+fact.kind,()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>f.id!==fact.id);
      }));
      panel.append(editor);
    }
    if(kinds.length){
      const heading=document.createElement("h4");
      heading.textContent=owner?"Lägg till registrerat protokollfaktum":"Lägg till nätverksfaktum";
      panel.append(heading);
      const kindSelect=document.createElement("select");kindSelect.className="control";
      kindSelect.setAttribute("aria-label","Aktivt protokollfaktum");
      const kindLabel=document.createElement("label");
      kindLabel.append("Protokollfaktatyp",kindSelect);
      for(const [identity] of kinds){
        const option=document.createElement("option");
        option.value=identity;option.textContent=identity;kindSelect.append(option);
      }
      const dataLabel=document.createElement("label");dataLabel.textContent="Data som JSON";
      const data=document.createElement("textarea");data.className="control";data.rows=6;
      dataLabel.append(data);
      const refsLabel=document.createElement("label");
      refsLabel.textContent="Referenser som JSON (exempel [{\"role\":\"roll-från-schemat\",\"targetId\":\"målets-ID\"}])";
      const references=document.createElement("textarea");
      references.className="control";references.rows=3;references.value="[]";
      refsLabel.append(references);
      const description=document.createElement("div");
      function describeSelected(){
        const schema=state.factSchemas[kindSelect.value];
        schemaDescription(description,schema);
        const template={};
        for(const key of (Array.isArray(schema.required)?schema.required:[])){
          const field=schema.fields[key];if(!field)continue;
          template[key]=schemaExampleValue(field);
        }
        data.value=JSON.stringify(template,null,2);
      }
      kindSelect.addEventListener("change",describeSelected);
      panel.append(kindLabel,description,dataLabel,refsLabel);
      describeSelected();
      action(panel,"Lägg till aktivt faktum",()=>{
        const schema=state.factSchemas[kindSelect.value];
        const split=kindSelect.value.lastIndexOf("@");
        const fact={id:"ui-fact-"+newUuid().replaceAll("-","").slice(0,20),
          kind:kindSelect.value.slice(0,split),kindVersion:Number(kindSelect.value.slice(split+1)),
          data:parseJson(data.value,"Data","object"),
          references:parseJson(references.value,"Referenser","array")};
        if(owner)fact.ownerId=owner.id;
        if(!schema.ownerKinds.length&&owner)
          throw Error("Detta faktum måste skapas utan en ägare.");
        return changeSource(d=>d.facts.push(fact));
      });
    }
    container.append(panel);
  }
  function schemaExampleValue(field,depth=0){
    if(Array.isArray(field.enum))return field.enum[0];
    if(field.type==="integer")return field.minimum??1;
    if(field.type==="boolean")return false;
    if(field.type==="duration")return "1s";
    if(field.type==="ipv4")return "192.0.2.1";
    if(field.type==="cidr4")return "192.0.2.0/24";
    if(field.type==="ipv6")return "2001:db8::1";
    if(field.type==="cidr6")return "2001:db8::/64";
    if(field.type==="string")return "x".repeat(field.minLength||1);
    if(field.type==="array")return Array.from({length:field.minItems||0},()=>
      field.items?schemaExampleValue(field.items,depth+1):null);
    if(field.type==="object"){
      const result={};
      if(depth<8)
        for(let i=0;i<(field.minProperties||0);i++)
          result["example"+(i+1)]=field.values?
            schemaExampleValue(field.values,depth+1):null;
      return result;
    }
    return null;
  }

  function inspectorEditor(container,label,value,submit){
    const field=document.createElement("label");field.textContent=label;
    const input=document.createElement("input");input.className="control";
    input.type="text";input.maxLength=200;input.value=String(value??"");
    field.append(input);container.append(field);
    action(container,"Spara "+label,()=>submit(input.value.trim()));
  }

  function inspectorVlanMembership(container,port){
    if(port.properties?.mediaKind!=="network.ethernet"&&
       port.properties?.binding?.mediaKind!=="network.ethernet"){
      paragraph(container,"VLAN-medlemskap kräver en explicit dokumenterad Ethernetport. "+
        "Ingen VLAN-konfiguration läggs till på PPP eller okänt medium.");
      return;
    }
    const memberships=state.document.facts.filter(f=>
      f.kind==="network.layer2.vlan"&&
      f.references.some(r=>r.targetId===port.id));
    const rendered=memberships.flatMap(f=>f.references
      .filter(r=>r.targetId===port.id).map(r=>({fact:f,role:r.role})));
    if(!isProtocolEditorAvailable("inspectorVlanMembership",state.boundFactKinds)){
      if(rendered.length)paragraph(container,"Deklarerade VLAN-medlemskap finns kvar som källinformation. "+
        "network.layer2.vlan@1 saknar aktiv Sim-motorbindning och körs inte.");
      return;
    }
    paragraph(container,"Deklarerade VLAN-medlemskap (KÄLLFAKTA, inte INET-policy): "+
      (rendered.map(x=>x.fact.data.vlanId+" ["+x.role+"]").join(", ")||"Inga"));
    for(const entry of rendered){
      action(container,"Ta bort VLAN "+entry.fact.data.vlanId+" "+entry.role,
        ()=>changeSource(d=>{
          const f=d.facts.find(x=>x.id===entry.fact.id);
          f.references=f.references.filter(r=>r.targetId!==port.id||
            r.role!==entry.role);
          if(f.references.length===0&&f.id.startsWith("ui-vlan-")){
            d.facts=d.facts.filter(x=>x.id!==f.id);
          }
        }));
    }
    const vlanLabel=document.createElement("label");
    vlanLabel.textContent="VLAN-ID (1–4094, deklarerat källmedlemskap)";
    const vlanInput=document.createElement("input");vlanInput.type="number";
    vlanInput.className="control";vlanInput.min="1";vlanInput.max="4094";
    vlanInput.step="1";vlanInput.placeholder="42";vlanLabel.append(vlanInput);
    const roleLabel=document.createElement("label");
    roleLabel.textContent="Medlemskapsroll";
    const roleSelect=document.createElement("select");roleSelect.className="control";
    for(const [role,title] of [["member.access","Access"],["member.trunk","Trunk"]]){
      const choice=document.createElement("option");choice.value=role;
      choice.textContent=title;roleSelect.append(choice);
    }
    roleLabel.append(roleSelect);container.append(vlanLabel,roleLabel);
    action(container,"Lägg till VLAN-medlemskap",()=>{
      if(!/^([1-9][0-9]{0,3})$/.test(vlanInput.value)||
         Number(vlanInput.value)>4094)throw Error("VLAN måste vara heltal 1–4094.");
      const vlanId=Number(vlanInput.value),role=roleSelect.value;
      if(!["member.access","member.trunk"].includes(role))
        throw Error("Ogiltig VLAN-medlemskapsroll.");
      // Refuse ambiguous two-mode membership or multiple access VLANs,
      // instead of silently rewriting unrelated source facts.
      const all=state.document.facts.filter(f=>f.kind==="network.layer2.vlan");
      if(all.some(f=>f.references.some(r=>r.targetId===port.id&&
          (f.data.vlanId===vlanId||role==="member.access"||
            r.role==="member.access"&&role==="member.trunk"))))
        throw Error("Porten har ett överlappande VLAN-medlemskap. "+
          "Ta uttryckligen bort tidigare medlemskap före ändring.");
      return changeSource(d=>{
        let target=d.facts.find(f=>f.kind==="network.layer2.vlan"&&
          f.data.vlanId===vlanId);
        if(!target){
          target={id:"ui-vlan-"+newUuid().replaceAll("-","").slice(0,20),
            kind:"network.layer2.vlan",kindVersion:1,data:{vlanId},references:[]};
          d.facts.push(target);
        }
        target.references.push({role,targetId:port.id});
      });
    });
  }
  function inspectorBoundVlanPolicy(container,deviceId){
    const policies=state.document.facts.filter(f=>
      f.kind==="network.layer2.vlan.policy"&&f.kindVersion===1&&
      f.ownerId===deviceId);
    if(!policies.length){
      paragraph(container,"Ingen explicit v3/INET VLAN-policy för denna enhet. "+
        "Deklarerat access/trunk-medlemskap ovan är inte ett bevis för motorstyrd VLAN.");
      return;
    }
    for(const policy of policies){
      paragraph(container,"VLAN-policy "+policy.id+" · network.layer2.vlan.policy@1. "+
        "Ändringar kräver Sim-validering och faktisk INET-bindning vid körning.");
      for(const field of ["inboundFilter","outboundFilter","outboundMapper"]){
        const label=document.createElement("label");
        label.textContent=field+" (JSON enligt v3-katalogen)";
        const textarea=document.createElement("textarea");
        textarea.className="control";textarea.rows=4;
        textarea.value=policy.data[field]===undefined?"":JSON.stringify(policy.data[field],null,2);
        label.append(textarea);container.append(label);
        action(container,"Spara VLAN-policy "+field,()=>{
          let value;
          if(!textarea.value.trim()&&field==="outboundMapper"){
            return changeSource(d=>{
              delete d.facts.find(f=>f.id===policy.id).data.outboundMapper;
            });
          }
          try{value=JSON.parse(textarea.value);}
          catch{throw Error("Ange strikt JSON för "+field+".");}
          if(!value||Array.isArray(value)||typeof value!=="object")
            throw Error("VLAN-policy måste vara ett JSON-objekt för "+field+".");
          return changeSource(d=>{
            d.facts.find(f=>f.id===policy.id).data[field]=value;
          });
        });
      }
    }
  }
  function ripngPort(section,port){
    const kind="network.routing.ripng";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===port.parentId&&
      f.references.some(r=>r.role==="interface"&&r.targetId===port.id);
    const current=state.document.facts.find(matches);
    if(current)action(section,"Stäng av RIPng på porten",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    const address=state.document.facts.find(f=>f.kind==="network.ipv6.address"&&f.ownerId===port.id);
    if(!address||port.properties.adminState!=="up")return;
    paragraph(section,"RIPng · "+address.data.address+"/"+address.data.prefixLength);
    const metric=document.createElement("input");
    metric.type="number";metric.min="1";metric.max="15";metric.required=true;
    metric.value=String(current?.data.metric??1);
    const label=document.createElement("label");
    label.append("Länkkostnad (1–15)",metric);
    const mode=document.createElement("select");
    mode.setAttribute("aria-label","RIPng-läge");
    for(const [value,name] of [["SplitHorizonPoisonedReverse","Split horizon med poisoned reverse"],
        ["SplitHorizon","Split horizon"],["NoSplitHorizon","Utan split horizon"],["PASSIVE","Passiv"]])
      mode.add(new Option(name,value));
    mode.value=current?.data.mode??"SplitHorizonPoisonedReverse";
    section.append(label,mode);
    action(section,current?"Uppdatera RIPng":"Aktivera RIPng",()=>{
      if(!metric.reportValidity())return;
      return changeSource(d=>{
        if(d.facts.some(f=>f.kind.startsWith("network.routing.ripv2.")))
          throw Error("RIPv2 och RIPng kräver separata nätverk i den här versionen.");
        const data={metric:metric.valueAsNumber,mode:mode.value};
        const fact=d.facts.find(matches);
        if(fact)fact.data=data;
        else d.facts.push({id:"ripng-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
          ownerId:port.parentId,data,references:[{role:"interface",targetId:port.id}]});
      });
    });
  }

  function pimPort(section,port,active){
    const dense="network.routing.pim-dm", sparse="network.routing.pim-sm";
    const isSparse=f=>f.kind===sparse&&f.kindVersion===1;
    const matches=f=>(isSparse(f)||(f.kind===dense&&f.kindVersion===1))&&
      f.ownerId===port.parentId&&f.references.some(r=>r.role==="interface"&&r.targetId===port.id);
    const facts=state.document.facts;
    const current=facts.find(matches);
    const rp=facts.find(isSparse)?.data.rpAddress;
    const candidates=new Set([port.id]);
    for(const f of facts.filter(isSparse)){
      for(const ref of f.references)if(ref.role==="interface")candidates.add(ref.targetId);
    }
    const addresses=facts.filter(f=>f.kind==="network.ipv4.address"&&candidates.has(f.ownerId));
    function protectRp(d){
      if(d.facts.some(f=>f.kind==="network.ipv4.address"&&f.ownerId===port.id&&
        f.data.address===rp)&&d.facts.some(f=>isSparse(f)&&!matches(f)))
        throw Error("Välj först en annan mötespunkt på en kvarvarande PIM-SM-port.");
    }
    if(current)action(section,"Stäng av PIM på porten",()=>changeSource(d=>{
      protectRp(d);
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    if(!active)return;
    const mode=document.createElement("select");
    mode.setAttribute("aria-label","PIM-läge");
    mode.add(new Option("PIM-DM",dense));
    mode.add(new Option("PIM-SM",sparse));
    mode.value=current?.kind??dense;
    const refreshLabel=document.createElement("label");
    const refresh=document.createElement("input");
    refresh.type="checkbox";
    refresh.checked=current?.data.stateRefresh??false;
    refreshLabel.append(refresh," State Refresh");
    const rpLabel=document.createElement("label");
    const select=document.createElement("select");
    for(const f of addresses)
      select.add(new Option(f.data.address+" · "+f.ownerId,f.data.address));
    if(rp&&addresses.some(f=>f.data.address===rp))select.value=rp;
    rpLabel.append("Gemensam mötespunkt (RP) för alla PIM-SM-portar",select);
    function showMode(){
      refreshLabel.hidden=mode.value!==dense;
      rpLabel.hidden=mode.value!==sparse;
    }
    mode.addEventListener("change",showMode);
    showMode();
    section.append(mode,refreshLabel,rpLabel);
    action(section,"Spara PIM på porten",()=>changeSource(d=>{
      if(mode.value===dense)protectRp(d);
      let fact=d.facts.find(matches);
      if(!fact){
        fact={id:"pim-"+newUuid().replaceAll("-",""),kindVersion:1,
          ownerId:port.parentId,references:[{role:"interface",targetId:port.id}]};
        d.facts.push(fact);
      }
      fact.kind=mode.value;
      if(mode.value===sparse){
        if(!select.value)throw Error("Välj en IPv4-adress för mötespunkten.");
        for(const member of d.facts.filter(isSparse))member.data={rpAddress:select.value};
      }else fact.data={stateRefresh:refresh.checked};
    }));
  }

  function igmpGroups(section,port,active){
    const kind="network.ipv4.igmp-membership";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===port.id;
    for(const fact of state.document.facts.filter(matches)){
      action(section,"Ta bort IGMP-grupp "+fact.data.group,()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>f.id!==fact.id);
      }));
    }
    if(!active)return;
    inspectorEditor(section,"IGMPv2-grupp","239.1.1.10",group=>{
      const bytes=group.split(".");
      if(bytes.length!==4||bytes.some(b=>!/^(0|[1-9][0-9]{0,2})$/.test(b)||Number(b)>255)||
         Number(bytes[0])<224||Number(bytes[0])>239||group.startsWith("224.0.0."))
        throw Error("Ange en multicastadress från 224.0.1.0 till 239.255.255.255.");
      return changeSource(d=>{
        if(d.facts.some(f=>matches(f)&&f.data.group===group))
          throw Error("Porten är redan medlem i gruppen.");
        d.facts.push({id:"igmp-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
          ownerId:port.id,data:{group},references:[]});
      });
    });
  }

  function eigrpEditor(box,source){
    const kind="network.routing.eigrp";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===source.id;
    const doc=state.document;
    const current=doc.facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="EIGRP · IPv4";
    panel.append(title);box.append(panel);
    if(current)action(panel,"Stäng av EIGRP",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    const ports=doc.elements.filter(e=>e.kind==="network.interface"&&e.parentId===source.id);
    const addresses=new Map(doc.facts.filter(f=>f.kind==="network.ipv4.address")
      .map(f=>[f.ownerId,f.data]));
    if(!ports.length||ports.some(p=>p.properties.mediaKind!=="network.ethernet"||
        p.properties.adminState!=="up"||!addresses.has(p.id))){
      paragraph(panel,"Alla routerportar behöver vara aktiva Ethernet-portar med IPv4-adress.");
      return;
    }
    paragraph(panel,"Använd samma AS-nummer på grannroutrar. En passiv port annonserar sitt nät via övriga portar utan att söka grannar.");
    const fields=[];
    for(const [key,name,max,initial] of [["asNumber","AS-nummer",65535,100],
        ["maximumPaths","Max antal vägar",255,4],["variance","Varians",128,1]]){
      const label=document.createElement("label");
      const input=document.createElement("input");
      input.type="number";input.required=true;input.min="1";input.max=String(max);
      input.value=String(current?.data[key]??initial);input.className="control";
      label.append(name,input);panel.append(label);fields.push([key,input]);
    }
    const choices=ports.map(port=>{
      const label=document.createElement("label");
      const input=document.createElement("input");
      input.type="checkbox";
      input.checked=current?.references.some(r=>r.targetId===port.id)??false;
      const ip=addresses.get(port.id);
      label.append(input," Passiv · "+port.id+" ("+ip.address+"/"+ip.prefixLength+")");
      panel.append(label,document.createElement("br"));
      return [port.id,input];
    });
    action(panel,current?"Uppdatera EIGRP":"Aktivera EIGRP",()=>{
      if(!fields.every(([,input])=>input.reportValidity()))return;
      const data=Object.fromEntries(fields.map(([key,input])=>[key,input.valueAsNumber]));
      const references=choices.filter(([,input])=>input.checked)
        .map(([targetId])=>({role:"passive",targetId}));
      return changeSource(d=>{
        const fact=d.facts.find(matches);
        if(fact)Object.assign(fact,{data,references});
        else d.facts.push({id:"eigrp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:source.id,data,references});
      });
    });
  }

  function igmpQuerier(box,source){
    const kind="network.ipv4.igmp-querier";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===source.id;
    const current=state.document.facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="IGMPv2 · gruppfrågor";
    panel.append(title);box.append(panel);
    if(current)action(panel,"Ta bort IGMP-konfiguration",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    const ports=new Set(state.document.elements.filter(e=>e.kind==="network.interface"&&
      e.parentId===source.id&&e.properties.mediaKind==="network.ethernet"&&
      e.properties.adminState==="up").map(e=>e.id));
    if(!state.document.facts.some(f=>f.kind==="network.ipv4.address"&&ports.has(f.ownerId))){
      paragraph(panel,"Ange en IPv4-adress på en aktiv Ethernet-port först.");
      return;
    }
    paragraph(panel,"Aktiverar multicast på routern. Inställningarna gäller hela routern.");
    const fields=[];
    for(const [key,label,min,max,value] of [
      ["querySeconds","Frågeintervall (s)",2,3600,125],
      ["responseSeconds","Maximal svarstid (s)",1,25,10],
      ["robustness","Robusthetsfaktor",2,10,2]
    ]){
      const row=document.createElement("label");
      const input=document.createElement("input");
      input.type="number";input.required=true;input.className="control";
      input.min=String(min);input.max=String(max);
      input.value=String(current?.data[key]??value);
      row.append(label,input);panel.append(row);fields.push([key,input]);
    }
    action(panel,current?"Uppdatera IGMPv2":"Aktivera IGMPv2-frågor",()=>{
      if(!fields.every(([,input])=>input.reportValidity()))return;
      const data=Object.fromEntries(fields.map(([key,input])=>[key,input.valueAsNumber]));
      if(data.responseSeconds>=data.querySeconds)
        throw Error("Svarstiden måste vara kortare än frågeintervallet.");
      return changeSource(d=>{
        const fact=d.facts.find(matches);
        if(fact)fact.data=data;
        else d.facts.push({id:"igmp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:source.id,data,references:[]});
      });
    });
  }

  function arpEditor(box,source){
    const router=source.properties.binding.nedType==="inet.node.inet.Router";
    const matches=f=>f.kind==="network.ipv4.arp"&&f.kindVersion===1&&f.ownerId===source.id;
    const current=state.document.facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="ARP över Ethernet";
    panel.append(title);
    box.append(panel);
    if(current)action(panel,"Återställ INET:s ARP-standard",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    const interfaces=new Set(state.document.elements.filter(e=>e.kind==="network.interface"&&
      e.parentId===source.id&&e.properties.mediaKind==="network.ethernet"&&
      e.properties.adminState==="up").map(e=>e.id));
    if(!state.document.facts.some(f=>f.kind==="network.ipv4.address"&&interfaces.has(f.ownerId))){
      panel.append("Ange en IPv4-adress på ett aktivt Ethernet-gränssnitt för att konfigurera ARP.");
      return;
    }
    function number(label,key,fallback,max){
      const row=document.createElement("label");
      const input=document.createElement("input");
      input.type="number";input.required=true;input.min="1";input.max=String(max);
      input.value=String(current?.data[key]??fallback);
      row.append(label,input);panel.append(row);
      return input;
    }
    const count=number("Antal försök","retryCount",3,32);
    const interval=number("Tid per försök (s)","retrySeconds",1,60);
    const cache=number("Cachetid (s)","cacheSeconds",120,86400);
    const proxy=document.createElement("input");
    if(router){
      const row=document.createElement("label");
      proxy.type="checkbox";proxy.checked=current?.data.proxyArp??true;
      row.append(proxy," Proxy ARP på alla gränssnitt");
      panel.append(row);
    }
    action(panel,"Spara ARP",()=>{
      if(![count,interval,cache].every(input=>input.reportValidity()))return;
      return changeSource(d=>{
        const data={retryCount:count.valueAsNumber,retrySeconds:interval.valueAsNumber,
          cacheSeconds:cache.valueAsNumber,proxyArp:router&&proxy.checked};
        const fact=d.facts.find(matches);
        if(fact)fact.data=data;
        else d.facts.push({id:"arp-"+newUuid().replaceAll("-",""),
          kind:"network.ipv4.arp",kindVersion:1,ownerId:source.id,data,references:[]});
      });
    });
  }

  function mrpEditor(box,source){
    const kind="network.layer2.mrp";
    const member=f=>f.kind===kind&&f.kindVersion===1;
    const doc=state.document;
    const instances=doc.facts.filter(member);
    const manager=instances.find(f=>f.data.manager);
    const cfmKind="network.layer2.cfm-ccm";
    const endpoint=f=>f.kind===cfmKind&&f.kindVersion===1;
    const ccm=document.createElement("select");
    ccm.add(new Option("Av",""));
    ccm.add(new Option("3,3 ms","3.3ms"));
    ccm.add(new Option("10 ms","10ms"));
    ccm.value=doc.facts.find(endpoint)?.data.interval??"";
    function updateCfm(d,owners){
      const previous=new Map(d.facts.filter(endpoint).map(f=>[f.ownerId,f]));
      d.facts=d.facts.filter(f=>!endpoint(f));
      if(!ccm.value)return;
      for(const ownerId of owners){
        const fact=previous.get(ownerId)??{id:"cfm-"+newUuid().replaceAll("-",""),
          kind:cfmKind,kindVersion:1,ownerId,references:[]};
        fact.data={interval:ccm.value};
        d.facts.push(fact);
      }
    }
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="MRP · redundant Ethernet-ring";
    panel.append(title);box.append(panel);
    if(manager)paragraph(panel,"Nuvarande ringansvarig är "+manager.ownerId+".");
    const continuity=document.createElement("label");
    continuity.append("Ethernet CFM · CCM-intervall på båda ringportarna",ccm);
    panel.append(continuity);
    if(manager)action(panel,"Spara bara CFM för befintlig ring",()=>changeSource(d=>{
      updateCfm(d,d.facts.filter(member).map(f=>f.ownerId));
    }));
    paragraph(panel,"Välj 3–50 switchar i en sluten ring. När du sparar blir "+source.id+
      " ringansvarig. Övriga valda switchar blir klienter.");
    const domain=document.createElement("input");
    domain.type="number";domain.min="1";domain.max="65535";domain.required=true;
    domain.value=String(manager?.data.domain??1);
    const profile=document.createElement("select");
    for(const ms of [10,30,200,500])profile.add(new Option(ms+" ms",String(ms)));
    profile.value=String(manager?.data.recoveryMs??200);
    for(const [name,field] of [["Domän",domain],["Återställningsprofil",profile]]){
      const label=document.createElement("label");
      label.append(name,field);panel.append(label);
    }
    const choices=[];
    for(const node of doc.elements){
      if(node.kind!=="network.device"||node.properties.binding?.nedType!=="inet.node.ethernet.EthernetSwitch")continue;
      const label=document.createElement("label");
      const input=document.createElement("input");
      input.type="checkbox";input.disabled=node.id===source.id;
      input.checked=input.disabled||!instances.length||instances.some(f=>f.ownerId===node.id);
      label.append(input," "+(node.properties.label||node.id)+(input.disabled?" (MRM)":""));
      panel.append(label,document.createElement("br"));
      choices.push([node.id,input]);
    }
    action(panel,"Spara MRP-ring",()=>{
      if(!domain.reportValidity())return;
      const selected=new Set(choices.filter(([,input])=>input.checked).map(([id])=>id));
      if(selected.size<3||selected.size>50)throw Error("Välj 3–50 switchar.");
      return changeSource(d=>{
        if(d.facts.some(f=>f.kind==="network.layer2.stp.instance"&&selected.has(f.ownerId)))
          throw Error("STP och MRP kan inte styra samma switch.");
        const type="inet.linklayer.configurator.common.L2NetworkConfigurator";
        const configs=d.elements.filter(e=>e.properties?.binding?.nedType===type);
        if(configs.length>1||configs.some(e=>e.properties.binding.nedName!=="l2NetworkConfigurator"))
          throw Error("MRP kräver en enda L2-konfigurator med namnet l2NetworkConfigurator.");
        if(!configs.length)d.elements.push({id:"l2-"+newUuid().replaceAll("-",""),
          kind:"network.device",properties:{binding:{engine:"inet",nedType:type,
            nedName:"l2NetworkConfigurator",gateSizes:{},parameters:{}}}});
        updateCfm(d,selected);
        const previous=new Map(d.facts.filter(member).map(f=>[f.ownerId,f]));
        d.facts=d.facts.filter(f=>!member(f));
        for(const ownerId of selected){
          const fact=previous.get(ownerId)??{id:"mrp-"+newUuid().replaceAll("-",""),
            kind,kindVersion:1,ownerId,references:[]};
          fact.data={manager:ownerId===source.id,domain:domain.valueAsNumber,recoveryMs:Number(profile.value)};
          d.facts.push(fact);
        }
      });
    });
    if(instances.length)action(panel,"Ta bort hela MRP-ringen",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!member(f)&&!endpoint(f));
    }));
  }

  function timingTreeEditor(box,source){
    const kind="network.layer2.gptp";
    const member=f=>f.kind===kind&&f.kindVersion===1;
    const doc=state.document;
    const switches=doc.elements.filter(e=>e.kind==="network.device"&&
      e.properties.binding?.nedType==="inet.node.ethernet.EthernetSwitch");
    const selected=new Set(doc.facts.filter(member).map(f=>f.ownerId));
    const clock=doc.facts.find(f=>member(f)&&f.data.grandmaster);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="gPTP · IEEE 802.1AS";
    panel.append(title);
    box.append(panel);
    const info=document.createElement("p");
    info.textContent=(clock?"Huvudklocka nu är "+clock.ownerId+". ":"")+
      "Välj minst två switchar i ett sammanhängande träd utan slingor. "+
      "Den markerade switchen blir huvudklocka när du sparar. Maximal simuleringstid är 9 200 s.";
    panel.append(info);
    const choices=[];
    for(const node of switches){
      const label=document.createElement("label");
      const input=document.createElement("input");
      input.type="checkbox";
      input.checked=node.id===source.id||!selected.size||selected.has(node.id);
      input.disabled=node.id===source.id;
      label.append(input," "+(node.properties.label||node.id)+(input.disabled?" (huvudklocka)":""));
      panel.append(label,document.createElement("br"));
      choices.push([node.id,input]);
    }
    action(panel,"Spara gPTP-träd",()=>{
      const ids=choices.filter(([,input])=>input.checked).map(([id])=>id);
      if(ids.length<2)throw Error("Välj minst två switchar.");
      return changeSource(d=>{
        const prior=new Map(d.facts.filter(member).map(f=>[f.ownerId,f]));
        d.facts=d.facts.filter(f=>!member(f));
        for(const ownerId of ids){
          const fact=prior.get(ownerId)??{id:"gptp-"+newUuid().replaceAll("-",""),
            kind,kindVersion:1,ownerId,references:[]};
          fact.data={grandmaster:ownerId===source.id};
          d.facts.push(fact);
        }
      });
    });
    if(selected.size)action(panel,"Ta bort hela gPTP-trädet",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!member(f));
    }));
  }

  function spanningTreeEditor(box,source){
    const kind="network.layer2.stp.instance";
    const isInstance=f=>f.kind===kind&&f.kindVersion===1;
    const instances=state.document.facts.filter(isInstance);
    const current=instances.find(f=>f.ownerId===source.id);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="Spanning Tree";
    panel.append(title);
    box.append(panel);
    const info=document.createElement("p");
    panel.append(info);
    const params=source.properties.binding.parameters||{};
    if("hasStp" in params||"spanningTreeProtocol" in params){
      info.textContent="Switchens protokoll styrs direkt av NED-parametrarna.";
      return;
    }
    info.textContent="Klassisk STP använder två fördröjningar på normalt 15 s innan en port kan vidarebefordra trafik. Anpassa mättid och simuleringstid vid behov.";
    const choice=document.createElement("select");
    choice.setAttribute("aria-label","Spanning Tree-protokoll");
    choice.add(new Option("STP (IEEE 802.1D)","stp"));
    choice.add(new Option("RSTP (IEEE 802.1w)","rstp"));
    choice.value=current?.data.protocol??"stp";
    panel.append(choice);
    action(panel,current?"Ändra på vald switch":"Aktivera på vald switch",()=>changeSource(d=>{
      const fact=d.facts.find(f=>isInstance(f)&&f.ownerId===source.id);
      if(fact){
        fact.data.protocol=choice.value;
        return;
      }
      const configType="inet.linklayer.configurator.common.L2NetworkConfigurator";
      const configs=d.elements.filter(e=>e.properties?.binding?.nedType===configType);
      if(configs.length>1||configs.some(e=>e.properties.binding.nedName!=="l2NetworkConfigurator"))
        throw Error("Kontrollera att det finns en enda L2-konfigurator med namnet l2NetworkConfigurator.");
      d.inetOverrides??={status:"NOT_SEMANTICALLY_BOUND",settings:[]};
      const settings=d.inetOverrides.settings??=[];
      const llc=settings.filter(s=>s.path.toLowerCase()==="llc.typename");
      if(llc.length>1||llc.some(s=>s.scope!=="pattern"||s.pattern!=="**"||s.value!=="Ieee8022Llc"))
        throw Error("STP kräver Ieee8022Llc i hela nätet. Befintliga LLC-val har behållits.");
      if(!configs.length)d.elements.push({
        id:"l2-"+newUuid().replaceAll("-",""),kind:"network.device",
        properties:{binding:{engine:"inet",nedType:configType,nedName:"l2NetworkConfigurator",
          gateSizes:{},parameters:{}}}
      });
      if(!llc.length)settings.push({scope:"pattern",pattern:"**",path:"llc.typename",value:"Ieee8022Llc"});
      d.facts.push({id:"stp-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
        ownerId:source.id,data:{protocol:choice.value},references:[]});
    }));
    if(current&&instances.length>1)
      action(panel,"Byt protokoll på alla "+instances.length+" STP/RSTP-switchar",()=>changeSource(d=>{
        for(const fact of d.facts.filter(isInstance))fact.data.protocol=choice.value;
      }));
  }

  function bfdEditor(box,host){
    const kind="network.protocol.bfd";
    const sessions=state.document.facts.filter(f=>f.kind===kind&&f.kindVersion===1);
    const current=sessions.find(f=>f.ownerId===host.id);
    const other=current?.references.find(r=>r.role==="peer")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="BFD · UDP 3784";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    const peer=field("Direktansluten granne",document.createElement("select"));
    const ports=new Map(state.document.elements.filter(e=>e.kind==="network.interface")
      .map(e=>[e.id,e.parentId]));
    const neighbors=new Set();
    for(const link of state.document.relations.filter(r=>r.kind==="network.physical-link")){
      const a=ports.get(link.sourceId),b=ports.get(link.targetId);
      if(a===host.id)neighbors.add(b);
      if(b===host.id)neighbors.add(a);
    }
    for(const e of state.document.elements){
      if(e.id!==host.id&&neighbors.has(e.id)&&e.properties?.binding?.nedType==="inet.node.inet.StandardHost"
          &&!sessions.some(f=>f.ownerId===e.id&&e.id!==other))peer.add(new Option(e.id,e.id));
    }
    if(current){
      peer.value=other;peer.disabled=true;
      action(panel,"Ta bort BFD på båda värdarna",()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>!(f.kind===kind&&f.kindVersion===1&&
          (f.id===current.id||(f.ownerId===other&&f.references.some(r=>r.targetId===host.id)))));
      }));
    }
    if(!peer.value){paragraph(panel,"Anslut en ledig StandardHost direkt för BFD.");return;}
    function settings(label,data,id){
      paragraph(panel,label);
      function number(text,min,max,value){
        const input=field(text,document.createElement("input"));
        Object.assign(input,{type:"number",min,max,step:1,required:true,value});
        return input;
      }
      const fields={
        discriminator:number("Lokalt sessions-ID",1,2147483647,data?.discriminator??id),
        intervalMs:number("Intervall vid Up (ms)",50,1000,data?.intervalMs??300),
        multiplier:number("Detektionsmultiplikator",2,255,data?.multiplier??3),
        pauseSecond:number("Pausa sändning vid sekund (0 för ingen paus)",0,86400,data?.pauseSecond??0),
        resumeSecond:number("Återuppta vid sekund",0,86400,data?.resumeSecond??0)
      };
      return ()=>{
        const result={};
        for(const [key,input] of Object.entries(fields)){
          if(!input.reportValidity())return null;
          result[key]=input.valueAsNumber;
        }
        if((result.pauseSecond||result.resumeSecond)&&
            (!result.pauseSecond||result.resumeSecond<=result.pauseSecond))
          throw Error("Ange 0 i båda fälten eller en sluttid efter pausens början.");
        return result;
      };
    }
    const local=settings("Denna värd",current?.data,101);
    const remote=settings("Grannen",sessions.find(f=>f.ownerId===other)?.data,202);
    action(panel,current?"Uppdatera BFD":"Skapa BFD på båda värdarna",()=>{
      const a=local(),b=remote();
      if(!a||!b)return;
      return changeSource(d=>{
        for(const [ownerId,targetId,data] of [[host.id,peer.value,a],[peer.value,host.id,b]]){
          const existing=d.facts.find(f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===ownerId);
          if(existing)existing.data=data;
          else d.facts.push({id:"bfd-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
            ownerId,data,references:[{role:"peer",targetId}]});
        }
      });
    });
  }

  function ssdpEditor(box,host){
    const responder="network.service.ssdp-responder",lookup="network.traffic.ssdp-search";
    const current=state.document.facts.find(f=>f.ownerId===host.id&&f.kindVersion===1&&
      [responder,lookup].includes(f.kind));
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="SSDP · 239.255.255.250 · UDP 1900";
    panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");
      row.textContent=label;control.className="control";
      row.append(control);panel.append(row);return control;
    }
    const role=field("Roll",document.createElement("select"));
    role.add(new Option("UPnP-enhet",responder));
    role.add(new Option("Sök efter enheter",lookup));
    role.value=current?.kind??responder;
    const name=field("Enhets-ID eller sökmål",document.createElement("input"));
    name.required=true;
    const start=field("Sökstart",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    const mx=field("Svarsfönster MX (s)",document.createElement("input"));
    Object.assign(mx,{type:"number",required:true,min:1,max:5,value:current?.data.mxSeconds??2});
    const port=field("Annonserad HTTP-port",document.createElement("input"));
    Object.assign(port,{type:"number",required:true,min:1,max:65535,value:current?.data.descriptionPort??80});
    function updateRole(){
      const search=role.value===lookup;
      start.parentElement.hidden=mx.parentElement.hidden=!search;
      port.parentElement.hidden=search;
      name.value=current?.kind===role.value?current.data.target:
        (search?"upnp:rootdevice":"uuid:"+newUuid());
    }
    role.addEventListener("change",updateRole);updateRole();
    paragraph(panel,"Sök med upnp:rootdevice eller kopiera enhetens UUID inklusive prefixet uuid:.");
    action(panel,current?"Uppdatera SSDP":"Lägg till SSDP",()=>{
      if(!name.reportValidity())return;
      const data={target:name.value.trim().toLowerCase()};
      if(role.value===lookup){
        if(!mx.reportValidity())return;
        if(!start.value.trim())throw Error("Ange sökstart.");
        data.startTime=start.value.trim();
        data.mxSeconds=mx.valueAsNumber;
      }else{
        if(!port.reportValidity())return;
        data.descriptionPort=port.valueAsNumber;
      }
      return changeSource(d=>{
        const fact={id:current?.id??"ssdp-"+newUuid().replaceAll("-",""),
          kind:role.value,kindVersion:1,ownerId:host.id,data,references:[]};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    });
    if(current)action(panel,"Ta bort SSDP",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
  }

  function llmnrEditor(box,host){
    const responder="network.service.llmnr-responder",lookup="network.traffic.llmnr-lookup";
    const current=state.document.facts.find(f=>f.ownerId===host.id&&f.kindVersion===1&&
      [responder,lookup].includes(f.kind));
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="LLMNR · 224.0.0.252 · UDP 5355";
    panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");
      row.textContent=label;control.className="control";
      row.append(control);panel.append(row);return control;
    }
    const role=field("Roll",document.createElement("select"));
    role.add(new Option("Svara med värdens IPv4-adress",responder));
    role.add(new Option("Slå upp ett namn",lookup));
    role.value=current?.kind??responder;
    const name=field("Kort värdnamn utan domän",document.createElement("input"));
    name.value=current?.data.hostLabel??"printer";
    name.required=true;name.maxLength=63;
    name.pattern="[A-Za-z0-9](?:[A-Za-z0-9\\x2d]{0,61}[A-Za-z0-9])?";
    const start=field("Första fråga",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    function updateRole(){start.parentElement.hidden=role.value!==lookup;}
    role.addEventListener("change",updateRole);updateRole();
    paragraph(panel,"Använd samma namn på två värdar i samma lokala nät. Klienten gör högst tre försök med 250 ms mellanrum.");
    action(panel,current?"Uppdatera LLMNR":"Lägg till LLMNR",()=>{
      if(!name.reportValidity())return;
      const data={hostLabel:name.value.toLowerCase()};
      if(role.value===lookup){
        if(!start.value.trim())throw Error("Ange starttid för uppslagningen.");
        data.startTime=start.value.trim();
      }
      return changeSource(d=>{
        const fact={id:current?.id??"llmnr-"+newUuid().replaceAll("-",""),
          kind:role.value,kindVersion:1,ownerId:host.id,data,references:[]};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    });
    if(current)action(panel,"Ta bort LLMNR",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
  }

  function mdnsEditor(box,host){
    const responder="network.service.mdns-responder",lookup="network.traffic.mdns-lookup";
    const current=state.document.facts.find(f=>f.ownerId===host.id&&f.kindVersion===1&&
      [responder,lookup].includes(f.kind));
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="mDNS · 224.0.0.251 · UDP 5353";
    panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");
      row.textContent=label;control.className="control";
      row.append(control);panel.append(row);return control;
    }
    const role=field("Roll",document.createElement("select"));
    role.add(new Option("Svara med värdens IPv4-adress",responder));
    role.add(new Option("Slå upp ett namn",lookup));
    role.value=current?.kind??responder;
    const name=field("Värdnamn utan .local",document.createElement("input"));
    name.value=current?.data.hostLabel??"printer";
    name.required=true;name.maxLength=63;
    name.pattern="[A-Za-z0-9](?:[A-Za-z0-9\\x2d]{0,61}[A-Za-z0-9])?";
    const start=field("Första fråga",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    function updateRole(){start.parentElement.hidden=role.value!==lookup;}
    role.addEventListener("change",updateRole);updateRole();
    paragraph(panel,"Använd samma namn på två värdar i samma lokala nät. Klienten gör högst tre försök under sju sekunder.");
    action(panel,current?"Uppdatera mDNS":"Lägg till mDNS",()=>{
      if(!name.reportValidity())return;
      const data={hostLabel:name.value.toLowerCase()};
      if(role.value===lookup){
        if(!start.value.trim())throw Error("Ange starttid för uppslagningen.");
        data.startTime=start.value.trim();
      }
      return changeSource(d=>{
        const fact={id:current?.id??"mdns-"+newUuid().replaceAll("-",""),
          kind:role.value,kindVersion:1,ownerId:host.id,data,references:[]};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    });
    if(current)action(panel,"Ta bort mDNS",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
  }

  function rtpEditor(box,host){
    const server="network.service.rtp-receiver",client="network.traffic.rtp-pcmu";
    const netflow="network.traffic.rtp-netflow9-pcmu";
    const ipfix="network.traffic.rtp-ipfix-pcmu";
    const feedback="network.traffic.rtp-rtcp-pcmu";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      ([client,feedback,ipfix,netflow].includes(f.kind)&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="RTP · PCMU · 20 ms · UDP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"rtp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna sändare innan du tar bort mottagaren.");
      else action(panel,"Ta bort RTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    if(!current||current.kind===server){
      const listen=port("Mottagarport",current?.data.localPort??5004);
      action(panel,current?"Uppdatera RTP-mottagare":"Skapa RTP-mottagare",()=>{
        if(listen.reportValidity())return save(server,{localPort:listen.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en RTP-mottagare på en annan värd för att ta emot ljudpaket.");return;}
    const peer=field("RTP-mottagare",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · UDP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Sändarport",current?.data.localPort??5006);
    const start=field("Första paketet",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    const count=port("Antal paket (50 per sekund)",current?.data.packetCount??250);
    count.max=30000;
    const mode=field("Rapportering",document.createElement("select"));
    mode.add(new Option("Ingen",client));
    mode.add(new Option("RTCP",feedback));
    mode.add(new Option("IPFIX · mottagaren exporterar till sändaren",ipfix));
    mode.add(new Option("NetFlow v9 · mottagaren exporterar till sändaren",netflow));
    mode.value=current?.kind??client;
    const src=port("Rapportport på sändaren",current?.data.senderControlPort??5007);
    const dst=port("Rapportport på mottagaren",current?.data.receiverControlPort??5005);
    const interval=port("Rapportintervall i sekunder",current?.data.reportSeconds??5);
    interval.max=60;
    const domain=port("IPFIX Observation Domain ID",current?.data.observationDomain??1);
    const sourceId=port("NetFlow Source ID",current?.data.netflowSourceId??1);
    sourceId.max=domain.max=2147483647;
    function toggleReports(){
      for(const control of [src,dst,interval])control.disabled=mode.value===client;
      sourceId.parentElement.hidden=mode.value!==netflow;
      domain.parentElement.hidden=mode.value!==ipfix;
    }
    mode.addEventListener("change",()=>{
      src.value=mode.value===netflow?2055:mode.value===ipfix?4739:5007;
      dst.value=[ipfix,netflow].includes(mode.value)?51000:5005;
      toggleReports();
    });
    toggleReports();
    paragraph(panel,"G.711 μ-law, 8 kHz. Mottagaren mäter jitter och luckor i sekvensen.");
    action(panel,current?"Uppdatera RTP-sändare":"Skapa RTP-sändare",()=>{
      if(!local.reportValidity()||!count.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj mottagare och ange starttid.");
      const data={localPort:local.valueAsNumber,packetCount:count.valueAsNumber,startTime:start.value.trim()};
      if(mode.value!==client){
        if(![src,dst,interval].every(el=>el.reportValidity()))return;
        if(src.valueAsNumber===data.localPort||dst.valueAsNumber===servers.find(f=>f.ownerId===peer.value).data.localPort)
          throw Error("RTP och rapportering behöver olika portar på samma värd.");
        Object.assign(data,{senderControlPort:src.valueAsNumber,receiverControlPort:dst.valueAsNumber,
          reportSeconds:interval.valueAsNumber});
      }
      if(mode.value===ipfix){
        if(!domain.reportValidity())return;
        data.observationDomain=domain.valueAsNumber;
      }
      if(mode.value===netflow){
        if(!sourceId.reportValidity())return;
        data.netflowSourceId=sourceId.valueAsNumber;
      }
      return save(mode.value,data,
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function sipEditor(box,host){
    const server="network.service.sip-server",client="network.traffic.sip-options";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="SIP · OPTIONS · UDP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"sip-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort SIP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    if(current?.kind!==client){
      const listen=port("Serverport",current?.data.localPort??5060);
      const mode=field("Svar på OPTIONS",document.createElement("select"));
      mode.add(new Option("200 OK","ok"));
      mode.add(new Option("503 Service Unavailable","busy"));
      mode.add(new Option("Inget svar","silent"));
      mode.value=current?.data.respond===false?"silent":current?.data.available===false?"busy":"ok";
      action(panel,current?"Uppdatera SIP-server":"Skapa SIP-server",()=>{
        if(listen.reportValidity())return save(server,{localPort:listen.valueAsNumber,
          available:mode.value==="ok",respond:mode.value!=="silent"},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en SIP-server på en annan värd för att kontrollera tjänstens tillgänglighet.");return;}
    const peer=field("SIP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · UDP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Första OPTIONS",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"För att se timeout vid uteblivet svar behövs minst 32 sekunder efter start.");
    action(panel,current?"Uppdatera SIP-klient":"Skapa SIP-klient",()=>{
      if(!local.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function smtpEditor(box,host){
    const server="network.service.smtp-server",client="network.traffic.smtp-send";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="SMTP · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"smtp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort SMTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    function textField(label,value,limit){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{value,required:true,maxLength:limit});
      return input;
    }
    const mailbox=textField("Mottagaradress",current?.data.mailbox??"ops@example.test",254);
    mailbox.type="email";
    if(current?.kind!==client){
      const listen=port("Serverport",current?.data.localPort??25);
      action(panel,current?"Uppdatera SMTP-server":"Skapa SMTP-server",()=>{
        if(listen.reportValidity()&&mailbox.reportValidity())
          return save(server,{localPort:listen.valueAsNumber,mailbox:mailbox.value},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en SMTP-server på en annan värd för att simulera ett meddelande.");return;}
    const peer=field("SMTP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    const sender=textField("Avsändare",current?.data.senderAddress??"monitor@example.test",254);
    sender.type="email";
    const message=textField("Meddelande (ASCII)",current?.data.messageText??"Link restored",900);
    message.pattern="[ -~]{1,900}";
    paragraph(panel,"En annan mottagaradress än serverns ger 550. Ett simulerat meddelande per server.");
    action(panel,current?"Uppdatera SMTP-klient":"Skapa SMTP-klient",()=>{
      if(![local,mailbox,sender,message].every(el=>el.reportValidity()))return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,mailbox:mailbox.value,senderAddress:sender.value,
        messageText:message.value,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function mqttEditor(box,host){
    const server="network.service.mqtt-broker",client="network.traffic.mqtt-publish";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="MQTT 3.1.1 · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"mqtt-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort brokern.");
      else action(panel,"Ta bort MQTT",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    if(current?.kind!==client){
      const listen=port("Brokerport",current?.data.localPort??1883);
      action(panel,current?"Uppdatera MQTT-broker":"Skapa MQTT-broker",()=>{
        if(listen.reportValidity())return save(server,{localPort:listen.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en MQTT-broker på en annan värd för att publicera data.");return;}
    const peer=field("MQTT-broker",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    function textField(label,value,limit){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{value,required:true,maxLength:limit});
      return input;
    }
    const id=textField("Klient-ID",current?.data.clientId??"Sensor01",23);
    const topic=textField("Publiceringsämne (QoS 1)",current?.data.topic??"office/temp",128);
    const sub=textField("Prenumeration (QoS 0)",current?.data.subscription??"office/temp",128);
    const payload=textField("Meddelande (ASCII)",current?.data.payload??"21.5",2048);
    paragraph(panel,"Brokern kvitterar publiceringen och skickar tillbaka meddelandet vid exakt ämnesmatchning.");
    action(panel,current?"Uppdatera MQTT-klient":"Skapa MQTT-klient",()=>{
      if(![local,id,topic,sub,payload].every(el=>el.reportValidity()))return;
      if(!peer.value||!start.value.trim())throw Error("Välj broker och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,clientId:id.value,topic:topic.value,
        subscription:sub.value,payload:payload.value,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function modbusEditor(box,host){
    const server="network.service.modbus-server",client="network.traffic.modbus-read";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="Modbus TCP · FC03";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"modbus-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort Modbus",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    const address=port("Startadress (nollbaserad)",current?.data.registerAddress??100);
    address.min=0;
    if(current?.kind!==client){
      const values=field("Registervärden i adressordning",document.createElement("input"));
      values.value=current?.data.registerValues??"215,480,1050,1";
      const listen=port("Serverport",current?.data.localPort??502);
      action(panel,current?"Uppdatera Modbus-server":"Skapa Modbus-server",()=>{
        if(!listen.reportValidity()||!address.reportValidity())return;
        const registers=values.value.split(",").map(v=>v.trim());
        if(registers.length>125||registers.some(v=>!/^\d{1,5}$/.test(v)||Number(v)>65535)
            ||address.valueAsNumber+registers.length>65536)
          throw Error("Ange 1–125 kommaseparerade heltal inom 0–65535 och kontrollera startadressen.");
        return save(server,{localPort:listen.valueAsNumber,registerAddress:address.valueAsNumber,
          registerValues:registers.join(",")},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en Modbus-server på en annan värd för att läsa register.");return;}
    const peer=field("Modbus-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    const quantity=port("Antal register",current?.data.quantity??2);
    quantity.max=125;
    paragraph(panel,"En läsning utanför serverns registerområde ger undantagskod 02.");
    action(panel,current?"Uppdatera Modbus-klient":"Skapa Modbus-klient",()=>{
      if(![local,address,quantity].every(el=>el.reportValidity()))return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,registerAddress:address.valueAsNumber,
        quantity:quantity.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function coapEditor(box,host){
    const server="network.service.coap-server",client="network.traffic.coap-get";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="CoAP · GET · UDP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"coap-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort CoAP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    const path=field("Sökväg",document.createElement("input"));
    path.value=current?.data.path??"/sensors/temp";
    path.required=true;path.maxLength=256;
    function validPath(){
      if(!/^[/](?:[a-zA-Z0-9._~-]+(?:[/][a-zA-Z0-9._~-]+)*)?$/.test(path.value))throw Error("Ange en sökväg som /sensors/temp");
      return path.value;
    }
    if(current?.kind!==client){
      const text=field("Resursvärde (ASCII)",document.createElement("input"));
      text.value=current?.data.resourceText??"21.5";
      text.required=true;text.maxLength=1024;text.pattern="[ -~]{1,1024}";
      const listen=port("Serverport",current?.data.localPort??5683);
      action(panel,current?"Uppdatera CoAP-server":"Skapa CoAP-server",()=>{
        if(listen.reportValidity()&&text.reportValidity())return save(server,
          {localPort:listen.valueAsNumber,path:validPath(),resourceText:text.value},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en CoAP-server på en annan värd för att hämta en resurs.");return;}
    const peer=field("CoAP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · UDP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Första GET",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"Okänd sökväg ger 4.04. Vid uteblivet svar tar det 62–93 simulerade sekunder innan klienten ger upp.");
    action(panel,current?"Uppdatera CoAP-klient":"Skapa CoAP-klient",()=>{
      if(!local.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,path:validPath(),startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function ftpEditor(box,host){
    const server="network.service.ftp-server",client="network.traffic.ftp-retr";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="FTP · EPSV · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"ftp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort FTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    const path=field("Sökväg",document.createElement("input"));
    path.value=current?.data.path??"/index.txt";
    path.required=true;path.maxLength=256;
    function validPath(){
      if(!/^[/][a-zA-Z0-9._~/-]{0,255}$/.test(path.value))throw Error("Ange en sökväg som /index.txt");
      return path.value;
    }
    if(current?.kind!==client){
      const passive=port("Passiv dataport",current?.data.dataPort??50010);
      const size=port("Filstorlek i byte",current?.data.bodyBytes??32768);
      size.min=0;size.max=262144;
      const listen=port("Kontrollport",current?.data.localPort??21);
      action(panel,current?"Uppdatera FTP-server":"Skapa FTP-server",()=>{
        if(passive.reportValidity()&&listen.reportValidity()&&size.reportValidity())return save(server,
          {localPort:listen.valueAsNumber,dataPort:passive.valueAsNumber,path:validPath(),bodyBytes:size.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en FTP-server på en annan värd för att hämta en resurs.");return;}
    const peer=field("FTP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const dataPort=port("Källport för data",current?.data.dataPort??50001);
    const local=port("Källport för kontroll",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"En annan sökväg än serverns ger 550. En hämtning per server.");
    action(panel,current?"Uppdatera FTP-klient":"Skapa FTP-klient",()=>{
      if(!dataPort.reportValidity()||!local.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,dataPort:dataPort.valueAsNumber,path:validPath(),startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function ldapEditor(box,host){
    const server="network.service.ldap-server",client="network.traffic.ldap-search";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="LDAPv3 · anonym bindning · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"ldap-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort LDAP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    const dn=field("Postens DN eller klientens sökbas",document.createElement("input"));
    dn.value=current?.data.baseDn??"cn=router,dc=lab,dc=test";
    dn.required=true;dn.maxLength=48;
    if(current?.kind!==client){
      const text=field("Beskrivning (ASCII)",document.createElement("input"));
      text.value=current?.data.description??"Branch router";
      text.required=true;text.maxLength=40;text.pattern="[ -~]{1,40}";
      const listen=port("Serverport",current?.data.localPort??389);
      action(panel,current?"Uppdatera LDAP-server":"Skapa LDAP-server",()=>{
        if(listen.reportValidity()&&text.reportValidity()&&dn.reportValidity())return save(server,
          {localPort:listen.valueAsNumber,baseDn:dn.value,description:text.value},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en LDAP-server på en annan värd för att slå upp en katalogpost.");return;}
    const peer=field("LDAP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"En okänd sökbas ger LDAP-kod 32 (noSuchObject). En uppslagning per server.");
    action(panel,current?"Uppdatera LDAP-klient":"Skapa LDAP-klient",()=>{
      if(!local.reportValidity()||!dn.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,baseDn:dn.value,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function telnetEditor(box,host){
    const server="network.service.telnet-server",client="network.traffic.telnet-session";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="Telnet · NVT · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"telnet-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort Telnet",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    function textField(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{value,required:true,maxLength:256,pattern:"[ -~]{1,256}"});
      return input;
    }
    if(current?.kind!==client){
      const banner=textField("Välkomsttext (ASCII)",current?.data.banner??"Sim terminal");
      const listen=port("Serverport",current?.data.localPort??23);
      action(panel,current?"Uppdatera Telnet-server":"Skapa Telnet-server",()=>{
        if(listen.reportValidity()&&banner.reportValidity())return save(server,
          {localPort:listen.valueAsNumber,banner:banner.value},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en Telnet-server på en annan värd för att simulera en terminalsession.");return;}
    const peer=field("Telnet-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    const line=textField("Textrad (ASCII)",current?.data.lineText??"Hello Sim");
    const echo=field("Acceptera fjärreko",document.createElement("input"));
    echo.type="checkbox";echo.checked=current?.data.remoteEcho??true;
    paragraph(panel,"Texten skickas i klartext i simuleringen. Inga kommandon körs.");
    action(panel,current?"Uppdatera Telnet-klient":"Skapa Telnet-klient",()=>{
      if(!local.reportValidity()||!line.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,lineText:line.value,remoteEcho:echo.checked,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function httpEditor(box,host){
    const server="network.service.http-server",client="network.traffic.http-get";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id&&
      !facts.some(c=>c.id!==current?.id&&c.references.some(r=>r.targetId===f.ownerId)));
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="HTTP · GET · TCP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"http-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort HTTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    const path=field("Sökväg",document.createElement("input"));
    path.value=current?.data.path??"/index.txt";
    path.required=true;path.maxLength=256;
    function validPath(){
      if(!/^[/][a-zA-Z0-9._~/-]{0,255}$/.test(path.value))throw Error("Ange en sökväg som /index.txt");
      return path.value;
    }
    if(current?.kind!==client){
      const size=port("Svarsstorlek i byte",current?.data.bodyBytes??32768);
      size.min=0;size.max=262144;
      const listen=port("Serverport",current?.data.localPort??80);
      action(panel,current?"Uppdatera HTTP-server":"Skapa HTTP-server",()=>{
        if(listen.reportValidity()&&size.reportValidity())return save(server,
          {localPort:listen.valueAsNumber,path:validPath(),bodyBytes:size.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en HTTP-server på en annan värd för att hämta en resurs.");return;}
    const peer=field("HTTP-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · TCP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Anslutningstidpunkt",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"En annan sökväg än serverns ger 404. En hämtning per server.");
    action(panel,current?"Uppdatera HTTP-klient":"Skapa HTTP-klient",()=>{
      if(!local.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,path:validPath(),startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function stunEditor(box,host){
    const server="network.service.stun-server",client="network.traffic.stun-binding";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="STUN · Binding · UDP";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"stun-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort STUN",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function port(label,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min:1,max:65535,step:1,required:true,value});
      return input;
    }
    if(current?.kind!==client){
      const listen=port("Serverport",current?.data.localPort??3478);
      action(panel,current?"Uppdatera STUN-server":"Skapa STUN-server",()=>{
        if(listen.reportValidity())return save(server,{localPort:listen.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en STUN-server på en annan värd för att mäta adress och port.");return;}
    const peer=field("STUN-server",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId+" · UDP "+f.data.localPort,f.ownerId));
    if(current)peer.value=target(current);
    const local=port("Klientens källport",current?.data.localPort??50000);
    const start=field("Första förfrågan",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    paragraph(panel,"För att se timeout vid uteblivet svar behövs minst 39,5 sekunder efter start.");
    action(panel,current?"Uppdatera STUN-klient":"Skapa STUN-klient",()=>{
      if(!local.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{localPort:local.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function tftpEditor(box,host){
    const server="network.service.tftp-server",client="network.traffic.tftp-read";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="TFTP · UDP 69 · läsning";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"tftp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort TFTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    const name=field("Filnamn",document.createElement("input"));
    name.maxLength=127;
    name.value=current?.data.fileName??"router.cfg";
    function fileName(){
      if(!name.value.trim()||!/^[ -~]{1,127}$/.test(name.value))
        throw Error("Ange ett filnamn med 1–127 skrivbara ASCII-tecken.");
      return name.value;
    }
    if(current?.kind!==client){
      const text=field("Simulerat filinnehåll (ASCII, max 8192 byte)",document.createElement("textarea"));
      text.maxLength=8192;
      text.value=current?.data.fileText??"hostname branch-01";
      action(panel,current?"Uppdatera TFTP-server":"Skapa TFTP-server",()=>{
        if(!/^[ -~\n]{1,8192}$/.test(text.value))throw Error("Ange ASCII-text med högst 8192 byte.");
        return save(server,{fileName:fileName(),fileText:text.value},[]);
      });
    }
    if(current?.kind===server)return;
    const available=servers.filter(f=>!facts.some(c=>c.id!==current?.id&&target(c)===f.ownerId));
    if(!available.length){paragraph(panel,"För hämtning behövs en ledig TFTP-server på en annan värd.");return;}
    const peer=field("TFTP-server",document.createElement("select"));
    for(const f of available)peer.add(new Option(f.ownerId+" · "+f.data.fileName,f.ownerId));
    if(current)peer.value=target(current);
    const start=field("Starttid",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    action(panel,current?"Uppdatera hämtning":"Hämta med TFTP",()=>{
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{fileName:fileName(),startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function syslogEditor(box,host){
    const server="network.service.syslog-collector",client="network.traffic.syslog-send";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="Syslog · UDP 514";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function number(label,min,max,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min,max,step:1,required:true,value});
      return input;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"syslog-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna sändare innan du tar bort samlaren.");
      else action(panel,"Ta bort Syslog",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    function level(label,value){
      const select=field(label,document.createElement("select"));
      ["Emergency","Alert","Critical","Error","Warning","Notice","Info","Debug"]
        .forEach((name,i)=>select.add(new Option(i+" · "+name,i)));
      select.value=value;
      return select;
    }
    if(current?.kind!==client){
      const threshold=level("Ta emot nivå 0 till och med",current?.data.maxSeverity??7);
      action(panel,current?"Uppdatera samlare":"Skapa loggsamlare",()=>
        save(server,{maxSeverity:Number(threshold.value)},[]));
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en loggsamlare på en annan värd för att skicka loggar.");return;}
    const peer=field("Loggsamlare",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId,f.ownerId));
    if(current)peer.value=target(current);
    const data=current?.data??{};
    const facility=number("Facility (16–23 är local0–local7)",0,23,data.facility??16);
    const severity=level("Allvarlighetsgrad",data.severity??5);
    const message=field("Meddelande (ASCII)",document.createElement("input"));
    message.maxLength=320;message.value=data.messageText??"System ready";
    const count=number("Antal meddelanden, ett per sekund",1,100,data.messageCount??1);
    const start=field("Första sändning",document.createElement("input"));
    start.value=data.startTime??"1s";
    action(panel,current?"Uppdatera sändare":"Skapa Syslog-sändare",()=>{
      if(!facility.reportValidity()||!count.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj samlare och ange starttid.");
      if(!message.value.trim()||!/^[ -~]{1,320}$/.test(message.value))
        throw Error("Ange 1–320 skrivbara ASCII-tecken.");
      return save(client,{facility:facility.valueAsNumber,severity:Number(severity.value),
        messageText:message.value,messageCount:count.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function snmpEditor(box,host){
    const server="network.service.snmp-agent",client="network.traffic.snmp-get";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="SNMPv2c · UDP 161";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function number(label,min,max,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min,max,step:1,required:true,value});
      return input;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"snmp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna övervakare innan du tar bort agenten.");
      else action(panel,"Ta bort SNMP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    if(current?.kind!==client){
      const name=field("Agentens systemnamn",document.createElement("input"));
      name.maxLength=48;name.value=current?.data.systemName??host.id.slice(0,48);
      action(panel,current?"Uppdatera agent":"Skapa SNMP-agent",()=>{
        if(!/^[A-Za-z0-9._-]{1,48}$/.test(name.value))
          throw Error("Använd 1–48 tecken av typen A–Z, a–z, siffror, punkt, bindestreck eller understreck.");
        return save(server,{systemName:name.value},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en SNMP-agent på en annan värd för att läsa sysName och sysUpTime.");return;}
    paragraph(panel,"GET läser sysName.0 och sysUpTime.0 med community public.");
    const peer=field("SNMP-agent",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId,f.ownerId));
    if(current)peer.value=target(current);
    const interval=number("Intervall (sekunder)",1,3600,current?.data.intervalSeconds??2);
    const samples=number("Antal frågor",1,100,current?.data.samples??1);
    const start=field("Första mätning",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    action(panel,current?"Uppdatera SNMP-klient":"Skapa SNMP-klient",()=>{
      if(!samples.reportValidity()||!interval.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj agent och ange starttid.");
      return save(client,{samples:samples.valueAsNumber,intervalSeconds:interval.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

function ntpEditor(box,host){
    const server="network.service.ntp-server",client="network.traffic.ntp-query";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===2)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="NTPv4 · UDP 123";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    function number(label,min,max,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min,max,step:1,required:true,value});
      return input;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"ntp-"+newUuid().replaceAll("-",""),
          kind,kindVersion:kind===server?2:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta anslutna klienter innan du tar bort servern.");
      else action(panel,"Ta bort NTP",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    if(current?.kind!==client){
      const offset=number("Serverns tidsavvikelse (ms)",-60000,60000,current?.data.offsetMs??0);
      action(panel,current?"Uppdatera tidsserver":"Skapa tidsserver",()=>{
        if(offset.reportValidity())return save(server,{offsetMs:offset.valueAsNumber},[]);
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en tidsserver på en annan värd för att mäta tidsskillnaden.");return;}
    const peer=field("Tidsserver",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId,f.ownerId));
    if(current)peer.value=target(current);
    const samples=number("Antal mätningar med 16 s mellanrum",1,16,current?.data.samples??1);
    const start=field("Första mätning",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    action(panel,current?"Uppdatera NTP-klient":"Skapa NTP-klient",()=>{
      if(!samples.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj server och ange starttid.");
      return save(client,{samples:samples.valueAsNumber,startTime:start.value.trim()},
        [{role:"destination",targetId:peer.value}]);
    });
  }

  function sctpEditor(box,host){
    const doc=state.document;
    const clientKind="network.traffic.sctp-association", serverKind="network.service.sctp-echo";
    const endpoints=new Map(), addresses=new Map();
    const ports=new Map(doc.elements.filter(e=>e.kind==="network.interface"&&
      e.properties?.adminState==="up").map(e=>[e.id,e.parentId]));
    for(const fact of doc.facts){
      if(fact.kindVersion!==1)continue;
      if(fact.kind===clientKind||fact.kind===serverKind)endpoints.set(fact.ownerId,fact);
      if(fact.kind==="network.ipv4.address"&&ports.has(fact.ownerId)){
        const owner=ports.get(fact.ownerId);
        addresses.set(owner,addresses.has(owner)?null:fact.data.address);
      }
    }
    const current=endpoints.get(host.id);
    const targetOf=f=>f.references.find(ref=>ref.role==="destination")?.targetId;
    const clientsFor=id=>[...endpoints.values()].filter(f=>f.kind===clientKind&&targetOf(f)===id);
    const panel=document.createElement("fieldset");panel.className="panel-section";
    const title=document.createElement("legend");title.textContent="SCTP över IPv4";
    panel.append(title);box.append(panel);
    if(current?.kind===serverKind){
      paragraph(panel,"Ekoserver · port "+current.data.listenPort+" · "+current.data.streams+" strömmar");
      for(const client of clientsFor(host.id)){
        action(panel,"Redigera klient "+client.ownerId,()=>select({type:"node",id:client.ownerId}));
      }
      return;
    }
    const oldTarget=current&&targetOf(current);
    function removePair(d){
      const ids=new Set([current.id]);
      if(clientsFor(oldTarget).length===1&&endpoints.get(oldTarget)?.kind===serverKind)
        ids.add(endpoints.get(oldTarget).id);
      d.facts=d.facts.filter(f=>!ids.has(f.id));
    }
    if(current)action(panel,"Ta bort SCTP-anslutning",()=>changeSource(removePair));
    const peers=doc.elements.filter(e=>e.id!==host.id&&e.kind==="network.device"&&
      e.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&addresses.get(e.id)&&
      (!endpoints.has(e.id)||endpoints.get(e.id).kind===serverKind));
    if(!addresses.get(host.id)||!peers.length){
      paragraph(panel,"Välj två StandardHost med varsin aktiv IPv4-adress.");return;
    }
    const data=current?.data||{};
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    const peer=field("Ekoserver",document.createElement("select"));
    for(const e of peers)peer.add(new Option((e.properties.label||e.id)+" · "+addresses.get(e.id),e.id));
    if(current)peer.value=oldTarget;
    function integer(label,value,max){
      const input=field(label,document.createElement("input"));
      input.type="number";input.min="1";input.max=String(max);input.required=true;
      input.value=String(value);return input;
    }
    const port=integer("Port",data.destinationPort??5000,65535);
    const streams=integer("Strömmar",data.streams??4,16);
    const count=integer("Antal meddelanden",data.messageCount??12,64);
    const size=integer("Byte per meddelande",data.messageBytes??512,1200);
    const start=field("Starttid",document.createElement("input"));
    start.value=data.startTime??"0.2s";
    const ordered=document.createElement("input");ordered.type="checkbox";
    ordered.checked=data.ordered??true;
    field("Ordnad leverans per ström ",ordered).className="";
    function sync(){
      const server=endpoints.get(peer.value);
      const shared=server&&clientsFor(peer.value).some(f=>f.id!==current?.id);
      port.disabled=streams.disabled=!!shared;
      port.value=server?.data.listenPort??data.destinationPort??5000;
      streams.value=server?.data.streams??data.streams??4;
    }
    sync();peer.addEventListener("change",sync);
    action(panel,current?"Uppdatera SCTP":"Skapa SCTP-anslutning",()=>{
      if(!peer.value||!start.value.trim())throw Error("Välj ekoserver och ange starttid.");
      for(const input of [port,streams,count,size])if(!input.reportValidity())return;
      return changeSource(d=>{
        const target=peer.value;
        if(current&&target!==oldTarget)removePair(d);
        const makeId=()=>"sctp-"+newUuid().replaceAll("-","");
        let server=d.facts.find(f=>f.ownerId===target&&f.kind===serverKind&&f.kindVersion===1);
        if(!server){
          server={id:makeId(),kind:serverKind,kindVersion:1,ownerId:target,references:[]};
          d.facts.push(server);
        }
        server.data={listenPort:Number(port.value),streams:Number(streams.value)};
        let client=current&&d.facts.find(f=>f.id===current.id);
        if(!client){
          client={id:current?.id||makeId(),kind:clientKind,kindVersion:1,ownerId:host.id};
          d.facts.push(client);
        }
        client.references=[{role:"destination",targetId:target}];
        client.data={destinationAddress:addresses.get(target),destinationPort:server.data.listenPort,
          streams:server.data.streams,messageCount:Number(count.value),messageBytes:Number(size.value),
          ordered:ordered.checked,startTime:start.value.trim()};
      });
    });
  }

  function setManetProtocol(d,source,kind,data){
    const shared=["network.routing.gpsr","network.routing.dsdv"];
    const targets=new Set([source.id]);
    for(const fact of d.facts){
      if(fact.kindVersion===1&&shared.includes(fact.kind)&&fact.kind!==kind)
        targets.add(fact.ownerId);
    }
    for(const node of d.elements){
      if(targets.has(node.id))node.properties.binding.nedType="inet.node.inet.ManetRouter";
    }
    for(const fact of d.facts){
      if(!targets.has(fact.ownerId)||fact.kindVersion!==1||
         !(shared.includes(fact.kind)||fact.kind==="network.routing.aodv"))continue;
      fact.kind=kind;fact.data={...data};
      targets.delete(fact.ownerId);
    }
    for(const ownerId of targets)d.facts.push({
      id:"manet-"+newUuid().replaceAll("-",""),kind,kindVersion:1,ownerId,
      data:{...data},references:[]
    });
  }

  function dsdvEditor(box,source){
    const kind="network.routing.dsdv";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===source.id;
    const facts=state.document.facts;
    const current=facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="DSDV · proaktiv routing";
    panel.append(title);box.append(panel);
    paragraph(panel,"Noden lär sig vägar via återkommande HELLO-meddelanden. INET stöder inte fullständiga tabelluppdateringar.");
    const seconds=(text,value,min,max)=>{
      const row=document.createElement("label");
      const input=document.createElement("input");
      input.type="number";input.required=true;input.className="control";
      input.min=String(min);input.max=String(max);input.value=String(value);
      row.append(text,input);panel.append(row);
      return input;
    };
    const hello=seconds("HELLO-intervall (s)",current?.data.helloSeconds??2,1,60);
    const lifetime=seconds("Ruttens livslängd (s)",current?.data.lifetimeSeconds??8,2,600);
    const gpsr=facts.filter(f=>f.kind==="network.routing.gpsr");
    const aodv=facts.some(f=>f.ownerId===source.id&&f.kind==="network.routing.aodv");
    if(gpsr.length)paragraph(panel,"Bytet gäller vald nod och alla GPSR-noder. De får samma tidsinställningar.");
    const save=gpsr.length?"Byt alla GPSR-noder och vald nod till DSDV":
      current?"Uppdatera DSDV":aodv?"Ersätt AODV med DSDV på noden":"Aktivera DSDV";
    action(panel,save,()=>{
      if(!hello.reportValidity()||!lifetime.reportValidity())return;
      if(lifetime.valueAsNumber<=hello.valueAsNumber)
        throw Error("Ruttens livslängd måste överstiga HELLO-intervallet.");
      return changeSource(d=>setManetProtocol(d,source,kind,{
        helloSeconds:hello.valueAsNumber,lifetimeSeconds:lifetime.valueAsNumber
      }));
    });
    if(current)action(panel,"Stäng av DSDV och återgå till AdhocHost",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
      d.elements.find(e=>e.id===source.id).properties.binding.nedType="inet.node.inet.AdhocHost";
    }));
  }

  function gpsrEditor(box,source){
    const kind="network.routing.gpsr";
    const owned=f=>f.ownerId===source.id&&f.kindVersion===1;
    const matches=f=>owned(f)&&f.kind===kind;
    const aodv=f=>owned(f)&&f.kind==="network.routing.aodv";
    const current=state.document.facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="GPSR · geografisk routing";
    panel.append(title);box.append(panel);
    paragraph(panel,"GPSR väljer nästa hopp utifrån nodernas positioner. Använd GPSR på alla deltagande noder.");
    const label=document.createElement("label");
    const graph=document.createElement("select");
    graph.add(new Option("Gabriel Graph (GG)","GG"));
    graph.add(new Option("Relative Neighborhood Graph (RNG)","RNG"));
    graph.value=current?.data.planarization??"GG";
    label.append("Graf för vägval runt hinder",graph);panel.append(label);
    const seconds=(text,value,min,max)=>{
      const row=document.createElement("label");
      const input=document.createElement("input");
      input.type="number";input.required=true;input.className="control";
      input.min=String(min);input.max=String(max);input.value=String(value);
      row.append(text,input);panel.append(row);
      return input;
    };
    const beacon=seconds("Intervall för positionsmeddelanden (s)",current?.data.beaconSeconds??1,1,60);
    const validity=seconds("Grannpostens giltighetstid (s)",current?.data.validitySeconds??5,2,600);
    const replacing=state.document.facts.some(aodv);
    const dsdv=state.document.facts.some(f=>f.kind==="network.routing.dsdv");
    const save=dsdv?"Byt alla DSDV-noder och vald nod till GPSR":
      current?"Uppdatera GPSR":replacing?"Ersätt AODV med GPSR på noden":"Aktivera GPSR";
    action(panel,save,()=>{
      if(!beacon.reportValidity()||!validity.reportValidity())return;
      if(validity.valueAsNumber<2*beacon.valueAsNumber)
        throw Error("Giltighetstiden måste täcka minst två intervall.");
      return changeSource(d=>setManetProtocol(d,source,kind,{
        planarization:graph.value,beaconSeconds:beacon.valueAsNumber,validitySeconds:validity.valueAsNumber
      }));
    });
    if(current)action(panel,"Stäng av GPSR och återgå till AdhocHost",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
      d.elements.find(e=>e.id===source.id).properties.binding.nedType="inet.node.inet.AdhocHost";
    }));
  }

  function aodvEditor(box,source){
    const matches=f=>f.kind==="network.routing.aodv"&&f.kindVersion===1&&f.ownerId===source.id;
    const doc=state.document;
    const current=doc.facts.find(matches);
    const panel=document.createElement("fieldset");
    const title=document.createElement("legend");
    title.textContent="AODV · trådlös routing";
    panel.append(title);box.append(panel);
    if(current)action(panel,"Stäng av AODV",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>!matches(f));
    }));
    const radio=doc.elements.find(e=>e.kind==="network.interface"&&e.parentId===source.id&&
      e.properties.mediaKind==="network.wlan"&&e.properties.adminState==="up"&&
      e.properties.binding?.wlanIndex===0);
    if(!radio||!doc.facts.some(f=>f.kind==="network.ipv4.address"&&f.ownerId===radio.id)){
      paragraph(panel,"Ange en IPv4-adress på en aktiv wlan0-port först.");
      return;
    }
    paragraph(panel,"Noden söker vägar vid behov. Aktivera AODV även på mottagare och mellanliggande noder.");
    const controls=[];
    for(const [key,text,initial,min,max] of [
      ["hello","Skicka HELLO-meddelanden",false],
      ["destinationOnly","Endast målnoden får svara på vägförfrågan",false],
      ["retries","Nya sökförsök",2,1,10],
      ["lifetimeSeconds","Aktiv rutts livslängd (s)",3,3,300]
    ]){
      const label=document.createElement("label");
      const input=document.createElement("input");
      const value=current?.data[key]??initial;
      if(typeof initial==="boolean"){
        input.type="checkbox";input.checked=value;label.append(input," "+text);
      }else{
        input.type="number";input.required=true;input.min=String(min);input.max=String(max);
        input.value=String(value);input.className="control";label.append(text,input);
      }
      panel.append(label,document.createElement("br"));controls.push([key,input]);
    }
    action(panel,current?"Uppdatera AODV":"Aktivera AODV",()=>{
      if(!controls.every(([,input])=>input.reportValidity()))return;
      const data=Object.fromEntries(controls.map(([key,input])=>
        [key,input.type==="checkbox"?input.checked:input.valueAsNumber]));
      return changeSource(d=>{
        const fact=d.facts.find(matches);
        if(fact)fact.data=data;
        else d.facts.push({id:"aodv-"+newUuid().replaceAll("-",""),
          kind:"network.routing.aodv",kindVersion:1,ownerId:source.id,data,references:[]});
      });
    });
  }

  function editorForNode(box,node){
    const source=state.document.elements.find(e=>e.id===node.id);
    if(!source||source.kind==="network.group")return;
    inspectorEditor(box,"visningsnamn",source.properties?.label||source.id,value=>{
      if(!value||value.length>120)throw Error("Visningsnamn måste vara 1–120 tecken.");
      return changeSource(d=>{
        d.elements.find(e=>e.id===source.id).properties.label=value;
      });
    });
    if(source.properties?.binding?.nedType==="inet.node.inet.AdhocHost")
      runBoundEditor("aodvEditor",()=>aodvEditor(box,source));
    if(["inet.node.inet.AdhocHost","inet.node.inet.ManetRouter"].includes(source.properties?.binding?.nedType)){
      runBoundEditor("gpsrEditor",()=>gpsrEditor(box,source));
      runBoundEditor("dsdvEditor",()=>dsdvEditor(box,source));
    }
    if(source.kind==="network.device"&&source.properties?.binding?.nedType==="inet.node.ethernet.EthernetSwitch"){
      runBoundEditor("spanningTreeEditor",()=>spanningTreeEditor(box,source));
      runBoundEditor("mrpEditor",()=>mrpEditor(box,source));
      runBoundEditor("timingTreeEditor",()=>timingTreeEditor(box,source));
    }
    if(source.kind==="network.device"&&source.properties?.binding?.nedType==="inet.node.inet.StandardHost")
      {runBoundEditor("sctpEditor",()=>sctpEditor(box,source));
       runBoundEditor("ntpEditor",()=>ntpEditor(box,source));
       runBoundEditor("snmpEditor",()=>snmpEditor(box,source));
       runBoundEditor("syslogEditor",()=>syslogEditor(box,source));
       runBoundEditor("tftpEditor",()=>tftpEditor(box,source));
       runBoundEditor("stunEditor",()=>stunEditor(box,source));
       runBoundEditor("httpEditor",()=>httpEditor(box,source));
       runBoundEditor("telnetEditor",()=>telnetEditor(box,source));
       runBoundEditor("ldapEditor",()=>ldapEditor(box,source));
       runBoundEditor("ftpEditor",()=>ftpEditor(box,source));
       runBoundEditor("coapEditor",()=>coapEditor(box,source));
       runBoundEditor("modbusEditor",()=>modbusEditor(box,source));
       runBoundEditor("mqttEditor",()=>mqttEditor(box,source));
       runBoundEditor("smtpEditor",()=>smtpEditor(box,source));
       runBoundEditor("sipEditor",()=>sipEditor(box,source));
       runBoundEditor("rtpEditor",()=>rtpEditor(box,source));
       runBoundEditor("mdnsEditor",()=>mdnsEditor(box,source));
       runBoundEditor("llmnrEditor",()=>llmnrEditor(box,source));
       runBoundEditor("ssdpEditor",()=>ssdpEditor(box,source));
       runBoundEditor("bfdEditor",()=>bfdEditor(box,source));}
    if(source.kind==="network.device"&&["inet.node.inet.StandardHost","inet.node.inet.Router"]
        .includes(source.properties?.binding?.nedType))
      runBoundEditor("arpEditor",()=>arpEditor(box,source));
    if(source.properties?.binding?.nedType==="inet.node.inet.Router"){
      runBoundEditor("eigrpEditor",()=>eigrpEditor(box,source));
      runBoundEditor("igmpQuerier",()=>igmpQuerier(box,source));
    }
    registeredFactEditor(box,source);
    const related=state.document.elements.filter(e=>e.parentId===node.id);
    for(const port of related.filter(e=>e.kind==="network.interface")){
      const section=document.createElement("fieldset");section.className="panel-section";
      const title=document.createElement("legend");
      title.textContent="Port "+port.id;section.append(title);
      paragraph(section,"Media: "+port.properties.mediaKind+
        " · admin: "+port.properties.adminState);
      const addressFacts=state.document.facts.filter(f=>
        f.kind==="network.ipv4.address"&&f.ownerId===port.id);
      if(source.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&
         port.properties.mediaKind==="network.ethernet")
        runBoundEditor("igmpGroups",()=>
          igmpGroups(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      if(source.properties?.binding?.nedType==="inet.node.inet.Router"&&
         port.properties.mediaKind==="network.ethernet"){
        runBoundEditor("ripngPort",()=>ripngPort(section,port));
        runBoundEditor("pimPort",()=>
          pimPort(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      }
      registeredFactEditor(section,port);
      for(const fact of addressFacts){
        inspectorEditor(section,"IPv4/CIDR",fact.data.address+"/"+fact.data.prefixLength,value=>{
          const parts=new RegExp("^([0-9.]+)/([0-9]{1,2})$").exec(value);
          if(!parts)throw Error("IPv4/CIDR krävs, t.ex. 10.77.0.1/24.");
          return changeSource(d=>{
            const f=d.facts.find(x=>x.id===fact.id);
            for(const member of d.facts){
              if(member.kind==="network.routing.pim-sm"&&member.kindVersion===1&&
                 member.data.rpAddress===f.data.address)member.data.rpAddress=parts[1];
            }
            f.data={address:parts[1],prefixLength:Number(parts[2])};
          });
        });
        action(section,"Ta bort IPv4 "+fact.data.address,()=>changeSource(d=>{
          if(d.facts.some(member=>member.kind==="network.routing.pim-sm"&&
            member.data.rpAddress===fact.data.address))
            throw Error("Byt mötespunkt eller stäng av PIM-SM innan adressen tas bort.");
          d.facts=d.facts.filter(f=>f.id!==fact.id);
        }));
      }
      action(section,"Lägg till IPv4-adress",()=>{
        const raw=window.prompt("IPv4/CIDR, exempel 10.77.0.1/24:");
        if(raw===null)return;
        const parts=new RegExp("^([0-9.]+)/([0-9]{1,2})$").exec(raw.trim());
        if(!parts)throw Error("Felaktig IPv4/CIDR.");
        return changeSource(d=>d.facts.push({
          id:"ui-ipv4-"+newUuid().replaceAll("-","").slice(0,20),
          kind:"network.ipv4.address",kindVersion:1,ownerId:port.id,
          data:{address:parts[1],prefixLength:Number(parts[2])},references:[]
        }));
      });
      action(section,port.properties.adminState==="up"?
        "Stäng port administrativt":"Aktivera port administrativt",()=>changeSource(d=>{
        d.elements.find(e=>e.id===port.id).properties.adminState=
          port.properties.adminState==="up"?"down":"up";
      }));
      action(section,"Ta bort sista oanvända port",()=>{
        const binding=port.properties.binding, parent=source.properties.binding;
        if(binding?.gate!=="ethg"||binding.index!==parent?.gateSizes?.ethg-1)
          throw Error("Endast högsta ethg-index kan tas bort utan omnumrering.");
        if(state.document.relations.some(x=>x.sourceId===port.id||x.targetId===port.id)||
           state.document.facts.some(x=>x.ownerId===port.id||
             x.references?.some(ref=>ref.targetId===port.id)))
          throw Error("Porten används av kabel eller faktum.");
        if(!window.confirm("Ta bort port "+port.id+"?"))return;
        return changeSource(d=>{
          d.elements=d.elements.filter(x=>x.id!==port.id);
          const binding=d.elements.find(x=>x.id===source.id).properties.binding;
          binding.gateSizes.ethg--;
          if(Object.hasOwn(binding.parameters||{},"numEthInterfaces"))
            binding.parameters.numEthInterfaces--;
        });
      });
      inspectorVlanMembership(section,port);
      paragraph(section,"MAC: "+
        (port.properties?.macAddress||"Ingen källdokumenterad MAC; INET kan skapa en dynamisk."));
      box.append(section);
    }
    if(source.kind!=="network.device")return;
    inspectorBoundVlanPolicy(box,source.id);
    action(box,"Lägg till Ethernetport",()=>{
      const binding=source.properties?.binding;
      const count=binding?.gateSizes?.ethg;
      if(!Number.isInteger(count)||count>=2024)
        throw Error("Endast explicit ethg-vektor med ledigt portutrymme stöds.");
      const id=source.id+"-ethg-"+String(count).padStart(3,"0");
      if(state.document.elements.some(e=>e.id===id))
        throw Error("Port-ID redan upptaget.");
      return changeSource(d=>{
        const b=d.elements.find(e=>e.id===source.id).properties.binding;
        b.gateSizes.ethg=count+1;
        if(Object.hasOwn(b.parameters||{},"numEthInterfaces"))
          b.parameters.numEthInterfaces=count+1;
        d.elements.push({id,kind:"network.interface",parentId:source.id,
          properties:{mediaKind:"network.ethernet",adminState:"up",
            binding:{gate:"ethg",index:count}}});
      });
    });
    const routes=state.document.facts.filter(f=>
      f.kind==="network.ipv4.static-route"&&f.ownerId===source.id);
    paragraph(box,"Statiska rutter: "+routes.length);
    for(const route of routes){
      paragraph(box,route.data.destination+" via "+route.data.nextHop);
      inspectorEditor(box,"destination CIDR",route.data.destination,value=>changeSource(d=>{
        d.facts.find(f=>f.id===route.id).data.destination=value;
      }));
      inspectorEditor(box,"nästa hopp IPv4",route.data.nextHop,value=>changeSource(d=>{
        d.facts.find(f=>f.id===route.id).data.nextHop=value;
      }));
      action(box,"Ta bort statisk route "+route.id,()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>f.id!==route.id);
      }));
    }
    action(box,"Lägg till statisk route",()=>{
      const destination=window.prompt("Destination CIDR (ex. 192.0.2.0/24):");
      if(destination===null)return;
      const nextHop=window.prompt("Nästa hopp IPv4 (ex. 10.0.0.1):");
      if(nextHop===null)return;
      return changeSource(d=>d.facts.push({
        id:"ui-route-"+newUuid().replaceAll("-","").slice(0,20),
        kind:"network.ipv4.static-route",kindVersion:1,ownerId:source.id,
        data:{destination:destination.trim(),nextHop:nextHop.trim()},references:[]
      }));
    });
    action(box,"Ta bort enhet",()=>{
      const children=state.document.elements.filter(e=>e.parentId===source.id);
      if(children.some(e=>e.kind!=="network.interface"))
        throw Error("Nästlade moduler/grupper får inte tas bort som en enkel enhet.");
      const removed=new Set([source.id,...children.map(e=>e.id)]);
      for(const f of state.document.facts.filter(f=>removed.has(f.ownerId)))
        removed.add(f.id);
      if(state.document.facts.some(f=>!removed.has(f.id)&&
         f.references?.some(r=>removed.has(r.targetId))))
        throw Error("Externa fakta refererar till enheten; åtgärden avvisades.");
      const nLinks=state.document.relations.filter(l=>
        removed.has(l.sourceId)||removed.has(l.targetId)).length;
      if(!window.confirm("Ta bort enheten, "+children.length+
        " portar och "+nLinks+" kablar?"))return;
      return changeSource(d=>{
        d.relations=d.relations.filter(l=>
          !removed.has(l.sourceId)&&!removed.has(l.targetId));
        d.facts=d.facts.filter(f=>!removed.has(f.id));
        d.elements=d.elements.filter(e=>!removed.has(e.id));
      });
    });
  }
  function renderInspector(){
    const box=$("inspector");box.replaceChildren();
    const rec=state.selected;
    if(state.boundFactKinds===null){
      paragraph(box,"Sim-motorns protokollregister kunde inte verifieras. "+
        "Protokollredigering är avstängd tills bindningsregistret har laddats.");
    }else{
      const unbound=state.document.facts.filter(f=>
        !state.boundFactKinds.has(f.kind+"@"+f.kindVersion));
      if(unbound.length){
        const kinds=[...new Set(unbound.map(f=>f.kind+"@"+f.kindVersion))].sort();
        paragraph(box,unbound.length+" faktum saknar aktiv Sim-motorbindning ("+
          kinds.join(", ")+"), bevaras i källan men kan inte köras.");
      }
    }
    paragraph(box,"Protokollpaneler visas endast när samtliga faktaversioner har registrerad "+
      "bindning i Sim-motorns register.");
    if(!rec){
      $("inspector-heading").textContent="Projekt";
      $("inspector-subtitle").textContent="Sim NetworkDocument v3";
      paragraph(box,"Källa: "+state.document.id);
      paragraph(box,"Simuleringstid: "+state.document.simulation.simTimeLimit+
        " · Seed: "+state.document.simulation.seed);
      const documentationOnly=state.document.provenance?.documentationOverview?.scope === "DOCUMENTATION_ONLY";
      paragraph(box,(documentationOnly?"Dokumenterade samband: ":"Relationer: ")+
        state.document.relations.length+" · versionerade fakta: "+state.document.facts.length);
      if(documentationOnly)paragraph(box,"DOKUMENTATION – EJ MOTOR: portidentitet och "+
        "riktig kabelkonfiguration saknas i källan. Inga motorhändelser antas.");
      registeredFactEditor(box,null);
      return;
    }
    const el=rec.type==="node"?state.view.nodes.find(n=>n.id===rec.id):
      rec.type==="link"?state.view.links.find(x=>x.id===rec.id):
      state.view.zones.find(x=>x.id===rec.id);
    if(!el)return;
    $("inspector-heading").textContent=el.label||el.id;
    $("inspector-subtitle").textContent=rec.type==="node"?
      (el.nedType||el.sourceKind||el.kind):rec.type==="link"?"Deklarerad relation":"Grupp";
    paragraph(box,"Käll-ID: "+el.id);
    if(rec.type==="link"){
      if(el.documentationOnly){
        paragraph(box,"DOKUMENTERAT SAMBAND – EJ FYSISK INET-KABEL");
        paragraph(box,"Från "+el.a.node+" till "+el.b.node);
        paragraph(box,"Källan innehåller INGA verifierade portnummer.");
        paragraph(box,"Medium: "+(el.medium||"Ej dokumenterat"));
      }else{
        paragraph(box,"Från "+el.a.node+" / "+el.a.port);
        paragraph(box,"Till "+el.b.node+" / "+el.b.port);
        paragraph(box,"Källtyp: "+el.sourceKind);
      }
      const source=state.document.relations.find(x=>x.id===el.id);
      if(source)registeredFactEditor(box,source);
    }else if(rec.type==="node"){
      paragraph(box,"Visuell position: "+el.x+", "+el.y);
      if(el.documentationOnly){
        paragraph(box,"DOKUMENTATIONSNOD – inget INET-enhets- eller portbeteende infererat.");
        const original=state.document.elements.find(x=>x.id===el.id);
        const doc=original?.properties?.documentation;
        if(doc?.department)paragraph(box,"Avdelning: "+doc.department);
        if(doc?.area)paragraph(box,"Område: "+doc.area);
        for(const row of doc?.interfaces||[]){
          paragraph(box,"Källdokumenterat gränssnitt "+row.id+": "+
            (row.ipv4?row.ipv4+"/"+row.prefix:"Ingen IPv4")+
            " · fysisk INET-port ej känd","muted tiny");
        }
      }else{
        for(const p of el.ports){
          paragraph(box,p.name+" · "+p.id+
            (p.ipv4?" · "+p.ipv4:" · ingen dokumenterad IPv4"),"muted tiny");
        }
      }
      action(box,"Kopiera dokumenterade IP-adresser",async()=>{
        const values=addressChoices(state.document,el.id);
        if(!values.length){notice("Ingen dokumenterad IP-adress.");return;}
        try{await navigator.clipboard.writeText(values.map(x=>x.address).join("\n"));
          notice("Dokumenterade adresser kopierade.");}
        catch(e){notice("Klippbord nekade: "+e.message);}
      });
      if(!el.documentationOnly){
        editorForNode(box,el);
        paragraph(box,"Avancerade v3-fakta redigeras i den kanoniska käll- och egenskapsinspektören. Separat editor finns inte längre.");
      }else{
        paragraph(box,"För att skapa ett exekverbart labb krävs separat "+
          "källvaliderad mappning till verkliga NED-typer och portar.");
      }
    }else {
      paragraph(box,"network.group – visuell zon bygger endast på deklarerat parentId.");
    }
  }
  return {renderInventory,renderInspector};
}
