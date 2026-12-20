/* Protocol-focused inspector editors. */
export function createLayer2Editors(context){
  const {state,changeSource,newUuid,paragraph,action,
    isProtocolEditorAvailable}=context;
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
    if(current)action(panel,"Ta bort på vald switch",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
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

  return {inspectorVlanMembership, inspectorBoundVlanPolicy, mrpEditor, timingTreeEditor, spanningTreeEditor};
}
