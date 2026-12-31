/* Protocol-focused inspector editors. */
export function createRoutingEditors(context){
  const {state,changeSource,select,newUuid,paragraph,action,inspectorEditor}=context;
  function ripngPort(section,port){
    const kind="network.routing.ripng.interface";
    const instanceKind="network.routing.ripng.instance";
    const matches=f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===port.id;
    const current=state.document.facts.find(matches);
    if(current)action(section,"Stäng av RIPng på porten",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
      if(!d.facts.some(f=>f.kind===kind&&f.kindVersion===1&&
          d.elements.find(e=>e.id===f.ownerId)?.parentId===port.parentId))
        d.facts=d.facts.filter(f=>!(f.kind===instanceKind&&f.kindVersion===1&&f.ownerId===port.parentId));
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
        ["SplitHorizon","Split horizon"],["NoSplitHorizon","Utan split horizon"],
        ["PASSIVE","Passiv"],["NoRIP","Avstängd på porten"]])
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
        else d.facts.push({id:"ripng-interface-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
          ownerId:port.id,data,references:[]});
        if(!d.facts.some(f=>f.kind===instanceKind&&f.kindVersion===1&&f.ownerId===port.parentId))
          d.facts.push({id:"ripng-instance-"+newUuid().replaceAll("-",""),kind:instanceKind,kindVersion:1,
            ownerId:port.parentId,data:{startupTime:"0.1s",updateInterval:"2s",routeExpiryTime:"30s",
              routePurgeTime:"30s",holdDownTime:"0s",triggeredUpdate:true,triggeredUpdateDelay:"0.1s"},
            references:[]});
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
      input.setAttribute("aria-label",text);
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

  return {ripngPort, pimPort, igmpGroups, eigrpEditor, igmpQuerier, arpEditor, setManetProtocol, dsdvEditor, gpsrEditor, aodvEditor};
}
