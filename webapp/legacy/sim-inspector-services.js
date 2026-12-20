/* Protocol-focused inspector editors. */
export function createServiceEditors(context){
  const {state,changeSource,newUuid,paragraph,action}=context;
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

  return {bfdEditor, ssdpEditor, llmnrEditor, mdnsEditor, stunEditor};
}
