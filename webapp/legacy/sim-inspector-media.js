/* Protocol-focused inspector editors. */
export function createMediaEditors(context){
  const {state,changeSource,select,newUuid,paragraph,action}=context;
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
      paragraph(panel,"Ekoserver · port "+current.data.listenPort+" · "+current.data.streams+
        " strömmar · eko "+(current.data.echo??true?"på":"av"));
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
      (!endpoints.has(e.id)||endpoints.get(e.id).kind===serverKind)&&
      !clientsFor(e.id).some(f=>f.id!==current?.id));
    if(!addresses.get(host.id)||!peers.length){
      paragraph(panel,"Välj två StandardHost med varsin aktiv IPv4-adress.");return;
    }
    const data=current?.data||{};
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";row.append(control);panel.append(row);return control;
    }
    const peer=field("Ekoserver",document.createElement("select"));
    peer.setAttribute("aria-label","Ekoserver");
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
    const echo=document.createElement("input");echo.type="checkbox";
    field("Servern ekoar meddelanden ",echo).className="";
    function sync(){
      const server=endpoints.get(peer.value);
      const shared=server&&clientsFor(peer.value).some(f=>f.id!==current?.id);
      port.disabled=streams.disabled=!!shared;
      port.value=server?.data.listenPort??data.destinationPort??5000;
      streams.value=server?.data.streams??data.streams??4;
      echo.checked=server?.data.echo??true;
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
        server.data={listenPort:Number(port.value),streams:Number(streams.value),echo:echo.checked};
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

  return {rtpEditor, sipEditor, sctpEditor};
}
