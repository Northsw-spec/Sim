/* Protocol-focused inspector editors. */
export function createOperationsEditors(context){
  const {state,changeSource,newUuid,paragraph,action}=context;
  function interfaceChoices(host){
    const addressed=new Set(state.document.facts
      .filter(f=>f.kind==="network.ipv4.address"&&f.kindVersion===1)
      .map(f=>f.ownerId));
    return state.document.elements.filter(e=>e.kind==="network.interface"&&
      e.parentId===host.id&&e.properties?.adminState==="up"&&addressed.has(e.id));
  }
  function interfaceSelector(panel,host,current,choices=interfaceChoices(host)){
    if(!choices.length)return null;
    const label=document.createElement("label");
    label.append("Nätverksport");
    const select=document.createElement("select");
    select.className="control";
    select.setAttribute("aria-label","Nätverksport");
    const addressByPort=new Map(state.document.facts
      .filter(f=>f.kind==="network.ipv4.address"&&f.kindVersion===1)
      .map(f=>[f.ownerId,f.data.address]));
    for(const port of choices){
      const option=new Option(port.id+" · "+addressByPort.get(port.id),port.id);
      select.add(option);
    }
    const currentPort=current?.references.find(r=>r.role==="interface")?.targetId;
    if(currentPort&&choices.some(port=>port.id===currentPort))select.value=currentPort;
    label.append(select);panel.append(label);
    return select;
  }
  function interfaceReferences(select,destinationId){
    if(!select?.value)throw Error("Välj en aktiv nätverksport med IPv4-adress.");
    const references=[{role:"interface",targetId:select.value}];
    if(destinationId)references.push({role:"destination",targetId:destinationId});
    return references;
  }

  function udpMulticastEditor(box,host){
    const source="network.traffic.udp-multicast",sink="network.service.udp-multicast";
    const current=state.document.facts.find(f=>f.ownerId===host.id&&f.kindVersion===1&&
      [source,sink].includes(f.kind));
    const panel=document.createElement("fieldset");panel.className="panel-section";
    const title=document.createElement("legend");title.textContent="UDP-multicast";panel.append(title);box.append(panel);
    if(current)action(panel,"Ta bort UDP-multicast",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
    const hostPorts=state.document.elements.filter(e=>e.kind==="network.interface"&&e.parentId===host.id);
    const choices=hostPorts.length===1?interfaceChoices(host).filter(e=>
      e.properties?.mediaKind==="network.ethernet"&&e.properties?.binding?.gate==="ethg"&&
      e.properties?.binding?.index===0):[];
    const port=interfaceSelector(panel,host,current,choices);
    if(!port){paragraph(panel,"UDP-multicast kräver en enda aktiv IPv4-adresserad Ethernetport (eth0).");return;}
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";control.setAttribute("aria-label",label);row.append(control);panel.append(row);
      return control;
    }
    function save(kind,data){
      return changeSource(d=>{
        const fact={id:current?.id??"udp-multicast-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references:interfaceReferences(port)};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    const listen=field("UDP-port",document.createElement("input"));
    Object.assign(listen,{type:"number",min:1,max:65535,step:1,required:true,
      value:current?.data.listenPort??current?.data.destinationPort??5000});
    if(current?.kind!==source)action(panel,current?"Uppdatera mottagare":"Skapa mottagare",()=>{
      if(!listen.reportValidity())return;
      const members=state.document.facts.filter(f=>f.kind==="network.ipv4.igmp-membership"&&
        f.kindVersion===1&&f.ownerId===port.value);
      if(members.length!==1)throw Error("Konfigurera exakt en IGMP-grupp på porten först.");
      return save(sink,{listenPort:listen.valueAsNumber});
    });
    if(current?.kind===sink)return;
    const group=field("Multicastgrupp",document.createElement("input"));
    group.value=current?.data.destinationAddress??"239.1.2.3";
    function number(label,min,max,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min,max,step:1,required:true,value});return input;
    }
    const bytes=number("Meddelandestorlek i byte",1,1200,current?.data.messageBytes??100);
    const ttl=number("TTL",2,255,current?.data.timeToLive??16);
    function duration(label,value){const input=field(label,document.createElement("input"));input.value=value;return input;}
    const interval=duration("Intervall",current?.data.sendInterval??"1s");
    const start=duration("Starttid",current?.data.startTime??"12s");
    const stop=duration("Stopptid",current?.data.stopTime??"18s");
    action(panel,current?"Uppdatera sändare":"Skapa sändare",()=>{
      if(![listen,bytes,ttl].every(input=>input.reportValidity()))return;
      if(![group,interval,start,stop].every(input=>input.value.trim()))throw Error("Fyll i grupp och tider.");
      return save(source,{destinationAddress:group.value.trim(),destinationPort:listen.valueAsNumber,
        messageBytes:bytes.valueAsNumber,timeToLive:ttl.valueAsNumber,sendInterval:interval.value.trim(),
        startTime:start.value.trim(),stopTime:stop.value.trim()});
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
      control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const networkPort=interfaceSelector(panel,host,current);
    if(!networkPort){paragraph(panel,"Lägg till en aktiv port med IPv4-adress innan TFTP kan konfigureras.");return;}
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
        return save(server,{fileName:fileName(),fileText:text.value},
          interfaceReferences(networkPort));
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
        interfaceReferences(networkPort,peer.value));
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
      control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const networkPort=interfaceSelector(panel,host,current);
    if(!networkPort){paragraph(panel,"Lägg till en aktiv port med IPv4-adress innan Syslog kan konfigureras.");return;}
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
        save(server,{maxSeverity:Number(threshold.value)},interfaceReferences(networkPort)));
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
        interfaceReferences(networkPort,peer.value));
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
      control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const networkPort=interfaceSelector(panel,host,current);
    if(!networkPort){paragraph(panel,"Lägg till en aktiv port med IPv4-adress innan SNMP kan konfigureras.");return;}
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
        return save(server,{systemName:name.value},interfaceReferences(networkPort));
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en SNMP-agent på en annan värd för att läsa sysName och sysUpTime.");return;}
    paragraph(panel,"GET läser sysName.0 eller testar den avgränsade noSuchObject-kontrollen, med community public.");
    const peer=field("SNMP-agent",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId,f.ownerId));
    if(current)peer.value=target(current);
    const objectId=field("OID för GET",document.createElement("select"));
    objectId.add(new Option("sysName.0 · agentens systemnamn","1.3.6.1.2.1.1.5.0"));
    objectId.add(new Option("okänt OID · noSuchObject-kontroll","1.3.6.1.2.1.1.99.0"));
    objectId.value=current?.data.objectId??"1.3.6.1.2.1.1.5.0";
    const interval=number("Intervall (sekunder)",1,3600,current?.data.intervalSeconds??2);
    const samples=number("Antal frågor",1,100,current?.data.samples??1);
    const start=field("Första mätning",document.createElement("input"));
    start.value=current?.data.startTime??"1s";
    action(panel,current?"Uppdatera SNMP-klient":"Skapa SNMP-klient",()=>{
      if(!samples.reportValidity()||!interval.reportValidity())return;
      if(!peer.value||!start.value.trim())throw Error("Välj agent och ange starttid.");
      return save(client,{objectId:objectId.value,samples:samples.valueAsNumber,
        intervalSeconds:interval.valueAsNumber,startTime:start.value.trim()},
        interfaceReferences(networkPort,peer.value));
    });
  }

  function bfdSessionEditor(box,host){
    const kind="network.routing.bfd.session";
    const current=state.document.facts.find(f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===host.id);
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="BFD · IPv4 · UDP 3784";
    panel.append(title);box.append(panel);
    if(current)action(panel,"Ta bort BFD-session",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
    const port=interfaceSelector(panel,host,current);
    const peers=state.document.elements.filter(e=>e.id!==host.id&&e.kind==="network.device"&&
      e.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&interfaceChoices(e).length);
    if(!port||!peers.length){
      paragraph(panel,"BFD kräver två direktanslutna StandardHost med varsin aktiv IPv4-port.");
      return;
    }
    function field(label,tag){
      const row=document.createElement("label"),control=document.createElement(tag);
      row.textContent=label;control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const peer=field("BFD-granne","select");
    for(const node of peers)peer.add(new Option(node.properties.label||node.id,node.id));
    if(current)peer.value=current.references.find(r=>r.role==="destination")?.targetId||"";
    const inputs={};
    function number(key,label,min,max,value){
      const input=field(label,"input");
      Object.assign(input,{type:"number",min,max,step:1,required:true,value:current?.data[key]??value});
      inputs[key]=input;
    }
    number("discriminator","Lokal diskriminator",1,65535,1);
    number("intervalMs","Sänd- och mottagningsintervall (ms)",50,1000,300);
    number("detectMultiplier","Detektionsmultiplikator",3,10,3);
    number("silenceAt","Sluta sända vid (s, 0 = aldrig)",0,300,0);
    paragraph(panel,"Konfigurera båda ändarna och kör simuleringen. BFD-status 1 = Down, 2 = Init, 3 = Up.");
    action(panel,current?"Uppdatera BFD":"Skapa BFD-session",()=>{
      if(!peer.value)throw Error("Välj BFD-granne.");
      const data={};
      for(const [key,input] of Object.entries(inputs)){
        if(!input.reportValidity())return;
        data[key]=input.valueAsNumber;
      }
      if(data.silenceAt>0&&data.silenceAt<3)throw Error("Ange 0 eller minst 3 sekunder.");
      const fact={id:current?.id??"bfd-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
        ownerId:host.id,data,references:interfaceReferences(port,peer.value)};
      return changeSource(d=>{
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    });
  }

  function vxlanEditor(box,host){
    const kind="network.overlay.vxlan.vtep";
    const current=state.document.facts.find(f=>f.kind===kind&&f.kindVersion===1&&f.ownerId===host.id);
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="VXLAN · IPv4 · UDP 4789";
    panel.append(title);box.append(panel);
    if(current)action(panel,"Ta bort VXLAN-ändpunkt",()=>changeSource(d=>{
      d.facts=d.facts.filter(f=>f.id!==current.id);
    }));
    const port=interfaceSelector(panel,host,current);
    const peers=state.document.elements.filter(e=>e.id!==host.id&&e.kind==="network.device"&&
      e.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&interfaceChoices(e).length);
    if(!port||!peers.length){
      paragraph(panel,"VXLAN kräver två direktanslutna StandardHost med varsin aktiv IPv4-port.");
      return;
    }
    function field(label,tag){
      const row=document.createElement("label"),control=document.createElement(tag);
      row.textContent=label;control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const peer=field("Fjärr-VTEP","select");
    for(const node of peers)peer.add(new Option(node.properties.label||node.id,node.id));
    if(current)peer.value=current.references.find(r=>r.role==="destination")?.targetId||"";
    const vni=field("VXLAN-ID (VNI)","input");
    Object.assign(vni,{type:"number",required:true,min:1,max:16777215,step:1,value:current?.data.vni??100});
    const address=field("Inre IPv4-adress (/24)","input");
    address.required=true;
    address.value=current?.data.tenantAddress??"";
    address.placeholder="10.77.0.1";
    const initiate=field("Starta ARP-förfrågan","input");
    initiate.type="checkbox";
    initiate.checked=current?.data.initiate??false;
    paragraph(panel,"Ange två olika inre adresser i samma /24, skilt från transportnätet. Starta ARP på en sida och kör minst 4 s.");
    action(panel,current?"Uppdatera VXLAN":"Skapa VXLAN-ändpunkt",()=>{
      if(!peer.value)throw Error("Välj fjärr-VTEP.");
      if(!vni.reportValidity()||!address.reportValidity())return;
      const data={vni:vni.valueAsNumber,tenantAddress:address.value.trim(),initiate:initiate.checked};
      const fact={id:current?.id??"vxlan-"+newUuid().replaceAll("-",""),kind,kindVersion:1,
        ownerId:host.id,data,references:interfaceReferences(port,peer.value)};
      return changeSource(d=>{
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    });
  }

  function ipfixEditor(box,host){
    const server="network.service.ipfix-collector",client="network.traffic.ipfix-export";
    const facts=state.document.facts.filter(f=>(f.kind===server&&f.kindVersion===1)||
      (f.kind===client&&f.kindVersion===1));
    const current=facts.find(f=>f.ownerId===host.id);
    const servers=facts.filter(f=>f.kind===server&&f.ownerId!==host.id);
    const target=f=>f?.references.find(r=>r.role==="destination")?.targetId;
    const panel=document.createElement("fieldset");
    panel.className="panel-section";
    const title=document.createElement("legend");
    title.textContent="IPFIX · UDP 4739";panel.append(title);box.append(panel);
    function field(label,control){
      const row=document.createElement("label");row.textContent=label;
      control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const networkPort=interfaceSelector(panel,host,current);
    if(!networkPort){paragraph(panel,"Lägg till en aktiv port med IPv4-adress innan IPFIX kan konfigureras.");return;}
    function number(label,min,max,value){
      const input=field(label,document.createElement("input"));
      Object.assign(input,{type:"number",min,max,step:1,required:true,value});
      return input;
    }
    function save(kind,data,references){
      return changeSource(d=>{
        const fact={id:current?.id??"ipfix-"+newUuid().replaceAll("-",""),
          kind,kindVersion:1,ownerId:host.id,data,references};
        if(current)Object.assign(d.facts.find(f=>f.id===current.id),fact);
        else d.facts.push(fact);
      });
    }
    if(current){
      if(facts.some(f=>target(f)===host.id))paragraph(panel,"Ta bort eller flytta exportörer innan du tar bort insamlaren.");
      else action(panel,"Ta bort IPFIX",()=>changeSource(d=>{d.facts=d.facts.filter(f=>f.id!==current.id);}));
    }
    paragraph(panel,"Två direktanslutna värdar i samma /24. Insamlaren skapar mättrafik från 1 s. Export sker vid 5 s. Kör minst 6 s.");
    if(current?.kind!==client&&!servers.length){
      const count=number("Antal UDP-paket att mäta",1,32,current?.data.probeCount??5);
      action(panel,current?"Uppdatera insamlare":"Skapa insamlare",()=>{
        if(!count.reportValidity())return;
        return save(server,{probeCount:count.valueAsNumber},interfaceReferences(networkPort));
      });
    }
    if(current?.kind===server)return;
    if(!servers.length){paragraph(panel,"Skapa en insamlare på den andra värden först.");return;}
    const peer=field("Insamlare",document.createElement("select"));
    for(const f of servers)peer.add(new Option(f.ownerId,f.ownerId));
    if(current)peer.value=target(current);
    const domain=number("Observationsdomän",1,65535,current?.data.domainId??1);
    const template=field("Skicka mall före flödesdata",document.createElement("input"));
    template.type="checkbox";
    template.checked=current?.data.sendTemplate??true;
    action(panel,current?"Uppdatera exportör":"Skapa exportör",()=>{
      if(!domain.reportValidity()||!peer.value)return;
      return save(client,{domainId:domain.valueAsNumber,sendTemplate:template.checked},
        interfaceReferences(networkPort,peer.value));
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
      control.className="control";control.setAttribute("aria-label",label);
      row.append(control);panel.append(row);return control;
    }
    const networkPort=interfaceSelector(panel,host,current);
    if(!networkPort){paragraph(panel,"Lägg till en aktiv port med IPv4-adress innan NTP kan konfigureras.");return;}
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
      const respond=field("Svara på NTP-förfrågningar",document.createElement("input"));
      respond.type="checkbox";respond.checked=current?.data.respond??true;
      action(panel,current?"Uppdatera tidsserver":"Skapa tidsserver",()=>{
        if(offset.reportValidity())return save(server,{offsetMs:offset.valueAsNumber,
          respond:respond.checked},interfaceReferences(networkPort));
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
        interfaceReferences(networkPort,peer.value));
    });
  }

  return {vxlanEditor, ipfixEditor, bfdSessionEditor, tftpEditor, syslogEditor, snmpEditor, ntpEditor, udpMulticastEditor};
}
