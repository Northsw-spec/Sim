/* Protocol-focused inspector editors. */
export function createOperationsEditors(context){
  const {state,changeSource,newUuid,paragraph,action}=context;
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

  return {tftpEditor, syslogEditor, snmpEditor, ntpEditor};
}
