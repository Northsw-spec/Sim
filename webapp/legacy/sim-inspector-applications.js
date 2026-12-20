/* Protocol-focused inspector editors. */
export function createApplicationEditors(context){
  const {state,changeSource,newUuid,paragraph,action}=context;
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

  return {smtpEditor, mqttEditor, modbusEditor, coapEditor, ftpEditor, ldapEditor, telnetEditor, httpEditor};
}
