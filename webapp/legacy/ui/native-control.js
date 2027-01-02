import {newUuid} from "../sim-inspector-contracts.js";
/* Run a separate, explicit NetworkDocument v3 through the normal native worker.
 * Only authored configuration crosses this boundary. Native evidence owns outcomes.
 */
export function controlDocument(protocol, endpoints, cables) {
  const elements = [], relations = [], facts = [], systems = new Map();
  const kind = {1:"network.discovery.lldp",2:"network.aggregation.lacp",
    3:"network.redundancy.vrrp"}[protocol];
  if (!kind) throw Error("Okänt kontrollprotokoll.");
  const bindings = endpoints.map(({system,port,params}, i) => {
    if (!systems.has(system)) systems.set(system,systems.size+1);
    const binding = {
      engine:"inet", nedType:"sim.observers.SimControlPort", nedName:"control"+i,
      gateSizes:{ethg:0}
    };
    const data = {systemId:systems.get(system),portId:i+1,failure:params.failure??0};
    if (protocol===1) Object.assign(data,{chassisId:system,portName:port});
    if (protocol===2) Object.assign(data,{activeMode:params.activeMode,actorKey:params.actorKey});
    if (protocol===3) Object.assign(data,{routerAddress:params.routerAddress,
      virtualAddress:params.virtualAddress,priority:params.priority,preempt:params.preempt});
    elements.push({id:binding.nedName,kind:"network.device",properties:{label:String(endpoints[i].label||system+" / "+port).slice(0,120),binding}});
    facts.push({id:"controlFact"+i,kind,kindVersion:1,ownerId:binding.nedName,data,references:[]});
    return binding;
  });
  function gate(index) {
    const node = bindings[index];
    const n = node.gateSizes.ethg++;
    const id = node.nedName+"p"+n;
    elements.push({id,kind:"network.interface",parentId:node.nedName,
      properties:{adminState:"up",mediaKind:"network.ethernet",binding:{gate:"ethg",index:n}}});
    return id;
  }
  for (const [a,b] of cables) relations.push({
    id:"wire"+relations.length,kind:"network.physical-link",
    sourceId:gate(a),targetId:gate(b),properties:{channelType:"inet.node.ethernet.Eth100M"}
  });
  return {schemaVersion:3,id:"native-control-"+newUuid().replaceAll("-",""),revision:0,elements,relations,facts,
    simulation:{simTimeLimit:protocol===1 ? "125s" : "12s",seed:1},
    inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
}

function report(result, endpoints, protocol) {
  const ports = new Map(Object.entries(result.ports).map(([path,row]) =>
    [path.split(".").pop(),row]));
  if (ports.size!==endpoints.length) throw Error("Antalet motorresultat avviker.");
  const groups = new Map();
  const lines = endpoints.map((endpoint,i) => {
    const row = ports.get("control"+i);
    if (row?.controlProtocol!==protocol) throw Error("Fel protokoll eller saknad motorport.");
    const peer = endpoints[row.controlPeerPort-1];
    let detail;
    if (protocol===1) detail = peer ? "granne "+peer.label : "ingen granne";
    if (protocol===2) {
      detail = "ej synkroniserad";
      if (row.controlCollecting && peer) {
        const key = JSON.stringify([[endpoint.system,endpoint.params.actorKey],
          [peer.system,row.controlPartnerKey]].sort(([a],[b]) => a.localeCompare(b)));
        if (!groups.has(key)) groups.set(key,groups.size+1);
        detail = "Collecting · samma nyckelpar "+groups.get(key)+" · partner "+peer.label;
      }
    }
    if (protocol===3) {
      detail = row.controlMaster ? "Master" : "Inte Master";
      if (row.controlElections) detail += " · senast vald "+row.controlLastElection+" s";
    }
    return endpoint.label+" · TX "+row.controlTx+" / RX "+row.controlRx+
      " · timeout "+row.controlTimeouts+" · "+detail;
  });
  return ["Motorresultat · "+result.runId,...lines,"SHA-256 (.sca) "+result.scalarSha256,
    "Källa SHA-256 "+result.sourceDocumentSha256].join("\n");
}

export function nativeControl(parent,api,protocol,configuration,openProject) {
  const panel = document.createElement("fieldset");
  parent.append(panel);
  function add(tag,text) {
    const node = document.createElement(tag);
    node.textContent = text;
    panel.append(node);
    return node;
  }
  add("legend","OMNeT++ 6.4 / INET 4.7 · separat körning");
  add("p",protocol===3
    ? "Isolerat fullständigt meshat segment enligt den avgränsade native-profilen. Ingen verklig gateway-forwarding."
    : "Isolerade Eth100M-länkar mellan Sim-ägda kontrolländpunkter. Ingen observation av originalnätets switchar eller routrar.");
  const options = add("select","");
  options.setAttribute("aria-label","Fel efter sex sekunder");
  for (const name of ["Inget extra fel","Tystnad vid 6 s",...(protocol===2 ? [] :
      [protocol===1 ? "TTL 0 vid 6 s" : "Prioritet 0 vid 6 s"])])
    options.add(new Option(name));
  const target = add("select","");
  target.setAttribute("aria-label","Berörd sändare");
  function refreshTargets(){
    const prior=target.value;
    target.replaceChildren(new Option("Välj sändare…",""));
    try{
      configuration().endpoints.forEach(endpoint=>
        target.add(new Option(endpoint.label,JSON.stringify([endpoint.system,endpoint.port]))));
      if([...target.options].some(o=>o.value===prior))target.value=prior;
    }catch(error){target.add(new Option(error.message,""));}
  }
  refreshTargets();
  target.addEventListener("focus",refreshTargets);
  options.addEventListener("change",refreshTargets);
  const run = add("button","Kör i INET");
  run.type = "button";
  run.className = "btn btn-small btn-outline";
  const output = add("pre","");
  output.setAttribute("aria-live","polite");
  function candidate(){
    const {endpoints,cables}=configuration();
    if(!cables.length||endpoints.length>256)throw Error("Välj 1–128 kablar.");
    if(options.selectedIndex>0){
      const matches=endpoints.filter(e=>JSON.stringify([e.system,e.port])===target.value);
      if(matches.length!==1)throw Error("Välj en entydig berörd sändare.");
      matches[0].params.failure=options.selectedIndex;
    }
    return {model:controlDocument(protocol,endpoints,cables),endpoints};
  }
  const open=add("button","Öppna som redigerbart Sim-projekt");
  open.type="button";open.className="btn btn-small btn-outline";
  open.hidden=typeof openProject!=="function";
  open.onclick=async()=>{
    open.disabled=true;
    try{
      const {model}=candidate();
      if(await openProject(model,["","LLDP","LACP","VRRP"][protocol]))
        panel.closest("dialog")?.close();
    }catch(error){output.textContent="Projekt avvisat · "+error.message;}
    finally{open.disabled=false;}
  };
  run.onclick = async () => {
    run.disabled = true;
    try {
      const {model,endpoints}=candidate();
      output.textContent="Validerar källan…";
      const verified=await api("/api/projects/validate",{project:{document:model,viewLayout:{positions:{},zoom:1}}});
      if(!verified.engineCompilable||!/^([a-f0-9]{64})$/.test(verified.sourceDocumentSha256||""))
        throw Error(verified.engineBlocker?.message||"Källan kan inte kompileras.");
      if(!panel.isConnected||!panel.closest("dialog")?.open)return;
      output.textContent = "Skickar till motorn…";
      let job = await api("/api/runs",{document:verified.document});
      const path = "/api/runs/"+job.id;
      while (["QUEUED","PREPARING","RUNNING","VERIFYING"].includes(job.status)) {
        output.textContent = job.id+" · "+job.status;
        await new Promise(resolve => setTimeout(resolve,1200));
        if (!panel.isConnected || !panel.closest("dialog")?.open) return;
        job = await api(path);
      }
      if (!["ENGINE_TESTED","CUSTOM_ASSERTIONS_PASSED"].includes(job.status))
        throw Error(job.id+" · "+job.status+" · "+(job.error || "Inga verifierade mätvärden."));
      const result = await api(path+"/control-ports");
      if (result.runId!==job.id||result.sourceDocumentSha256!==verified.sourceDocumentSha256)
        throw Error("Motorbeviset hör inte till den validerade källan.");
      output.textContent = report(result,endpoints,protocol);
    } catch (error) { output.textContent = "INET · "+error.message; }
    finally { run.disabled = false; }
  };
}

// A source cable is eligible only when its medium, endpoints and channel
// match the reviewed native control lab. No guesses from labels or geometry.
function sourcePairs(document){
  const elements=new Map((document?.elements||[]).map(e=>[e.id,e]));
  const pairs=[];
  for(const relation of document?.relations||[]){
    if(relation.kind!=="network.physical-link"||
        relation.properties?.channelType!=="inet.node.ethernet.Eth100M"||
        Object.keys(relation.properties.channelParameters||{}).length)continue;
    const pair=[relation.sourceId,relation.targetId].map(id=>{
      const port=elements.get(id),node=elements.get(port?.parentId);
      if(port?.kind!=="network.interface"||port.properties?.mediaKind!=="network.ethernet"||
          port.properties.adminState!=="up"||node?.kind!=="network.device"||
          !node.properties?.binding||node.properties.documentation?.scope==="DOCUMENTATION_ONLY")return null;
      return {system:node.id,port:port.id,label:(node.properties.label||node.id)+" / "+port.id};
    });
    if(pair.every(Boolean)&&pair[0].system!==pair[1].system)pairs.push({id:relation.id,pair});
  }
  return pairs;
}

export function attachControlLab(state,anchor,api,protocol,openProject){
  const names=["","LLDP","LACP","VRRP"];
  const button=document.createElement("button");
  button.type="button";button.className="btn btn-small btn-outline";button.textContent=names[protocol];
  anchor.after(button);
  const dialog=document.createElement("dialog");document.body.append(dialog);
  function add(parent,tag,text=""){
    const node=document.createElement(tag);node.textContent=text;parent.append(node);return node;
  }
  function field(parent,label,type,value){
    const row=add(parent,"label",label);
    const input=add(row,"input");input.type=type;input.value=String(value);input.className="control";
    return input;
  }
  function action(parent,label,callback){
    const b=add(parent,"button",label);b.type="button";b.className="btn btn-small btn-outline";
    b.onclick=callback;return b;
  }
  button.onclick=()=>{
    dialog.replaceChildren();action(dialog,"Stäng",()=>dialog.close());
    add(dialog,"h2",names[protocol]+" · native kontrollprotokoll");
    const kind=["","network.discovery.lldp@1","network.aggregation.lacp@1","network.redundancy.vrrp@1"][protocol];
    if(!state.boundFactKinds?.has(kind)){
      add(dialog,"p","Det versionsbundna motorkontraktet är inte tillgängligt.");
      dialog.showModal();return;
    }
    add(dialog,"p","Konfigurera en separat, körbar NetworkDocument v3-profil. Resultat hämtas enbart från OMNeT++/INET.");
    let configuration;
    if(protocol===3){
      add(dialog,"p","Ange uttryckliga deltagare och en gemensam virtuell adress. Detta är inte en automatiskt härledd VLAN- eller gatewaytopologi.");
      const vip=field(dialog,"Virtuell IPv4-adress","text","192.0.2.1");
      const preempt=field(dialog,"Återta Master vid högre prioritet","checkbox","");preempt.checked=true;
      const list=add(dialog,"div");const rows=[];let nextParticipant=0;
      function participant(){
        if(rows.length>=16)return;
        const row=add(list,"fieldset"),i=nextParticipant++;
        const name=field(row,"System-ID","text","R"+(i+1));
        const ip=field(row,"IPv4-adress","text","192.0.2."+(i+2));
        const priority=field(row,"Prioritet","number",i===0?150:100);
        priority.min="1";priority.max="254";priority.step="1";priority.required=true;
        const item={row,name,ip,priority};rows.push(item);
        action(row,"Ta bort deltagare",()=>{
          if(rows.length<=2)return;
          rows.splice(rows.indexOf(item),1);row.remove();
        });
      }
      participant();participant();action(dialog,"Lägg till deltagare",participant);
      configuration=()=>{
        if(rows.some(r=>!r.name.value.trim()||!r.ip.value.trim()||!r.priority.checkValidity()))
          throw Error("Ange system-ID, IPv4 och prioritet för alla deltagare.");
        const endpoints=rows.map(r=>({system:r.name.value.trim(),port:r.ip.value.trim(),
          label:r.name.value.trim()+" / "+r.ip.value.trim(),
          params:{routerAddress:r.ip.value.trim(),virtualAddress:vip.value.trim(),
            priority:r.priority.valueAsNumber,preempt:preempt.checked}}));
        const cables=[];
        for(let i=0;i<endpoints.length;i++)for(let j=i+1;j<endpoints.length;j++)cables.push([i,j]);
        return {endpoints,cables};
      };
    }else{
      add(dialog,"p","Välj uttryckliga aktiva Eth100M-kablar från källan eller det fristående exemplet. Endast valda ändpunkter kopieras till labbet.");
      const explicitExample={id:"Fristående exempel",pair:[
        {system:"A",port:"eth0",label:"Exempel A / eth0"},
        {system:"B",port:"eth0",label:"Exempel B / eth0"}]};
      const choices=[explicitExample,...sourcePairs(state.document)];
      const list=add(dialog,"div"),rows=[];
      const query=field(dialog,"Sök kabel","search","");
      let page=0;
      // Selection and parameters are held in the authoring model, not in
      // DOM rows that are recycled while searching or paging.
      for(const [index,choice] of choices.entries())
        rows.push({choice,enabled:choices.length===1&&index===0,
          params:choice.pair.map((_,i)=>({activeMode:i===0,actorKey:1}))});
      function render(){
        list.replaceChildren();
        const match=rows.filter(r=>(r.choice.id+" "+r.choice.pair.map(x=>x.label).join(" ")).toLowerCase().includes(query.value.toLowerCase()));
        const size=20;page=Math.max(0,Math.min(page,Math.ceil(match.length/size)-1));
        for(const row of match.slice(page*size,(page+1)*size)){
          const box=add(list,"fieldset");
          const enabled=field(box,row.choice.id,"checkbox","");enabled.checked=row.enabled;
          enabled.onchange=()=>{row.enabled=enabled.checked;};
          for(const [i,endpoint] of row.choice.pair.entries()){
            add(box,"p",endpoint.label);
            if(protocol===2){
              const mode=field(box,"Aktivt LACP-läge","checkbox","");mode.checked=row.params[i].activeMode;
              mode.onchange=()=>{row.params[i].activeMode=mode.checked;};
              const key=field(box,"Actor key","number",row.params[i].actorKey);
              key.min="1";key.max="65535";key.step="1";key.required=true;
              key.oninput=()=>{row.params[i].actorKey=key.valueAsNumber;};
            }
          }
        }
        add(list,"p",match.length+" träffar · "+rows.filter(r=>r.enabled).length+" valda");
        if(page>0)action(list,"Föregående",()=>{page--;render();});
        if((page+1)*size<match.length)action(list,"Nästa",()=>{page++;render();});
      }
      query.oninput=()=>{page=0;render();};render();
      configuration=()=>{
        const endpoints=[],cables=[];
        for(const row of rows.filter(r=>r.enabled)){
          cables.push([endpoints.length,endpoints.length+1]);
          row.choice.pair.forEach((endpoint,i)=>{
            const params=protocol===2?{...row.params[i]}:{};
            if(protocol===2&&(!Number.isInteger(params.actorKey)||params.actorKey<1||params.actorKey>65535))
              throw Error("Actor key måste vara ett heltal 1–65535.");
            endpoints.push({...endpoint,params});
          });
        }
        return {endpoints,cables};
      };
    }
    nativeControl(dialog,api,protocol,configuration,openProject);
    dialog.showModal();
  };
}
