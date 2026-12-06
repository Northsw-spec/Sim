"use strict";
/* Canonical NetworkDocument v3 editor. No v1/v2 projections are used for editing. */
(() => {
  const $ = id => document.getElementById(id);
  const ROOT_KIND = "network.device";
  const ACCESS_KEY = "sim-local-access-key";
  const statusText = text => { $("status").textContent = text; };
  const clone = value => structuredClone(value);
  const state = {
    document: newGraph(), layout: {positions: {}, zoom: 1}, projectId: null,
    baseRevision: null, name: "Nytt v3-nätverk", epoch: 0,
    busy: false, dirty: true, readiness: null, run: null, schema: {},
    models: [], editing: null, poll: 0
  };

  function newGraph() {
    return {schemaVersion:3, id:"network-"+crypto.randomUUID().replace(/-/g,"").slice(0,20),
      revision:0, elements:[], relations:[], facts:[],
      simulation:{simTimeLimit:"10s",seed:1},
      inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
  }

  async function api(path, body) {
    const headers = {"X-Sim-Access-Key":sessionStorage.getItem(ACCESS_KEY)||""};
    if (body !== undefined) {
      headers["Content-Type"]="application/json";
      headers["X-Sim-CSRF"]=document.body.dataset.csrfToken;
    }
    const response = await fetch(path, {
      method:body===undefined?"GET":"POST", headers, cache:"no-store",
      body:body===undefined?undefined:JSON.stringify(body)
    });
    const data = await response.json().catch(()=>({}));
    if (!response.ok) {
      const error = data.error || {};
      throw Error((error.code ? error.code+": " : "") + (error.message || "HTTP "+response.status));
    }
    return data;
  }

  function ensureUnchanged(epoch) {
    if (state.epoch !== epoch) throw Error("Arbetsytan ändrades under förfrågan; inget skrevs över.");
  }

  function updateReadiness(result) {
    state.readiness = {compilable: result.engineCompilable, blocker: result.engineBlocker};
    $("readiness").textContent = result.engineCompilable
      ? "Källdokumentet är giltigt och den aktuella adapterkedjan kan kompilera. Det är INTE ett verifierat motorresultat."
      : "Giltigt dokument, men motorblockerat: " + (result.engineBlocker?.code || "UNKNOWN") +
        " – " + (result.engineBlocker?.message || "Ingen exekveringsadapter");
    $("run").disabled = !result.engineCompilable || state.busy;
  }

  async function validate(candidate, layout=state.layout) {
    return api("/api/projects/validate", {project:{document:candidate, viewLayout:layout}});
  }

  async function commit(change) {
    if (state.busy) throw Error("En annan operation pågår.");
    const epoch = state.epoch;
    const candidate = clone(state.document);
    const layout = clone(state.layout);
    change(candidate, layout);
    state.busy = true;
    try {
      const verified = await validate(candidate, layout);
      ensureUnchanged(epoch);
      state.document = verified.document;
      state.layout = verified.viewLayout;
      state.epoch++;
      state.dirty = true;
      state.run = null;
      $("run-status").textContent = "Dokumentet har ändrats. Tidigare motorresultat gäller inte denna revision.";
      updateReadiness(verified);
      render();
      statusText("Validerad v3-ändring · osparad");
    } finally {
      state.busy = false;
      $("run").disabled = !state.readiness?.compilable;
    }
  }

  function setDocument(verified, options={}) {
    if (verified.document.schemaVersion !== 3) throw Error("Redigering kräver NetworkDocument v3.");
    state.document = verified.document;
    state.layout = verified.viewLayout;
    state.projectId = options.id || null;
    state.baseRevision = options.revision ?? null;
    state.name = options.name || "Nytt v3-nätverk";
    state.dirty = !options.saved;
    state.run = null;
    state.epoch++;
    updateReadiness(verified);
    $("run-status").textContent = "Ingen motorkörning för aktuell dokumentrevision.";
    render();
  }

  function button(label, fn, title=label) {
    const el = document.createElement("button");
    el.type="button"; el.textContent=label;el.title=title;el.addEventListener("click",fn);
    return el;
  }

  function uniqueId(prefix) {
    const ids = new Set([...state.document.elements,...state.document.relations,...state.document.facts].map(e=>e.id));
    for (let k=1; k<100000; k++) {
      const id=prefix+"-"+k;
      if (!ids.has(id)) return id;
    }
    throw Error("Kunde inte skapa en unik identitet.");
  }

  function recordCard(collection, record) {
    const div=document.createElement("div");div.className="v3-record";
    const text=document.createElement("div"), strong=document.createElement("strong"),small=document.createElement("small");
    strong.textContent=record.id;small.textContent=record.kind +
      (record.kindVersion ? "@"+record.kindVersion : "") +
      (record.ownerId ? " · ägare "+record.ownerId : "");
    text.append(strong,small);
    const actions=document.createElement("span");actions.className="v3-record-actions";
    actions.append(
      button("Redigera",()=>openRaw(collection,record)),
      button("Ta bort",async()=>{
        if (!confirm("Ta bort "+record.id+"? Servern avvisar kvarvarande referenser."))return;
        try { await commit(doc=> { doc[collection]=doc[collection].filter(x=>x.id!==record.id); }); }
        catch(e){statusText(e.message);}
      })
    );
    div.append(text,actions);
    return div;
  }

  function render() {
    const d=state.document;
    $("project-title").textContent=state.name+(state.dirty?" · osparad":"");
    $("project-name").value=state.name;
    $("time-limit").value=d.simulation.simTimeLimit;
    $("seed").value=String(d.simulation.seed);
    for(const [key,output] of [["elements","elements-list"],["relations","relations-list"],["facts","facts-list"]]) {
      $(output).replaceChildren(...d[key].map(record=>recordCard(key,record)));
      if(!d[key].length) $(output).textContent="Inga "+(key==="facts"?"fakta":"objekt")+" ännu.";
    }
    draw(d);
  }

  function draw(d) {
    const svg=$("graph"),ns="http://www.w3.org/2000/svg";
    svg.replaceChildren();
    const nodes=d.elements.filter(e=>e.kind===ROOT_KIND);
    const positions=new Map(nodes.map((n,i)=>{
      const explicit=state.layout.positions?.[n.id];
      return [n.id, explicit || {x:140+(i%4)*230,y:130+Math.floor(i/4)*150}];
    }));
    const maxY=Math.max(560,Math.ceil(nodes.length/4)*150+100);
    svg.setAttribute("viewBox","0 0 980 "+maxY);
    const make=(tag,attrs,text)=>{const el=document.createElementNS(ns,tag);
      for(const [key,value] of Object.entries(attrs))el.setAttribute(key,String(value));
      if(text!==undefined)el.textContent=String(text);return el;};
    const byId=new Map(d.elements.map(e=>[e.id,e]));
    for(const edge of d.relations.filter(r=>r.kind==="network.physical-link")){
      const a=byId.get(edge.sourceId),b=byId.get(edge.targetId);
      const pa=positions.get(a?.parentId),pb=positions.get(b?.parentId);
      if(!pa||!pb)continue;
      svg.append(make("line",{x1:pa.x,y1:pa.y,x2:pb.x,y2:pb.y,stroke:"#48b1d1","stroke-width":3}));
      svg.append(make("text",{x:(pa.x+pb.x)/2,y:(pa.y+pb.y)/2-8,
        fill:"#dcebf8","font-size":12,"text-anchor":"middle"},edge.id));
    }
    for(const node of nodes){
      const p=positions.get(node.id),g=make("g",{role:"group","aria-label":node.id});
      g.append(make("rect",{x:p.x-78,y:p.y-35,width:156,height:70,rx:10,fill:"#264866",
        stroke:"#7eabc9","stroke-width":2}));
      const title=node.id.length>22?node.id.slice(0,19)+"…":node.id;
      g.append(make("text",{x:p.x,y:p.y-6,fill:"#ffffff","font-size":15,
        "text-anchor":"middle"},title));
      g.append(make("text",{x:p.x,y:p.y+18,fill:"#c2dcec","font-size":11,
        "text-anchor":"middle"},(node.properties?.binding?.nedType||"obunden").split(".").at(-1)));
      svg.append(g);
    }
    if(!nodes.length)svg.append(make("text",{x:490,y:280,fill:"#b7c8db",
      "font-size":19,"text-anchor":"middle"},"Lägg till en enhet för att skapa en topologi"));
  }

  function createField(container, label, name, value, type="text", opts=null) {
    const block=document.createElement("div"),heading=document.createElement("label");
    heading.htmlFor="field-"+name;heading.textContent=label;
    let control;
    if(type==="textarea"){
      control=document.createElement("textarea");
      control.value=typeof value==="string"?value:JSON.stringify(value,null,2);
    }else if(type==="select"){
      control=document.createElement("select");
      for(const [val,title] of opts||[]){const option=document.createElement("option");option.value=val;
        option.textContent=title;control.append(option);}
      control.value=value??"";
    }else {
      control=document.createElement("input");control.type=type;
      control.value=value??"";
    }
    control.id="field-"+name;control.dataset.field=name;block.append(heading,control);
    container.append(block);return control;
  }
  function jsonField(name){
    try {return JSON.parse($("field-"+name).value);}
    catch(e){throw Error("Fältet "+name+" måste innehålla giltig JSON: "+e.message);}
  }

  function showForm(title,build,apply){
    const dialog=$("editor-dialog");
    $("editor-title").textContent=title;
    $("editor-error").textContent="";
    $("editor-fields").replaceChildren();
    build($("editor-fields"));
    $("record-form").onsubmit=async event=>{
      event.preventDefault();
      if(state.busy)return;
      $("confirm-edit").disabled=true;
      try{await apply();dialog.close();}catch(e){$("editor-error").textContent=e.message;}
      finally{$("confirm-edit").disabled=false;}
    };
    dialog.showModal();
  }

  function openRaw(collection,existing=null) {
    const defaultRecord=collection==="elements"?
      {id:uniqueId("resource"),kind:"network.logical-interface",properties:{}}:
      collection==="relations"?
      {id:uniqueId("relation"),kind:"network.logical-relation",sourceId:"",targetId:"",properties:{}}:
      {id:uniqueId("fact"),kind:"network.ipv4.address",kindVersion:1,
        ownerId:"",data:{address:"192.0.2.1",prefixLength:24},references:[]};
    showForm((existing?"Redigera ":"Skapa ")+collection, container=>{
      createField(container,"Kanoniskt v3-objekt (JSON)","record",existing||defaultRecord,"textarea");
      const note=document.createElement("p");note.className="v3-note";
      note.textContent="Redigera endast v3-fälten. Okända protokollfakta kan sparas men inte köras. En befintlig identitet får inte ändras av misstag.";
      container.append(note);
    }, async()=>{
      const record=jsonField("record");
      if(!record || typeof record!=="object" || Array.isArray(record))
        throw Error("v3-objektet måste vara ett JSON-objekt.");
      if(existing && record.id!==existing.id)throw Error("Objektets identitet får inte bytas vid redigering.");
      await commit(d=>{
        const array=d[collection],index=existing?array.findIndex(x=>x.id===existing.id):-1;
        if(existing && index<0)throw Error("Objektet finns inte längre.");
        if(existing)array[index]=record;else array.push(record);
      });
    });
  }

  function openDevice() {
    const modelOptions=[
      ["inet.node.inet.StandardHost","StandardHost"],
      ["inet.node.inet.Router","Router"],
      ["inet.node.ethernet.EthernetSwitch","EthernetSwitch"],
      ["inet.node.ospfv2.OspfRouter","OspfRouter"],
      ["inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator","Ipv4NetworkConfigurator"],
      ["inet.linklayer.configurator.common.L2NetworkConfigurator","L2NetworkConfigurator"]
    ];
    showForm("Ny fysisk v3-enhet med explicita portar",container=>{
      createField(container,"Stabilt enhets-ID","id",uniqueId("device"));
      createField(container,"Versionbunden NED-modell","type",modelOptions[0][0],"select",modelOptions);
      createField(container,"Gate-storlekar (JSON-objekt, t.ex. ethg:2)","gates",{"ethg":1},"textarea");
      createField(container,"NED-parametrar (JSON-objekt)","params",{},"textarea");
      $("field-type").addEventListener("change",()=>{
        if($("field-type").value.includes("Configurator")) $("field-gates").value="{}";
      });
    },async()=>{
      const id=$("field-id").value.trim(),type=$("field-type").value;
      const gates=jsonField("gates"),params=jsonField("params");
      if(!gates||typeof gates!=="object"||Array.isArray(gates)||!params||
         typeof params!=="object"||Array.isArray(params))throw Error("Gates och parametrar måste vara JSON-objekt.");
      await commit(d=>{
        const occupied=new Set([...d.elements,...d.relations,...d.facts].map(x=>x.id));
        if(occupied.has(id))throw Error("Dubblett-ID");
        const items=[{id,kind:ROOT_KIND,properties:{
          binding:{engine:"inet",nedType:type,gateSizes:gates,parameters:params}
        }}];
        for(const [gate,count] of Object.entries(gates)){
          if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(gate)||
             !Number.isInteger(count)||count<1||count>8192)throw Error("Ogiltigt gate-värde.");
          for(let index=0;index<count;index++){
            const proposed=("port-"+id+"-"+gate+"-"+index).slice(0,128);
            let port=proposed,n=1;
            while(occupied.has(port)||items.some(x=>x.id===port)){port=("port-"+id).slice(0,96)+"-"+n++; }
            items.push({id:port,kind:"network.interface",parentId:id,properties:{
              mediaKind:gate==="ethg"?"network.ethernet":"network.other",
              adminState:"up",binding:{gate,index}
            }});
          }
        }
        d.elements.push(...items);
      });
    });
  }

  function openLink() {
    const ports=state.document.elements.filter(e=>e.kind==="network.interface"&&e.properties?.binding);
    const occupied=new Set(state.document.relations.filter(r=>r.kind==="network.physical-link")
      .flatMap(r=>[r.sourceId,r.targetId]));
    const options=ports.filter(p=>!occupied.has(p.id)).map(p=>[
      p.id,p.parentId+"."+p.properties.binding.gate+"["+p.properties.binding.index+"] ("+p.id+")"
    ]);
    if(options.length<2){statusText("Två lediga fysiska portar krävs.");return;}
    showForm("Ny explicit fysisk länk",container=>{
      createField(container,"Länk-ID","id",uniqueId("link"));
      createField(container,"Källport","source",options[0][0],"select",options);
      createField(container,"Målport","target",options[1][0],"select",options);
      createField(container,"NED-kanal (tomt = direkt koppling)","channel",
        "inet.node.ethernet.Eth100M");
    },async()=>{
      const id=$("field-id").value.trim(),sourceId=$("field-source").value;
      const targetId=$("field-target").value,channel=$("field-channel").value.trim();
      await commit(d=>{
        const properties=channel?{channelType:channel,channelParameters:{}}:{};
        d.relations.push({id,kind:"network.physical-link",sourceId,targetId,properties});
      });
    });
  }

  function openFact() {
    const entries=Object.keys(state.schema);
    const choices=entries.map(value=>[value,value]);
    choices.push(["other","Annat okänt versionsbundet faktum"]);
    const owners=[["","Ingen ägare"],...[...state.document.elements,...state.document.relations,
      ...state.document.facts].map(e=>[e.id,e.id+" ("+e.kind+")"])];
    showForm("Nytt versionerat v3-protokollfaktum",container=>{
      const kindSelect=createField(container,"Faktatyp (kind@version)","kind",entries[0]||"other","select",choices);
      createField(container,"Faktum-ID","id",uniqueId("fact"));
      createField(container,"Ägar-ID","owner","", "select",owners);
      createField(container,"Data (JSON, deklarativa fält i faktaschemat)","data",{},"textarea");
      createField(container,"Referenser (JSON-lista med role/targetId)","references",[],"textarea");
      const note=document.createElement("p");note.className="v3-note";note.id="kind-note";
      container.append(note);
      const renderNote=()=>{
        const s=state.schema[kindSelect.value]||{};
        note.textContent="Obligatoriska fält: "+JSON.stringify(s.required||[])+
          " · Roller: "+Object.keys(s.roles||{}).join(", ");
      };
      kindSelect.addEventListener("change",renderNote);renderNote();
    },async()=>{
      const rawKind=$("field-kind").value;
      const kindKey=rawKind==="other"?prompt("Ange kind@version, t.ex. vendor.routing.bgp@1"):rawKind;
      const match=/^([a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+)@([1-9][0-9]*)$/.exec(kindKey||"");
      if(!match)throw Error("Faktatyp kräver namnrymd och @version.");
      const record={id:$("field-id").value.trim(),kind:match[1],kindVersion:Number(match[2]),
        data:jsonField("data"),references:jsonField("references")};
      const owner=$("field-owner").value;if(owner)record.ownerId=owner;
      await commit(d=>d.facts.push(record));
    });
  }

  function openOverrides() {
    showForm("V3: explicita INET-expertinställningar",container=>{
      createField(container,"inetOverrides-objekt (JSON)","overrides",state.document.inetOverrides,"textarea");
    },async()=>{
      const overrides=jsonField("overrides");
      await commit(d=>{d.inetOverrides=overrides;});
    });
  }

  function checkAbandon() {
    return !state.dirty || confirm("Osparade v3-ändringar går förlorade. Fortsätta?");
  }

  async function validateCurrent() {
    const epoch=state.epoch;statusText("Validerar…");
    try{const response=await validate(state.document,state.layout);
      ensureUnchanged(epoch);updateReadiness(response);statusText("Dokumentvalidering klar.");
    }catch(error){statusText(error.message);}
  }

  async function doSave(){
    if(state.busy)return;
    const name=$("project-name").value.trim();
    if(!name) {statusText("Projektnamn saknas.");return;}
    const epoch=state.epoch;
    state.busy=true;
    try{
      const payload={name,document:state.document,viewLayout:state.layout};
      if(state.projectId){
        payload.projectId=state.projectId;payload.baseRevision=state.baseRevision;
      }
      const result=await api("/api/projects/save",payload);
      ensureUnchanged(epoch);
      state.projectId=result.id;state.baseRevision=result.revision;
      state.document=result.document;state.layout=result.viewLayout;
      state.name=result.name;state.dirty=false;state.epoch++;
      render();statusText("Sparat atomiskt: revision "+result.revision);
    }catch(error){statusText("Sparning avvisad: "+error.message);}
    finally{state.busy=false;}
  }

  async function doOpen(){
    if(!checkAbandon())return;
    try{
      const items=(await api("/api/projects")).items;
      const select=$("projects");select.replaceChildren();
      for(const project of items){
        const option=document.createElement("option");
        option.value=project.id;option.textContent=project.name+" (revision "+project.revision+")";
        select.append(option);
      }
      $("projects-error").textContent="";
      $("projects-dialog").showModal();
    }catch(e){statusText(e.message);}
  }

  async function confirmOpen(){
    const id=$("projects").value;if(!id)return;
    const epoch=state.epoch;$("confirm-open").disabled=true;
    try{
      const project=await api("/api/projects/"+encodeURIComponent(id));
      let d=project.document, saved=d.schemaVersion===3;
      if(!saved){
        const migrated=await api("/api/projects/migrate",{document:d,targetVersion:3});
        d=migrated.document;
      }
      const verified=await validate(d,project.viewLayout);
      ensureUnchanged(epoch);
      setDocument(verified,{id:saved?id:null,revision:saved?project.document.revision:null,
        name:project.name,saved});
      $("projects-dialog").close();
      statusText(saved?"V3-projekt öppnat.":"Äldre projekt migrerat till v3 som ny osparad kopia.");
    }catch(e){$("projects-error").textContent=e.message;}
    finally{$("confirm-open").disabled=false;}
  }

  async function doImport(file){
    if(!file||!checkAbandon())return;
    const epoch=state.epoch;
    try{
      if(file.size>4*1024*1024)throw Error("Projektfilen överskrider 4 MiB.");
      const parsed=JSON.parse(await file.text());
      const project=parsed.document?parsed:{document:parsed,viewLayout:{}};
      if(!project.document || typeof project.document!=="object")throw Error("Saknar dokument.");
      let d=project.document;
      if(d.schemaVersion!==3){
        d=(await api("/api/projects/migrate",{document:d,targetVersion:3})).document;
      }
      const result=await validate(d,project.viewLayout||{});
      ensureUnchanged(epoch);
      setDocument(result,{name:project.name||file.name.replace(/\.(sim|json)$/i,""),saved:false});
      statusText("Projektfil validerad och importerad som v3. Inga nätverksfakta infererades.");
    }catch(e){statusText("Import avvisad: "+e.message);}
    finally{$("import-file").value="";}
  }

  function doExport(){
    const project={schemaVersion:1,name:state.name,document:state.document,viewLayout:state.layout};
    const blob=new Blob([JSON.stringify(project,null,2)+"\n"],{type:"application/json"});
    const url=URL.createObjectURL(blob),anchor=document.createElement("a");
    anchor.download=(state.name.toLowerCase().replace(/[^a-z0-9_-]+/g,"-")||"sim-v3")+".sim";
    anchor.href=url;document.body.append(anchor);anchor.click();anchor.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1200);
    statusText("Källtroget v3-projekt exporterat.");
  }

  async function doRun(){
    if(!state.readiness?.compilable || state.busy)return;
    const epoch=state.epoch;
    try{
      const documentSnapshot=clone(state.document),fingerprint=JSON.stringify(documentSnapshot);
      const result=await api("/api/runs",{document:documentSnapshot});
      ensureUnchanged(epoch);
      state.run={id:result.id,epoch,fingerprint};
      $("run-status").textContent="Körning köad: "+result.id+"\n"+"Status: "+result.status;
      statusText("Verklig motorstart begärd. Körresultat är ännu inte verifierat.");
      pollRun(state.run);
    }catch(e){statusText("Motorstart avvisad: "+e.message);}
  }

  async function pollRun(token){
    if(!state.run||state.run!==token)return;
    try{
      const run=await api("/api/runs/"+encodeURIComponent(token.id));
      if(state.run!==token||state.epoch!==token.epoch||
         JSON.stringify(state.document)!==token.fingerprint)return;
      $("run-status").textContent=JSON.stringify({
        id:run.id,status:run.status,verification:run.verificationStatus||null,
        scenarioId:run.scenarioId||null,
        engineStatus:run.engineStatus||null,error:run.error||null
      },null,2);
      if(["QUEUED","PREPARING","RUNNING"].includes(run.status)){
        setTimeout(()=>pollRun(token),1300);
      }else{
        statusText("Körning avslutad: "+run.status+". Läs observerad evidens och körstatus separat.");
      }
    }catch(e){statusText("Kunde inte läsa körstatus: "+e.message);}
  }

  const sourceImport = {uploads:[],reports:[],candidate:null,epoch:null};
  const sourceRequired = {
    elements:["id","kind","properties"],
    relations:["id","kind","sourceId","targetId","properties"],
    facts:["id","kind","kindVersion","data","references"]
  };
  const sourceOptional = {
    elements:["parentId","sourceIdentity"],relations:["sourceIdentity"],
    facts:["ownerId","sourceIdentity"]
  };

  function resetTablePreview(){
    sourceImport.candidate=null;sourceImport.epoch=null;
    $("table-apply").disabled=true;
    $("table-receipt").textContent="";
  }

  function tableSource(){
    const pair=$("table-source").value.split(":").map(Number);
    const report=sourceImport.reports[pair[0]],table=report?.tables[pair[1]];
    if(!report||!table)throw Error("Välj en inspekterad källtabell.");
    return {report,table,index:pair[1]};
  }

  function renderTableFields(){
    resetTablePreview();
    const fields=$("table-fields");fields.replaceChildren();
    if(!$("table-source").value)return;
    const source=tableSource(),target=$("table-target").value;
    for(const field of [...sourceRequired[target],...sourceOptional[target]]){
      const label=document.createElement("label");label.textContent=
        field+(sourceRequired[target].includes(field)?" (obligatoriskt)":" (valfritt)");
      label.htmlFor="table-map-"+field;
      const selection=document.createElement("select");
      selection.id="table-map-"+field;selection.dataset.map=field;
      const blank=document.createElement("option");blank.value="";blank.textContent="— Ej mappad —";
      selection.append(blank);
      source.table.headers.forEach((value,i)=>{
        const option=document.createElement("option");
        option.value=String(i);option.textContent=(value||"(utan rubrik)")+" [kolumn "+(i+1)+"]";
        selection.append(option);
      });
      selection.addEventListener("change",resetTablePreview);
      fields.append(label,selection);
    }
  }

  function fileToBase64(file){
    return new Promise((resolve,reject)=>{
      const reader=new FileReader();
      reader.onerror=()=>reject(Error("Kunde inte läsa källfil: "+file.name));
      reader.onload=()=>{
        const result=String(reader.result||"");
        const comma=result.indexOf(",");
        if(comma<0)return reject(Error("Felaktig källfilskodning."));
        resolve(result.slice(comma+1));
      };
      reader.readAsDataURL(file);
    });
  }

  async function inspectTableFiles(){
    $("table-error").textContent="";
    $("table-mapping").hidden=true;
    resetTablePreview();
    const files=[...$("table-files").files];
    if(!files.length||files.length>20)throw Error("Välj 1–20 källfiler.");
    const total=files.reduce((sum,f)=>sum+f.size,0);
    if(total>10*1024*1024)throw Error("Välj högst 10 MiB i webbläsaren för säker begäransstorlek.");
    sourceImport.uploads=await Promise.all(files.map(async file=>({
      fileName:file.name,contentBase64:await fileToBase64(file)
    })));
    const inspected=await api("/api/import/inspect",{files:sourceImport.uploads});
    sourceImport.reports=inspected.files||[];
    const options=$("table-source");
    options.replaceChildren();
    for(let i=0;i<sourceImport.reports.length;i++){
      const report=sourceImport.reports[i];
      report.tables.forEach((table,j)=>{
        if(!table.headers.length)return;
        const option=document.createElement("option");option.value=i+":"+j;
        option.textContent=report.fileName+" · "+table.name+
          " ("+table.rows.length+" datarader)";
        options.append(option);
      });
    }
    if(!options.options.length)throw Error("Inga läsbara tabeller med rubriker hittades.");
    $("table-mapping").hidden=false;
    renderTableFields();
  }

  async function previewTableImport(){
    resetTablePreview();
    const source=tableSource(),target=$("table-target").value;
    const columns={};
    for(const selection of $("table-fields").querySelectorAll("[data-map]")){
      if(selection.value!=="")columns[selection.dataset.map]=Number(selection.value);
    }
    const missing=sourceRequired[target].filter(field=>!(field in columns));
    if(missing.length)throw Error("Ange källkolumn för obligatoriska fält: "+missing.join(", "));
    const unique=new Set(Object.values(columns));
    if(unique.size!==Object.values(columns).length)
      throw Error("Samma källkolumn får inte användas för flera olika v3-fält.");
    const epoch=state.epoch;
    const result=await api("/api/import/apply",{
      document:state.document,files:sourceImport.uploads,
      mappings:[{fileName:source.report.fileName,tableIndex:source.index,target,columns}]
    });
    ensureUnchanged(epoch);
    sourceImport.candidate=result;
    sourceImport.epoch=epoch;
    $("table-apply").disabled=false;
    $("table-receipt").textContent=JSON.stringify({
      previewOnly:true,added:result.added,
      sourceFiles:result.receipt?.sourceFiles,
      sourceCells:result.receipt?.objects?.slice(0,20),
      engineCompilable:result.engineCompilable,
      engineBlocker:result.engineBlocker,
      note:"Förhandsgranskningen har INTE ändrat ditt v3-dokument."
    },null,2);
  }

  async function applyTableImport(){
    if(!sourceImport.candidate||sourceImport.epoch!==state.epoch)
      throw Error("Förhandsgranskningen är inaktuell. Granska igen.");
    const candidate=clone(sourceImport.candidate.document);
    await commit(document=>Object.assign(document,candidate));
    resetTablePreview();
    $("table-dialog").close();
    statusText("Källtroget v3-importkvitto verifierat; projektet har osparade ändringar.");
  }

  function bind(){
    $("cancel-edit").addEventListener("click",()=>$("editor-dialog").close());
    $("cancel-open").addEventListener("click",()=>$("projects-dialog").close());
    $("new-device").addEventListener("click",openDevice);
    $("new-link").addEventListener("click",openLink);
    $("new-element").addEventListener("click",()=>openRaw("elements"));
    $("new-relation").addEventListener("click",()=>openRaw("relations"));
    $("new-fact").addEventListener("click",openFact);
    $("edit-overrides").addEventListener("click",openOverrides);
    $("apply-simulation").addEventListener("click",async()=>{
      try{
        const time=$("time-limit").value.trim(),seed=Number($("seed").value);
        await commit(d=>{d.simulation={simTimeLimit:time,seed};});
      }catch(e){statusText(e.message);}
    });
    $("project-name").addEventListener("change",()=>{
      state.name=$("project-name").value.trim();state.dirty=true;render();
    });
    $("new").addEventListener("click",async()=>{
      if(!checkAbandon())return;
      try{const result=await validate(newGraph(),{positions:{},zoom:1});
        setDocument(result,{name:"Nytt v3-nätverk"});statusText("Ny v3-graf skapad.");}
      catch(e){statusText(e.message);}
    });
    $("validate").addEventListener("click",validateCurrent);
    $("save").addEventListener("click",doSave);
    $("open").addEventListener("click",doOpen);
    $("confirm-open").addEventListener("click",confirmOpen);
    $("table-import").addEventListener("click",()=>{
      $("table-error").textContent="";
      $("table-dialog").showModal();
    });
    $("table-close").addEventListener("click",()=>$("table-dialog").close());
    $("table-inspect").addEventListener("click",async()=>{
      try{await inspectTableFiles();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("table-target").addEventListener("change",renderTableFields);
    $("table-source").addEventListener("change",renderTableFields);
    $("table-preview").addEventListener("click",async()=>{
      try{await previewTableImport();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("table-apply").addEventListener("click",async()=>{
      try{await applyTableImport();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("import").addEventListener("click",()=>$("import-file").click());
    $("import-file").addEventListener("change",e=>doImport(e.target.files[0]));
    $("export").addEventListener("click",doExport);
    $("run").addEventListener("click",doRun);
    $("arrange").addEventListener("click",async()=>{
      try{
        await commit((d,l)=>{l.positions={};
          d.elements.filter(e=>e.kind===ROOT_KIND).forEach((e,i)=>{
            l.positions[e.id]={x:140+(i%4)*230,y:130+Math.floor(i/4)*150};
          });
        });
      }catch(e){statusText(e.message);}
    });
    $("unlock").addEventListener("click",async()=>{
      sessionStorage.setItem(ACCESS_KEY,$("access-key").value);
      try{await api("/api/auth/check",{});$("auth-dialog").close();await initialize();}
      catch(e){$("auth-error").textContent=e.message;}
    });
    window.addEventListener("beforeunload",e=>{
      if(!state.dirty)return;
      e.preventDefault();e.returnValue="";
    });
  }

  async function initialize(){
    try{
      const [schema,models,verified]=await Promise.all([
        api("/api/fact-schema-v3"),
        api("/api/models?limit=100"),
        validate(state.document,state.layout)
      ]);
      state.schema=schema.kinds||{};
      state.models=(models.items||[]).filter(x=>["module","network","simple"].includes(x.kind)).map(x=>x.type);
      updateReadiness(verified);
      state.document=verified.document;state.layout=verified.viewLayout;render();
      statusText("Autentiserad · v3-dokument giltigt.");
    }catch(e){statusText("Initiering avvisad: "+e.message);}
  }

  bind();render();
  if(sessionStorage.getItem(ACCESS_KEY)){
    api("/api/auth/check",{}).then(initialize).catch(()=>$("auth-dialog").showModal());
  }else $("auth-dialog").showModal();
})();
