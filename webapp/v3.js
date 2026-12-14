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

  const apiRequest = window.SimApiClient.create({
    getAccessKey: () => sessionStorage.getItem(ACCESS_KEY) || "",
    csrfToken: document.body.dataset.csrfToken,
    includeErrorCode: true,
  });
  const api = (path, body) => apiRequest(path, {
    method: body === undefined ? "GET" : "POST",
    body,
  });


  // Imported from the independently tested DHCP presentation module.
  const analyzeDhcpFile = window.SimV3Dhcp.create({ $, api, statusText });
  const runController = window.SimV3Run.create({ $, api, download: apiRequest.download, state, clone, statusText, ensureUnchanged });
  const doRun = runController.doRun;
  const openNativeRoot = window.SimV3NativeRoot.create({
    $, api, state, ensureUnchanged, showForm, createField, jsonField, commit, statusText
  });

  let replacementGeneration = 0;
  let projectListGeneration = 0;
  function beginReplacement() {
    return {epoch:state.epoch, generation:++replacementGeneration};
  }
  function isCurrentReplacement(token) {
    return token.epoch===state.epoch &&
      token.generation===replacementGeneration;
  }
  function requireCurrentReplacement(token) {
    if (!isCurrentReplacement(token))
      throw Error("Ett senare arbetsytebyte ersatte det pågående svaret.");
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
    runController.updateButton();
  }

  async function validate(candidate, layout=state.layout) {
    return api("/api/projects/validate", {project:{document:candidate, viewLayout:layout}});
  }

  function requireLiveRunFinished() {
    if (runController.isLiveBusy()) throw Error("Avsluta den interaktiva körningen först.");
  }

  async function commit(change, checkCurrent = () => {}) {
    requireLiveRunFinished();
    if (state.busy) throw Error("En annan operation pågår.");
    const epoch = state.epoch;
    const candidate = clone(state.document);
    const layout = clone(state.layout);
    change(candidate, layout);
    state.busy = true;
    try {
      const verified = await validate(candidate, layout);
      ensureUnchanged(epoch);
      checkCurrent();
      state.document = verified.document;
      state.layout = verified.viewLayout;
      state.epoch++;
      // A committed document change also invalidates pending project lists
      // and replacement operations that were started from the old revision.
      replacementGeneration++;
      projectListGeneration++;
      state.dirty = true;
      state.run = null;
      $("run-status").textContent = "Dokumentet har ändrats. Tidigare motorresultat gäller inte denna revision.";
      updateReadiness(verified);
      render();
      statusText("Validerad v3-ändring · osparad");
    } finally {
      state.busy = false;
      runController.updateButton();
    }
  }

  function setDocument(verified, options={}) {
    requireLiveRunFinished();
    if (verified.document.schemaVersion !== 3) throw Error("Redigering kräver NetworkDocument v3.");
    state.document = verified.document;
    state.layout = verified.viewLayout;
    state.projectId = options.id || null;
    state.baseRevision = options.revision ?? null;
    state.name = options.name || "Nytt v3-nätverk";
    state.dirty = !options.saved;
    state.run = null;
    state.epoch++;
    replacementGeneration++;
    projectListGeneration++;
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

  const renderer = window.SimV3Renderer.create({$,state,button,commit,openRaw,statusText});
const {render} = renderer;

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
    if (runController.isLiveBusy()) {
      statusText("Avsluta den interaktiva körningen innan du sparar.");
      return;
    }
    if(!name) {statusText("Projektnamn saknas.");return;}
    const epoch=state.epoch;
    // A server save may complete after a newer presentation edit. Send
    // immutable snapshot data, never live mutable document/layout objects.
    const payload={name,document:clone(state.document),viewLayout:clone(state.layout)};
    const sourceSnapshot=JSON.stringify(payload.document);
    const layoutSnapshot=JSON.stringify(payload.viewLayout);
    const originalProjectId=state.projectId;
    if(state.projectId){
      payload.projectId=state.projectId;payload.baseRevision=state.baseRevision;
      payload.baseLayoutRevision=state.layout.layoutRevision ?? 0;
    }
    state.busy=true;
    try{
      const result=await api("/api/projects/save",payload);
      ensureUnchanged(epoch);
      if(state.projectId!==originalProjectId)
        throw Error("Projektidentiteten ändrades under sparningen.");
      const sourceUnchanged=JSON.stringify(state.document)===sourceSnapshot;
      const layoutUnchanged=JSON.stringify(state.layout)===layoutSnapshot;
      const nameUnchanged=state.name===name&&$("project-name").value.trim()===name;
      // Preserve the newer local edit, but adopt the server's committed
      // optimistic-concurrency tokens so the next save updates this project.
      state.projectId=result.id;state.baseRevision=result.revision;
      if(sourceUnchanged)state.document=result.document;
      if(layoutUnchanged)state.layout=result.viewLayout;
      else state.layout={...state.layout,
        layoutRevision:result.viewLayout.layoutRevision??0};
      if(nameUnchanged)state.name=result.name;
      state.dirty=!(sourceUnchanged&&layoutUnchanged&&nameUnchanged);
      state.epoch++;
      state.run=null;
      replacementGeneration++;
      projectListGeneration++;
      render();
      statusText(state.dirty
        ? "Servern sparade en äldre ögonblicksbild; senare ändringar finns kvar som osparade. Spara igen."
        : "Sparat atomiskt: revision "+result.revision);
    }catch(error){statusText("Sparning avvisad: "+error.message);}
    finally{state.busy=false;runController.updateButton();}
  }

  async function doOpen(){
    if(state.busy||!checkAbandon())return;
    const epoch=state.epoch,generation=++projectListGeneration;
    try{
      const items=(await api("/api/projects")).items;
      if(epoch!==state.epoch||generation!==projectListGeneration||state.busy)return;
      const select=$("projects");select.replaceChildren();
      for(const project of items){
        const option=document.createElement("option");
        option.value=project.id;option.textContent=project.name+" (revision "+project.revision+")";
        select.append(option);
      }
      $("projects-error").textContent="";
      $("confirm-open").disabled=false;
      $("projects-dialog").showModal();
    }catch(e){
      if(epoch===state.epoch&&generation===projectListGeneration)
        statusText(e.message);
    }
  }

  async function confirmOpen(){
    if(state.busy)return;
    const id=$("projects").value;if(!id)return;
    const token=beginReplacement();$("confirm-open").disabled=true;
    try{
      const project=await api("/api/projects/"+encodeURIComponent(id));
      requireCurrentReplacement(token);
      let d=project.document, saved=d.schemaVersion===3;
      if(!saved){
        const migrated=await api("/api/projects/migrate",{document:d,targetVersion:3});
        requireCurrentReplacement(token);
        d=migrated.document;
      }
      const verified=await validate(d,project.viewLayout);
      requireCurrentReplacement(token);
      setDocument(verified,{id:saved?id:null,revision:saved?project.document.revision:null,
        name:project.name,saved});
      $("projects-dialog").close();
      statusText(saved?"V3-projekt öppnat.":"Äldre projekt migrerat till v3 som ny osparad kopia.");
    }catch(e){
      if(isCurrentReplacement(token))$("projects-error").textContent=e.message;
    }finally{
      if(isCurrentReplacement(token))$("confirm-open").disabled=false;
    }
  }

  async function doImport(file){
    if(!file||state.busy||!checkAbandon())return;
    const token=beginReplacement();
    try{
      if(file.size>4*1024*1024)throw Error("Projektfilen överskrider 4 MiB.");
      const parsed=JSON.parse(await file.text());
      requireCurrentReplacement(token);
      const project=parsed.document?parsed:{document:parsed,viewLayout:{}};
      if(!project.document || typeof project.document!=="object")throw Error("Saknar dokument.");
      let d=project.document;
      if(d.schemaVersion!==3){
        d=(await api("/api/projects/migrate",{document:d,targetVersion:3})).document;
        requireCurrentReplacement(token);
      }
      const result=await validate(d,project.viewLayout||{});
      requireCurrentReplacement(token);
      setDocument(result,{name:project.name||file.name.replace(/\.(sim|json)$/i,""),saved:false});
      statusText("Projektfil validerad och importerad som v3. Inga nätverksfakta infererades.");
    }catch(e){
      if(isCurrentReplacement(token))statusText("Import avvisad: "+e.message);
    }finally{$("import-file").value="";}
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

  const sourceImport = {
    uploads:[],reports:[],candidate:null,epoch:null,generation:0,
    excludedTables:new Set(),excludedColumns:new Set()
  };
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
    // Every mapping, input or dialog change invalidates earlier async
    // inspection/preview receipts, including responses from an old document.
    sourceImport.generation++;
    sourceImport.candidate=null;sourceImport.epoch=null;
    $("table-apply").disabled=true;
    $("table-receipt").textContent="";
  }
  function currentTableOperation(epoch,generation){
    return epoch===state.epoch&&generation===sourceImport.generation&&
      $("table-dialog").open;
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
    if(!$("table-source").value){renderSourceCoverageDecisions();return;}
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
      selection.addEventListener("change",()=>{
        resetTablePreview();renderSourceCoverageDecisions();
      });
      fields.append(label,selection);
    }
    const tableKey=source.report.fileName+":"+source.index;
    sourceImport.excludedTables.delete(tableKey);
    const mapped=new Set([...fields.querySelectorAll("[data-map]")]
      .filter(select=>select.value!=="").map(select=>Number(select.value)));
    for(const column of mapped)
      sourceImport.excludedColumns.delete(tableKey+":"+column);
    renderSourceCoverageDecisions();
  }

  function renderSourceCoverageDecisions(){
    const container=$("table-source-decisions");container.replaceChildren();
    if(!sourceImport.reports.length)return;
    const selected=$("table-source").value;
    const selectedPair=selected?selected.split(":").map(Number):null;
    const selectedReport=selectedPair?sourceImport.reports[selectedPair[0]]:null;
    const selectedTable=selectedReport?.tables[selectedPair[1]];
    const selectedKey=selectedReport?selectedReport.fileName+":"+selectedPair[1]:null;
    const mapped=new Set([...$("table-fields").querySelectorAll("[data-map]")]
      .filter(select=>select.value!=="").map(select=>Number(select.value)));
    const choices=[];
    for(let fileIndex=0;fileIndex<sourceImport.reports.length;fileIndex++){
      const report=sourceImport.reports[fileIndex];
      report.tables.forEach((table,tableIndex)=>{
        const key=report.fileName+":"+tableIndex;
        if(!table.headers.length&&!table.rows.length)return;
        if(key!==selectedKey){
          const label=document.createElement("label"),check=document.createElement("input");
          check.type="checkbox";check.dataset.excludeTable="";
          check.checked=sourceImport.excludedTables.has(key);
          check.addEventListener("change",()=>{
            check.checked?sourceImport.excludedTables.add(key):sourceImport.excludedTables.delete(key);
            resetTablePreview();
          });
          label.append(check,document.createTextNode(
            `Exkludera tabellen ${report.fileName} · ${table.name} (${table.rows.length} datarader)`));
          choices.push(label);return;
        }
        table.headers.forEach((header,columnIndex)=>{
          const populated=table.rows.filter(row=>row.values[columnIndex]!==null
            &&row.values[columnIndex]!==""
            ||Object.hasOwn(row.formulas||{},columnIndex)).length;
          if(mapped.has(columnIndex)||(!header&&!populated))return;
          const columnKey=key+":"+columnIndex;
          const label=document.createElement("label"),check=document.createElement("input");
          check.type="checkbox";check.dataset.excludeColumn=String(columnIndex);
          check.checked=sourceImport.excludedColumns.has(columnKey);
          check.addEventListener("change",()=>{
            check.checked?sourceImport.excludedColumns.add(columnKey):sourceImport.excludedColumns.delete(columnKey);
            resetTablePreview();
          });
          label.append(check,document.createTextNode(
            `Exkludera källkolumn ${columnIndex+1} · ${header||"utan rubrik"} (${populated} celler)`));
          choices.push(label);
        });
      });
    }
    if(!choices.length)return;
    const heading=document.createElement("p");
    heading.className="v3-note";
    heading.textContent="Varje tabell och kolumn med källinnehåll måste mappas eller uttryckligen exkluderas. Exkludering sparas i importkvittot med källfilens SHA-256 och källplats.";
    container.append(heading,...choices);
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
    const epoch=state.epoch,generation=sourceImport.generation;
    try{
      const files=[...$("table-files").files];
      if(!files.length||files.length>20)throw Error("Välj 1–20 källfiler.");
      const total=files.reduce((sum,f)=>sum+f.size,0);
      if(total>10*1024*1024)throw Error("Välj högst 10 MiB i webbläsaren för säker begäransstorlek.");
      const uploads=await Promise.all(files.map(async file=>({
        fileName:file.name,contentBase64:await fileToBase64(file)
      })));
      if(!currentTableOperation(epoch,generation))return;
      const inspected=await api("/api/import/inspect",{files:uploads});
      if(!currentTableOperation(epoch,generation))return;
      sourceImport.uploads=uploads;
      sourceImport.reports=inspected.files||[];
      sourceImport.excludedTables.clear();sourceImport.excludedColumns.clear();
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
    }catch(error){
      if(currentTableOperation(epoch,generation))throw error;
    }
  }

  async function previewTableImport(){
    resetTablePreview();
    const epoch=state.epoch,generation=sourceImport.generation;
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
    const result=await api("/api/import/apply",{
      document:clone(state.document),files:sourceImport.uploads,
      mappings:[{fileName:source.report.fileName,tableIndex:source.index,target,columns}],
      tableDecisions:[...sourceImport.excludedTables].map(key=>{
        const split=key.lastIndexOf(":");
        return {fileName:key.slice(0,split),tableIndex:Number(key.slice(split+1)),action:"exclude"};
      }),
      columnDecisions:[...sourceImport.excludedColumns].map(key=>{
        const parts=key.split(":");
        return {fileName:parts.slice(0,-2).join(":"),tableIndex:Number(parts.at(-2)),
          columnIndex:Number(parts.at(-1)),action:"exclude"};
      })
    });
    if(!currentTableOperation(epoch,generation))return;
    sourceImport.candidate=result;
    sourceImport.epoch=epoch;
    $("table-apply").disabled=false;
    $("table-receipt").textContent=JSON.stringify({
      previewOnly:true,added:result.added,
      sourceFiles:result.receipt?.sourceFiles,
      sourceCells:result.receipt?.objects?.slice(0,20),
      excludedTables:result.receipt?.excludedTables,
      excludedColumns:result.receipt?.excludedColumns,
      engineCompilable:result.engineCompilable,
      engineBlocker:result.engineBlocker,
      note:"Förhandsgranskningen har INTE ändrat ditt v3-dokument."
    },null,2);
  }

  async function applyTableImport(){
    if(!sourceImport.candidate||sourceImport.epoch!==state.epoch)
      throw Error("Förhandsgranskningen är inaktuell. Granska igen.");
    const candidate=clone(sourceImport.candidate.document);
    const epoch=state.epoch,generation=sourceImport.generation;
    await commit(document=>Object.assign(document,candidate),()=>{
      if(!currentTableOperation(epoch,generation))
        throw Error("Förhandsgranskningen är inaktuell. Granska igen.");
    });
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
    $("edit-native-root").addEventListener("click",openNativeRoot);
    $("apply-simulation").addEventListener("click",async()=>{
      try{
        const time=$("time-limit").value.trim(),seed=Number($("seed").value);
        await commit(d=>{d.simulation={...d.simulation,simTimeLimit:time,seed};});
      }catch(e){statusText(e.message);}
    });
    $("project-name").addEventListener("change",()=>{
      state.name=$("project-name").value.trim();state.dirty=true;render();
    });
    $("new").addEventListener("click",async()=>{
      if(state.busy||!checkAbandon())return;
      const token=beginReplacement();
      try{
        const result=await validate(newGraph(),{positions:{},zoom:1});
        requireCurrentReplacement(token);
        setDocument(result,{name:"Nytt v3-nätverk"});
        statusText("Ny v3-graf skapad.");
      }catch(e){
        if(isCurrentReplacement(token))statusText(e.message);
      }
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
    $("table-dialog").addEventListener("close",resetTablePreview);
    $("table-files").addEventListener("change",()=>{
      sourceImport.uploads=[];sourceImport.reports=[];
      sourceImport.excludedTables.clear();sourceImport.excludedColumns.clear();
      $("table-mapping").hidden=true;
      $("table-source-decisions").replaceChildren();
      resetTablePreview();
    });
    $("table-inspect").addEventListener("click",async()=>{
      try{await inspectTableFiles();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("table-target").addEventListener("change",renderTableFields);
    $("table-source").addEventListener("change",()=>{
      sourceImport.excludedColumns.clear();renderTableFields();
    });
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
    $("run").addEventListener("click", () => doRun());
    $("run-live").addEventListener("click", () => doRun(true));
    for (const button of $("live-controls").querySelectorAll("[data-live-command]"))
      button.addEventListener("click", () => runController.commandLive(button.dataset.liveCommand));
    $("run-observe").addEventListener("click",runController.showObservations);
    $("run-export").addEventListener("click",runController.exportEvidence);
    $("dhcp-analyze").addEventListener("click",analyzeDhcpFile);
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
      try{await api("/api/auth/check",{});$("auth-dialog").close();
        window.dispatchEvent(new Event("sim-authenticated"));
        await initialize();}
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
