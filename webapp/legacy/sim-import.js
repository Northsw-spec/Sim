/* YadiLab legacy import/preview UI bound to Sim v3's authenticated
   source-aware CSV/XLSX/ODS inspector and explicit mapping transactions.
   No legacy file parser, no inferred topology, no importer-side simulation. */
const $ = id => document.getElementById(id);
const DOCUMENTATION_SHEETS = ["Nodes","Interfaces","Links","Zones","Layout","Metadata"];
const DOCUMENTATION_SOURCE_HEADERS = {
  Nodes:["nodeId","displayName","type","zoneId","Department","Floor / Area","Function"],
  Interfaces:["nodeId","interfaceId","name","IPv4","prefix"],
  Links:["linkId","nodeA","nodeB","kind","Medium","Training Note"],
  Zones:["zoneId","displayName","kind","Illustrative Subnet"],
  Layout:["nodeId","rank"],
  Metadata:["scenarioId","title","notice"]
};
function documentationProfileCandidates(reports) {
  if(reports.length!==1 || !reports[0].fileName?.toLowerCase().endsWith(".xlsx"))return [];
  const tables=reports[0].tables||[];
  // Keep the frontend and backend's named source-profile choices identical.
  return ["","SRC "].filter(prefix=>DOCUMENTATION_SHEETS.every(name=>
    tables.filter(t=>t.name===prefix+name).length===1));
}
function documentationProfile(reports) {
  const profiles=documentationProfileCandidates(reports);
  if(profiles.length!==1)return null;
  const prefix=profiles[0];
  return {prefix,sourceNames:new Set(DOCUMENTATION_SHEETS.map(name=>prefix+name))};
}
function recognizedDocumentationProfile(reports) {
  return documentationProfile(reports)!==null;
}
function renderDocumentationDecisions(container,reports,profile,onChange){
  container.replaceChildren();
  const report=reports[0];
  const requested=[];
  function add(labelText,details){
    const label=document.createElement("label");
    label.className="sim-source-exclusion";
    const input=document.createElement("input");input.type="checkbox";
    input.setAttribute("data-documentation-exclusion",details.kind);
    input.setAttribute("data-table-index",String(details.tableIndex));
    if(details.columnIndex!==undefined)
      input.setAttribute("data-column-index",String(details.columnIndex));
    const description=txt("span",labelText);
    label.append(input,description);container.append(label);requested.push(input);
    input.addEventListener("change",()=>onChange?.(current()));
  }
  (report.tables||[]).forEach((table,tableIndex)=>{
    if(profile.sourceNames.has(table.name)){
      const base=table.name.startsWith("SRC ")?table.name.slice(4):table.name;
      const known=new Set(DOCUMENTATION_SOURCE_HEADERS[base]||[]);
      table.headers.forEach((header,columnIndex)=>{
        if(!known.has(header))add(
          "Exkludera omappad kolumn ”"+(header||"(utan rubrik)")+"” i blad ”"+
            table.name+"”",
          {kind:"column",tableIndex,columnIndex});
      });
    }else if(table.headers.length||(table.rows||[]).length){
      add("Exkludera källblad ”"+table.name+"” ("+table.rows.length+" datarader)",
        {kind:"table",tableIndex});
    }
  });
  if(requested.length){
    const heading=txt("strong","Granska information som inte ingår i dokumentationsprofilen");
    const note=txt("p","Kandidaten byggs först när varje extra blad och omappad kolumn har uttryckligen exkluderats. Originalfilen behålls i källkvittot.","source-note");
    container.prepend(note,heading);
  }
  function current(){
    const tableDecisions=[],columnDecisions=[];
    for(const input of requested){
      if(!input.checked)continue;
      const tableIndex=Number(input.dataset.tableIndex);
      if(input.dataset.documentationExclusion==="table")
        tableDecisions.push({fileName:report.fileName,tableIndex,action:"exclude"});
      else columnDecisions.push({fileName:report.fileName,tableIndex,
        columnIndex:Number(input.dataset.columnIndex),action:"exclude"});
    }
    return {ready:requested.every(input=>input.checked),tableDecisions,columnDecisions};
  }
  return {current,ready:()=>current().ready};
}
function documentationDecisionSummary(receipt){
  const tables=(receipt?.excludedTables||[]).map(item=>item.table);
  const columns=(receipt?.excludedColumns||[]).map(item=>item.table+" · "+item.header);
  if(!tables.length&&!columns.length)return "Inga källblad eller kolumner exkluderades.";
  const parts=[];
  if(tables.length)parts.push("Exkluderade blad: "+tables.join(", "));
  if(columns.length)parts.push("Exkluderade kolumner: "+columns.join(", "));
  return parts.join(". ");
}
const SOURCE_REQUIRED = {
  elements:["id","kind","properties"],
  relations:["id","kind","sourceId","targetId","properties"],
  facts:["id","kind","kindVersion","data","references"]
};
const SOURCE_OPTIONAL = {
  elements:["parentId"],
  relations:[],
  facts:["ownerId"]
};
function txt(tag,value,cls){
  const element=document.createElement(tag);
  element.textContent=String(value??"");
  if(cls)element.className=cls;
  return element;
}
function option(parent,value,text){
  const o=document.createElement("option");o.value=value;o.textContent=text;parent.append(o);
}
function row(parent,fields,tag="tr"){
  const tr=document.createElement(tag);
  for(const field of fields)tr.append(txt(tag==="tr"?"td":"th",field));
  parent.append(tr);
}
function inspectCards(parent,reports){
  parent.replaceChildren();
  for(const report of reports){
    const summary=txt("h4",report.fileName);
    parent.append(summary,txt("p",
      "Originalfil SHA-256: "+report.sha256+" · "+report.sizeBytes+" bytes",
      "muted tiny"));
    for(const table of report.tables){
      const section=document.createElement("section");section.className="panel-section";
      section.append(txt("h5",table.name+" – "+table.rows.length+
        " datarader. Källblad: "+table.sheet));
      if(!table.headers.length){
        section.append(txt("p","Ingen tabellrubrik.","muted tiny"));
        parent.append(section);continue;
      }
      const grid=document.createElement("table");grid.className="sim-source-preview";
      const head=document.createElement("thead");
      row(head,table.headers.map((value,i)=>value||"(utan rubrik) ["+(i+1)+"]"),"tr");
      const body=document.createElement("tbody");
      for(const item of table.rows.slice(0,12)){
        row(body,item.values.map(v=>String(v??"").slice(0,180)));
      }
      grid.append(head,body);section.append(grid);
      if(table.rows.length>12){
        section.append(txt("p","Visar 12 av "+table.rows.length+
          " rader. Granskningsplanen kan använda hela källtabellen.","muted tiny"));
      }
      parent.append(section);
    }
  }
}
function fileToBase64(file){
  return new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onerror=()=>reject(Error("Misslyckades läsa "+file.name));
    reader.onload=()=>{
      const result=String(reader.result||"");
      const comma=result.indexOf(",");
      if(comma<0)return reject(Error("Felaktig källfilkodning"));
      resolve({fileName:file.name,contentBase64:result.slice(comma+1)});
    };
    reader.readAsDataURL(file);
  });
}
async function uploadsFrom(files){
  if(!files.length||files.length>20)throw Error("Välj 1–20 källfiler.");
  if(files.some(file=>!/\.(csv|xlsx|ods)$/i.test(file.name)))
    throw Error("Inspektionen stöder endast CSV, XLSX och ODS.");
  const length=files.reduce((sum,file)=>sum+file.size,0);
  if(length>10*1024*1024)throw Error(
    "Denna webbläsarimport begränsas till 10 MiB originalfiler.");
  const uploads=await Promise.all(files.map(fileToBase64));
  if(new Set(uploads.map(x=>x.fileName)).size!==uploads.length)
    throw Error("Källfiler måste ha unika filnamn.");
  return uploads;
}
function mappedSources(reports){
  const result=[];
  for(const report of reports){
    report.tables.forEach((table,i)=>{
      if(table.headers.length)result.push({
        fileName:report.fileName,tableIndex:i,
        label:report.fileName+" · "+table.name,
        headers:table.headers
      });
    });
  }
  return result;
}
function createView(parent,choices,onChange){
  const box=document.createElement("fieldset");
  box.className="sim-mapping-view";
  const legend=txt("legend","Explicit MappingView – Sim v3");
  const source= document.createElement("select"),target=document.createElement("select");
  source.className="control";target.className="control";
  for(const [i,choice] of choices.entries())option(source,String(i),choice.label);
  for(const id of Object.keys(SOURCE_REQUIRED))option(target,id,id);
  const fields=document.createElement("div");fields.className="v3-fields";
  function build(){
    fields.replaceChildren();
    const item=choices[Number(source.value)];
    const required=SOURCE_REQUIRED[target.value];
    for(const name of [...required,...SOURCE_OPTIONAL[target.value]]){
      const select=document.createElement("select");
      select.className="control";select.dataset.map=name;
      option(select,"","— Ej mappad —");
      item.headers.forEach((header,index)=>{
        option(select,String(index),(header||"(utan rubrik)")+" [kolumn "+(index+1)+"]");
      });
      const likely=item.headers.findIndex(x=>x.toLowerCase()===name.toLowerCase());
      if(likely>=0)select.value=String(likely);
      const label=txt("label",name+(required.includes(name)?" (obligatoriskt)":" (valfritt)"));
      label.append(select);fields.append(label);
      select.addEventListener("change",onChange);
    }
    onChange();
  }
  source.addEventListener("change",build);
  target.addEventListener("change",build);
  const remove=txt("button","Ta bort MappingView");
  remove.type="button";remove.className="btn btn-ghost";
  remove.addEventListener("click",()=>{box.remove();onChange();});
  box.append(legend,txt("p","Originaltabell","muted tiny"),source,
    txt("p","Sim v3-målobjekt","muted tiny"),target,fields,remove);
  parent.append(box);
  build();
  return box;
}
function mappingFor(box,choices){
  const selects=[...box.querySelectorAll("select")];
  const source=choices[Number(selects[0].value)], target=selects[1].value;
  const columns={};
  for(const sel of box.querySelectorAll("select[data-map]")){
    if(sel.value!=="")columns[sel.dataset.map]=Number(sel.value);
  }
  for(const field of SOURCE_REQUIRED[target]){
    if(!(field in columns))throw Error(
      source.label+" saknar obligatorisk kolumn: "+field);
  }
  if(new Set(Object.values(columns)).size!==Object.values(columns).length)
    throw Error("En källkolumn får inte användas till två olika v3-fält.");
  return {fileName:source.fileName,tableIndex:source.tableIndex,target,columns};
}

const PROFILE_KIND="sim.v3.mapping-profile";
const BUNDLE_KIND="sim.v3.source-bundle";
const MAX_PROFILE_BYTES=128*1024;
function jsonDownload(name,value){
  const blob=new Blob([JSON.stringify(value,null,2)+"\n"],{type:"application/json"});
  const url=URL.createObjectURL(blob);
  const a=document.createElement("a");
  a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1200);
}
function profileRules(profile){
  if(!profile||typeof profile!=="object"||Array.isArray(profile)||
      Object.keys(profile).sort().join(",")!=="kind,mappings,schemaVersion"||
      profile.kind!==PROFILE_KIND||profile.schemaVersion!==1||
      !Array.isArray(profile.mappings)||!profile.mappings.length||
      profile.mappings.length>50)throw Error("Ogiltigt eller ofullständigt Sim v3-profilformat.");
  return profile.mappings.map((mapping,i)=>{
    if(!mapping||typeof mapping!=="object"||Array.isArray(mapping)||
        Object.keys(mapping).sort().join(",")!=="columns,headers,target"||
        !Object.hasOwn(SOURCE_REQUIRED,mapping.target)||
        !Array.isArray(mapping.headers)||!mapping.headers.length||
        mapping.headers.length>512||
        mapping.headers.some(h=>typeof h!=="string"||h.length>200)||
        !mapping.columns||typeof mapping.columns!=="object"||
        Array.isArray(mapping.columns))throw Error("Ogiltig MappingView "+(i+1));
    const validFields=[...SOURCE_REQUIRED[mapping.target],
      ...SOURCE_OPTIONAL[mapping.target]];
    const entries=Object.entries(mapping.columns);
    if(entries.length>validFields.length||entries.length===0||
        entries.some(([field,index])=>!validFields.includes(field)||
          !Number.isInteger(index)||index<0||index>=mapping.headers.length)||
        SOURCE_REQUIRED[mapping.target].some(field=>!Object.hasOwn(mapping.columns,field))||
        new Set(entries.map(([,index])=>index)).size!==entries.length)
      throw Error("Profilen innehåller ogiltiga eller saknade fält i MappingView "+(i+1));
    return {
      target:mapping.target,headers:[...mapping.headers],
      columns:Object.fromEntries(entries)
    };
  });
}
function selectedReceipt(document){
  const imports=document?.provenance?.imports;
  const index=Number($("external-history-select")?.value);
  if(!Array.isArray(imports)||!imports.length)return null;
  if($("external-history-select") && (!Number.isInteger(index)||
      index<0||index>=imports.length))throw Error("Välj ett historiskt importkvitto.");
  return imports[$("external-history-select")?index:imports.length-1];
}
function matchingSources(reports,receipt){
  const sources=receipt?.sourceFiles;
  if(!Array.isArray(sources)||sources.length!==reports.length||
      !sources.length)throw Error("Antalet originalfiler stämmer inte med importkvittot.");
  for(let i=0;i<reports.length;i++){
    const expected=sources[i],actual=reports[i];
    if(!expected||expected.fileName!==actual.fileName||
       expected.sha256!==actual.sha256||
       expected.sizeBytes!==actual.sizeBytes)
      throw Error("Källfil "+(i+1)+" stämmer inte med kvittots filnamn, SHA-256 och storlek.");
  }
  return true;
}

export function attachSimImport({api,getDocument,getEpoch,makeEmptyDocument,confirmReplace,applyCandidate,notify}){
  const info={
    files:[],reports:[],choices:[],candidate:null,
    candidateEpoch:null,previewed:false,lastReceipt:null,
    pendingProfile:null,profileEpoch:null,rowDecisions:[],
    tableDecisions:[],columnDecisions:[],lastReceiptFiles:null,lastReceiptReports:null,
    previewFiles:[],previewCandidate:null,previewEpoch:null,
    externalDocumentCandidate:null,externalDocumentEpoch:null,
    externalDocumentationDecisions:null,
    inspectionGeneration:0,externalDocumentationRecognized:false
  };
  const dialogGenerations=new Map();
  let externalCloseAfterDocumentationApply=false;
  for(const id of ["preview-dialog","external-dialog"]){
    dialogGenerations.set(id,0);
    $(id).addEventListener("close",()=>dialogGenerations.set(id,dialogGenerations.get(id)+1));
  }
  $("preview-dialog").addEventListener("close",()=>{
    // A Preview dialog close invalidates any apply response still in flight.
    // Reopening the dialog must never revive the prior source approval.
    ++info.inspectionGeneration;
    info.previewCandidate=null;
    info.previewEpoch=null;
    info.previewFiles=[];
  });
  function guardApproval(id,matchesCandidate){
    const generation=dialogGenerations.get(id);
    return ()=>$(id).open && dialogGenerations.get(id)===generation && matchesCandidate();
  }
  const error=e=>notify("Källgranskning avvisad: "+(e?.message||String(e)));
  const bind=(id,fn)=>$(id)?.addEventListener("click",()=>Promise.resolve()
    .then(fn).catch(error));
  // The Legacy "Extern dokumentation" dialog originally exposed ONLY the
  // advanced MappingView path. Place a first-class, explicit approval route
  // near its file picker, before the long tables and history section.
  const guide=document.createElement("section");
  guide.id="external-documentation-guide";
  guide.className="sim-documentation-import sim-guided-external-import";
  guide.append(txt("h3","Importera dokumentet som nätverkstopologi"),
    txt("p","1. Välj en XLSX-fil ovan. 2. Klicka Inspektera valda filer. "+
      "3. Bygg dokumentationskandidat. 4. Godkänn och visa nätverket.",
      "source-note"));
  const guidedStatus=txt("p",
    "Ingen fil inspekterad ännu. Knappen för godkännande aktiveras först när "+
    "källprofilen och en granskbar kandidat har verifierats.","source-note");
  guidedStatus.id="external-documentation-status";
  guidedStatus.setAttribute("role","status");
  guidedStatus.setAttribute("aria-live","polite");
  const guidedDecisions=document.createElement("div");
  guidedDecisions.id="external-documentation-decisions";
  guidedDecisions.className="sim-documentation-decisions";
  const guidedBuild=txt("button","Bygg dokumentationskandidat");
  guidedBuild.id="external-documentation-build";
  guidedBuild.type="button";guidedBuild.className="btn btn-primary";
  guidedBuild.disabled=true;
  const guidedResult=document.createElement("div");
  guidedResult.id="external-documentation-result";
  guidedResult.setAttribute("role","status");
  guidedResult.setAttribute("aria-live","polite");
  const guidedApprove=txt("button","Godkänn och visa dokumentationsnätet");
  guidedApprove.id="external-documentation-approve";
  guidedApprove.type="button";guidedApprove.className="btn btn-primary";
  guidedApprove.disabled=true;
  guide.append(guidedStatus,guidedDecisions,guidedBuild,guidedResult,guidedApprove,
    txt("p","Den gamla knappen 'Godkänn och ersätt arbetsytan' längre ned "+
      "hör till avancerad MappingView-import och behövs INTE för detta "+
      "dokument. Dokumenterade samband blir inte automatiskt körbara "+
      "INET-kablar.","source-note"));

  $("external-inspect-files").after(guide);
  const coveragePanel=document.createElement("section");
  coveragePanel.id="external-coverage-decisions";
  coveragePanel.className="sim-documentation-import";
  coveragePanel.append(txt("h4","Granska alla tabeller och kolumner"),
    txt("p","Varje informationsbärande källa måste vara mappad eller uttryckligen exkluderad. "+
      "Kolumnbeslut gäller endast data; originalfilerna förblir oförändrade.","source-note"));
  const coverageStatus=txt("p","Inspektera originalfiler först.","source-note");
  coverageStatus.id="external-coverage-status";
  coverageStatus.setAttribute("role","status");
  coverageStatus.setAttribute("aria-live","polite");
  const coverageList=document.createElement("div");
  coverageList.id="external-coverage-list";
  coverageList.setAttribute("aria-live","polite");
  coveragePanel.append(coverageStatus,coverageList);
  $("external-views").after(coveragePanel);

  function resetGuidedImport(message) {
    info.externalDocumentCandidate=null;
    info.externalDocumentEpoch=null;
    info.externalDocumentationDecisions=null;
    info.externalDocumentationRecognized=false;
    guidedBuild.disabled=true;
    guidedApprove.disabled=true;
    guidedDecisions.replaceChildren();
    guidedResult.replaceChildren();
    guidedStatus.textContent=message||"Välj och inspektera en källfil.";
  }

  $("external-dialog").addEventListener("close",()=>{
    // Closing ends both the approval context and its source-binding context.
    // Reopening must require fresh files and MappingViews, never stale choices.
    ++info.inspectionGeneration;
    resetCandidate();
    info.files=[];info.reports=[];info.choices=[];
    info.tableDecisions=[];info.columnDecisions=[];info.rowDecisions=[];
    info.pendingProfile=null;info.profileEpoch=null;
    $("external-files").value="";
    $("external-file-choices").textContent="";
    $("external-sources").replaceChildren();
    $("external-source-focus").textContent="";
    $("external-views").replaceChildren();
    $("external-profile-bindings").replaceChildren();
    $("external-profile-confirm").disabled=true;
    $("external-profile-export").disabled=true;
    $("external-bundle-export").disabled=true;
    $("external-inspect-files").disabled=true;
    $("external-add-view").disabled=true;
    $("external-warning").checked=false;
    renderRowEditor();
    renderCoverageDecisions();
    resetGuidedImport(externalCloseAfterDocumentationApply?
      "Dokumentationsnätet importerades. Spara projektet för att behålla det.":
      "Dialogen stängdes. Kandidaten kasserades; inspektera källan igen.");
    externalCloseAfterDocumentationApply=false;
  });

  bind("external-documentation-build",async()=>{
    if(!info.externalDocumentationRecognized || info.files.length!==1)
      throw Error("Inspektera först en komplett XLSX-källprofil.");
    const decisions=info.externalDocumentationDecisions?.current();
    if(!decisions?.ready)
      throw Error("Exkludera varje omappat blad och varje omappad kolumn uttryckligen.");
    guidedBuild.disabled=true;
    guidedApprove.disabled=true;
    guidedResult.replaceChildren();
    guidedStatus.textContent="Validerar dokumentet och bygger en granskningskandidat…";
    const generation=info.inspectionGeneration,epoch=getEpoch();
    try{
      const candidate=await api("/api/import/apply",{
        document:makeEmptyDocument(),files:info.files,
        mode:"source-documented-graph-v3",
        tableDecisions:decisions.tableDecisions,
        columnDecisions:decisions.columnDecisions
      });
      if(generation!==info.inspectionGeneration||epoch!==getEpoch())
        throw Error("Filen eller arbetsytan ändrades under granskningen.");
      if(candidate.documentationOnly!==true||candidate.engineCompilable!==false||
        candidate.added?.facts!==0||!candidate.receipt?.sourceFiles?.length)
        throw Error("Kandidaten saknar källkvitto eller korrekt dokumentationsgräns.");
      info.externalDocumentCandidate=candidate;
      info.externalDocumentEpoch=epoch;
      guidedResult.append(txt("h4","Kandidat klar – ingen import har utförts"),
        txt("p",candidate.added.elements+" noder, "+
          candidate.added.relations+" dokumenterade samband och "+
          candidate.zoneCount+" zoner."),
        txt("p","Verifierat dokumentationsnät. Inga fysiska INET-portar "+
          "eller körbara kablar har hittats på.","source-note"),
        txt("p",documentationDecisionSummary(candidate.receipt),"source-note"),
        txt("p",candidate.sourceNotice||"","source-note"));
      guidedStatus.textContent="Granska sammanfattningen. Godkännandeknappen är nu aktiv.";
      guidedApprove.disabled=false;
      guidedApprove.focus();
    }catch(e){
      if(generation===info.inspectionGeneration){
        guidedBuild.disabled=false;
        guidedStatus.textContent="Kandidaten kunde inte byggas: "+e.message;
      }
      error(e);
    }
  });
  bind("external-documentation-approve",async()=>{
    const candidate=info.externalDocumentCandidate;
    if(!candidate||info.externalDocumentEpoch!==getEpoch()||
       !info.externalDocumentationRecognized)
      throw Error("Kandidaten har blivit inaktuell. Inspektera dokumentet på nytt.");
    if(!confirmReplace())return;
    guidedApprove.disabled=true;
    try{
      await applyCandidate(candidate.document,{documentationOnly:true,
        sourceTitle:candidate.sourceTitle,
        isCurrent:guardApproval("external-dialog",()=>info.externalDocumentCandidate===candidate)});
      externalCloseAfterDocumentationApply=true;
      $("external-dialog").close();
      info.lastReceipt=candidate.receipt;
      info.externalDocumentCandidate=null;
      resetGuidedImport("Dokumentationsnätet importerades. "+
        "Spara projektet för att behålla det.");
      refreshHistory();
      notify("Dokumentationsnätet importerades. "+
        "Spara projektet för att bevara topologin.");
    }catch(e){guidedApprove.disabled=false;throw e;}
  });

  async function inspect(files,previewOnly=false){
    const inspection=++info.inspectionGeneration;
    info.candidate=null;info.previewed=false;
    info.previewCandidate=null;info.previewEpoch=null;
    info.files=[];info.reports=[];info.choices=[];
    info.tableDecisions=[];info.columnDecisions=[];info.rowDecisions=[];
    $("external-views").replaceChildren();
    $("external-sources").replaceChildren();
    $("external-source-focus").textContent="";
    $("external-profile-bindings").replaceChildren();
    resetCandidate();
    renderRowEditor();
    renderCoverageDecisions();
    resetGuidedImport(previewOnly?
      "Förhandsgranskning öppnad. Avancerad import behöver ny källinspektion.":
      "Inspekterar originalfilen…");
    const uploads=await uploadsFrom(files);
    const response=await api("/api/import/inspect",{files:uploads});
    if(inspection!==info.inspectionGeneration)return;
    const reports=response.files||[];
    if(!reports.length)throw Error("Ingen validerad tabell kunde inspekteras.");
    if(previewOnly){
      info.previewFiles=uploads;
      const pane=$("preview-result");
      inspectCards(pane,reports);
      const controls=document.createElement("section");
      controls.className="sim-documentation-import";
      controls.append(txt("h3","Importera efter förhandsgranskning"));
      const profileCount=documentationProfileCandidates(reports).length;
      const recognize=profileCount===1;
      controls.append(txt("p",recognize?
        "Källprofilen känns igen. Bygg först en granskbar DOKUMENTATIONSKANDIDAT. "+
        "Noder, zoner och dokumenterade samband kan visas utan att påstå fysiska "+
        "INET-portar, körbara kablar eller paketresultat.":
        profileCount>1?
        "Flera kompletta dokumentationsprofiler hittades. Importen är tvetydig; "+
        "välj och mappa källtabeller uttryckligen.":
        "För annan tabellstruktur: fortsätt till den explicita kolumnmappningen. "+
        "Ingen automatisk tolkning eller import görs.","source-note"));
      const decisionPanel=document.createElement("div");
      decisionPanel.id="preview-documentation-decisions";
      decisionPanel.className="sim-documentation-decisions";
      const build=txt("button","Bygg dokumentationskandidat");
      build.id="preview-documentation-build";build.type="button";
      build.className="btn btn-primary";build.disabled=true;
      const proceed=txt("button","Fortsätt till import / kolumnmappning");
      proceed.id="preview-continue-to-import";proceed.type="button";
      proceed.className="btn btn-outline";
      const outcome=document.createElement("div");outcome.id="preview-import-result";
      outcome.setAttribute("role","status");outcome.setAttribute("aria-live","polite");
      controls.append(decisionPanel,build,proceed,outcome);pane.prepend(controls);
      const profile=recognize?documentationProfile(reports):null;
      let decisionForm=null;
      if(profile)decisionForm=renderDocumentationDecisions(
        decisionPanel,reports,profile,()=>{
          const current=decisionForm?.current();
          build.disabled=!current?.ready;
          if(info.previewCandidate){
            info.previewCandidate=null;info.previewEpoch=null;
            outcome.replaceChildren();
          }
        });
      build.disabled=!recognize||!decisionForm?.ready();
      proceed.addEventListener("click",()=>{
        $("preview-dialog").close();
        $("external-dialog").showModal();
        $("external-file-choices").textContent=uploads.map(x=>x.fileName).join("\n");
        inspect(files).catch(error);
      });
      build.addEventListener("click",async()=>{
        if(!recognize) return;
        const decisions=decisionForm?.current();
        if(!decisions?.ready){error(Error(
          "Exkludera varje omappat blad och varje omappad kolumn uttryckligen."));return;}
        build.disabled=true;outcome.replaceChildren();
        const inspection=info.inspectionGeneration,epoch=getEpoch(),
          dialogGeneration=dialogGenerations.get("preview-dialog");
        try{
          const candidate=await api("/api/import/apply",{
            document:makeEmptyDocument(),files:uploads,
            mode:"source-documented-graph-v3",
            tableDecisions:decisions.tableDecisions,
            columnDecisions:decisions.columnDecisions
          });
          if(inspection!==info.inspectionGeneration||epoch!==getEpoch()||
             dialogGeneration!==dialogGenerations.get("preview-dialog")||
             !$("preview-dialog").open)return;
          if(candidate.documentationOnly!==true || candidate.engineCompilable!==false ||
              candidate.added?.facts!==0 || !candidate.receipt?.sourceFiles?.length)
            throw Error("Importkvittot saknar dokumentationsgräns eller originalidentitet.");
          info.previewCandidate=candidate;info.previewEpoch=epoch;
          outcome.append(txt("h4","Kandidat klar – ingen import genomförd"),
            txt("p",candidate.added.elements+" noder, "+candidate.added.relations+
              " dokumenterade samband och "+candidate.zoneCount+" zoner. "+
              "INGEN fysisk INET-port eller körbar koppling har infererats."),
            txt("p",documentationDecisionSummary(candidate.receipt),"source-note"),
            txt("p",candidate.sourceNotice,"source-note"));
          const approve=txt("button","Godkänn och visa dokumentationsnätet");
          approve.id="preview-documentation-approve";
          approve.type="button";approve.className="btn btn-primary";
          outcome.append(approve);
          approve.addEventListener("click",async()=>{
            if(info.previewCandidate!==candidate || info.previewEpoch!==getEpoch()){
              error(Error("Källkandidaten är föråldrad. Granska filen igen."));return;
            }
            if(!confirmReplace())return;
            approve.disabled=true;
            try{
              await applyCandidate(candidate.document,{documentationOnly:true,
                sourceTitle:candidate.sourceTitle,
                isCurrent:guardApproval("preview-dialog",()=>info.previewCandidate===candidate)});
              $("preview-dialog").close();
              info.lastReceipt=candidate.receipt;
              info.previewCandidate=null;info.previewFiles=[];
              refreshHistory();
              notify("Dokumentationsöversikt importerad och zonindelad. "+
                "Nätet är INTE motorbundet; spara projektet för att behålla layouten.");
            }catch(e){approve.disabled=false;error(e);}
          });
        }catch(e){
          if(inspection===info.inspectionGeneration&&epoch===getEpoch()){
            build.disabled=false;error(e);
            outcome.append(txt("p","Kandidat avvisad: "+e.message));
          }
        }
      });
      notify("Källfil granskad. Använd knappen för att godkänna import efter kandidatkontroll.");
    }else{
      info.files=uploads;info.reports=reports;info.choices=mappedSources(reports);
      const profile=documentationProfile(reports);
      const ambiguousProfile=documentationProfileCandidates(reports).length>1;
      info.externalDocumentationRecognized=profile!==null;
      if(profile)info.externalDocumentationDecisions=renderDocumentationDecisions(
        guidedDecisions,reports,profile,()=>{
          const current=info.externalDocumentationDecisions?.current();
          guidedBuild.disabled=!current?.ready;
          if(info.externalDocumentCandidate){
            info.externalDocumentCandidate=null;info.externalDocumentEpoch=null;
            guidedApprove.disabled=true;guidedResult.replaceChildren();
          }
          guidedStatus.textContent=current?.ready?
            "Alla extra blad och kolumner har uttryckligen exkluderats. Bygg kandidaten igen.":
            "Markera uttryckliga exkluderingar för varje extra blad och omappad kolumn.";
        });
      guidedBuild.disabled=!info.externalDocumentationRecognized||
        !info.externalDocumentationDecisions?.ready();
      guidedStatus.textContent=info.externalDocumentationRecognized?
        "Komplett XLSX-källprofil hittad i "+reports[0].fileName+
        ". Granska och exkludera extra källinformation uttryckligen; klicka sedan Bygg dokumentationskandidat, granska antalet noder och "+
        "samband och godkänn därefter importen. Ingen MappingView behövs.":
        ambiguousProfile?
        "Flera kompletta dokumentationsprofiler hittades. Källan är tvetydig; "+
        "använd explicita MappingViews och välj tabellerna manuellt.":
        "Ingen komplett Nodes/Interfaces/Links/Zones/Layout/Metadata-profil "+
        "hittades. Använd avancerade MappingViews nedan för andra dokument.";
      $("external-dialog").scrollTop=0;
      info.pendingProfile=null;info.profileEpoch=null;info.lastReceipt=null;
      info.lastReceiptFiles=null;info.lastReceiptReports=null;
      info.rowDecisions=[];
      $("external-profile-bindings").replaceChildren();
      $("external-profile-confirm").disabled=true;
      $("external-profile-status").textContent="";
      inspectCards($("external-sources"),reports);
      $("external-source-focus").textContent=reports.map(x=>x.fileName+
        " · SHA-256 "+x.sha256).join("\n");
      $("external-add-view").disabled=!info.choices.length;
      renderCoverageDecisions();
      $("external-bundle-export").disabled=true;
      $("external-profile-export").disabled=true;
      renderRowEditor();
      $("external-views").replaceChildren();
      $("external-plan-button").disabled=true;
      $("external-candidate-button").disabled=true;
      $("external-apply").disabled=true;
      $("external-plan-result").replaceChildren();
      $("external-candidate-result").replaceChildren();
      notify("Inspekterade källfiler; välj explicita MappingViews.");
    }
  }
  $("preview-file").addEventListener("change",e=>{
    inspect([...e.target.files],true).catch(error);
  });
  const resetCandidate=()=>{
    info.candidate=null;
    $("external-candidate-button").disabled=true;
    $("external-apply").disabled=true;
    $("external-plan-result").replaceChildren();
    $("external-candidate-result").replaceChildren();
    $("external-plan-button").disabled=!coverageReady();
    $("external-profile-export").disabled=!$("external-views")
      .querySelector(".sim-mapping-view");
  };
  const coverageKey=(fileName,tableIndex)=>JSON.stringify([fileName,tableIndex]);
  const hasSourceValue=value=>value!==null&&value!==undefined&&value!=="";
  function tableHasInformation(table){
    return Boolean(table?.headers?.length||table?.rows?.length);
  }
  function columnHasInformation(table,index){
    const header=table?.headers?.[index];
    return hasSourceValue(header)||Boolean(table?.rows?.some(row=>
      hasSourceValue(row?.values?.[index])||
      Object.prototype.hasOwnProperty.call(row?.formulas||{},String(index))));
  }
  function mappedCoverage(){
    const mapped=new Map();
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    boxes.forEach((box,viewIndex)=>{
      const selects=box.querySelectorAll("select");
      const source=info.choices[Number(selects[0]?.value)];
      if(!source||!selects[1])return;
      const key=coverageKey(source.fileName,source.tableIndex);
      let entry=mapped.get(key);
      if(!entry){entry={views:[],columns:new Set()};mapped.set(key,entry);}
      entry.views.push(viewIndex+1);
      for(const field of box.querySelectorAll("select[data-map]"))
        if(field.value!=="")entry.columns.add(Number(field.value));
    });
    return mapped;
  }
  function coverageIssues(){
    const issues=[];
    if(!info.reports.length)return ["Inspektera originalfiler först."];
    const mapped=mappedCoverage();
    if(!mapped.size)issues.push("Skapa minst en MappingView.");
    for(const report of info.reports){
      for(const [tableIndex,table] of (report.tables||[]).entries()){
        const binding=mapped.get(coverageKey(report.fileName,tableIndex));
        const excludedTable=info.tableDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        const hasExcludedColumns=info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        if(!binding){
          if(tableHasInformation(table)&&!excludedTable)
            issues.push(report.fileName+" · "+table.name+" måste mappas eller exkluderas.");
          if(excludedTable&&hasExcludedColumns)
            issues.push(report.fileName+" · "+table.name+
              " kan inte exkluderas både som tabell och som kolumner.");
          continue;
        }
        if(excludedTable)
          issues.push(report.fileName+" · "+table.name+
            " är mappad och kan inte samtidigt exkluderas.");
        for(let columnIndex=0;columnIndex<(table.headers||[]).length;columnIndex++){
          const mappedColumn=binding.columns.has(columnIndex);
          const excluded=info.columnDecisions.some(d=>
            d.fileName===report.fileName&&d.tableIndex===tableIndex&&
            d.columnIndex===columnIndex);
          if(mappedColumn&&excluded)
            issues.push(report.fileName+" · "+table.name+
              " kolumn "+(columnIndex+1)+" är mappad och exkluderad.");
          else if(!mappedColumn&&columnHasInformation(table,columnIndex)&&!excluded)
            issues.push(report.fileName+" · "+table.name+
              " kolumn "+(columnIndex+1)+" måste mappas eller exkluderas.");
        }
      }
    }
    return issues;
  }
  function coverageReady(){
    return mappedCoverage().size>0&&coverageIssues().length===0;
  }
  function renderCoverageDecisions(){
    coveragePanel.hidden=!info.reports.length;
    coverageList.replaceChildren();
    const mapped=mappedCoverage();
    const columnReviewInputs=info.reports.reduce((total,report)=>
      total+(report.tables||[]).reduce((sum,table,tableIndex)=>{
        const key=coverageKey(report.fileName,tableIndex);
        const binding=mapped.get(key);
        const hasPriorDecision=info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        return sum+((binding||hasPriorDecision)?(table.headers||[]).length:0);
      },0),0);
    if(columnReviewInputs>5000){
      coverageList.append(txt("p","För många mappade kolumner för en säker interaktiv granskning. "+
        "Ta bort MappingViews eller välj färre källfiler innan du fortsätter.","source-note"));
      coverageStatus.textContent="Importplanen är låst: högst 5 000 kolumnbeslut kan granskas i UI:t.";
      $("external-plan-button").disabled=true;
      return;
    }
    for(const report of info.reports){
      for(const [tableIndex,table] of (report.tables||[]).entries()){
        const binding=mapped.get(coverageKey(report.fileName,tableIndex));
        const card=document.createElement("fieldset");
        card.className="panel-section";
        card.append(txt("legend",report.fileName+" · "+table.name));
        card.append(txt("p",(table.rows?.length||0)+" datarader · "+
          (table.headers?.length||0)+" kolumner"+
          (binding?" · MappingView "+binding.views.join(", "):" · ingen MappingView"),
          "muted tiny"));
        const tableLabel=txt("label","Exkludera hela tabellen (EXCLUDED_BY_USER)");
        const tableBox=document.createElement("input");
        tableBox.type="checkbox";tableBox.dataset.excludeTable="true";
        tableBox.dataset.fileName=report.fileName;
        tableBox.dataset.tableIndex=String(tableIndex);
        tableBox.checked=info.tableDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        tableLabel.prepend(tableBox);
        tableBox.addEventListener("change",()=>{
          info.tableDecisions=info.tableDecisions.filter(d=>
            !(d.fileName===report.fileName&&d.tableIndex===tableIndex));
          if(tableBox.checked)info.tableDecisions.push({
            fileName:report.fileName,tableIndex,action:"exclude"});
          resetCandidate();renderCoverageDecisions();
        });
        card.append(tableLabel);
        const showColumnDecisions=Boolean(binding)||info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        if(showColumnDecisions)for(let columnIndex=0;
            columnIndex<(table.headers||[]).length;columnIndex++){
          const header=table.headers[columnIndex];
          const mappedColumn=binding?.columns.has(columnIndex)||false;
          const checkboxLabel=txt("label",
            "Exkludera kolumn "+(columnIndex+1)+" · "+
            (header||"(utan rubrik)")+" (EXCLUDED_BY_USER)");
          const checkbox=document.createElement("input");
          checkbox.type="checkbox";checkbox.dataset.excludeColumn="true";
          checkbox.dataset.fileName=report.fileName;
          checkbox.dataset.tableIndex=String(tableIndex);
          checkbox.dataset.columnIndex=String(columnIndex);
          checkbox.checked=info.columnDecisions.some(d=>
            d.fileName===report.fileName&&d.tableIndex===tableIndex&&
            d.columnIndex===columnIndex);
          checkboxLabel.prepend(checkbox);
          checkbox.addEventListener("change",()=>{
            info.columnDecisions=info.columnDecisions.filter(d=>
              !(d.fileName===report.fileName&&d.tableIndex===tableIndex&&
                d.columnIndex===columnIndex));
            if(checkbox.checked)info.columnDecisions.push({
              fileName:report.fileName,tableIndex,columnIndex,action:"exclude"});
            resetCandidate();renderCoverageDecisions();
          });
          const columnStatus=mappedColumn?"mappad":
            columnHasInformation(table,columnIndex)?"granskning krävs":"ingen information";
          const columnBlock=document.createElement("div");
          columnBlock.className="check-line";
          columnBlock.append(checkboxLabel,txt("span"," · "+columnStatus,"muted tiny"));
          card.append(columnBlock);
        }
        coverageList.append(card);
      }
    }
    const issues=coverageIssues();
    coverageStatus.textContent=issues.length?
      "Importplanen är låst: "+issues.slice(0,4).join(" ")+
        (issues.length>4?" Fler beslut krävs.":""):
      "Alla informationsbärande tabeller och kolumner är uttryckligen mappade eller exkluderade.";
    $("external-plan-button").disabled=!coverageReady();
  }
  function renderRowEditor(){
    const editor=$("external-decision-editor"),listing=$("external-decision-list");
    editor.replaceChildren();listing.replaceChildren();
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!boxes.length){
      editor.append(txt("p","Skapa en MappingView för att välja källrader.","muted tiny"));
      return;
    }
    const label=txt("label","MappingView för radbeslut");
    const selection=document.createElement("select");selection.className="control";
    boxes.forEach((box,i)=>option(selection,String(i),"MappingView "+(i+1)));
    label.append(selection);
    const rowLabel=txt("label","Originalets radnummer (från källtabellen)");
    const rowNumber=document.createElement("input");rowNumber.className="control";
    rowNumber.type="number";rowNumber.min="1";rowNumber.max="1000000";
    rowNumber.step="1";rowNumber.placeholder="Exempel: 3";
    rowLabel.append(rowNumber);
    const exclude=txt("button","Exkludera angiven originalrad");
    exclude.type="button";exclude.className="btn btn-soft";
    exclude.addEventListener("click",()=>{
      try{
        const i=Number(selection.value),number=Number(rowNumber.value);
        const box=boxes[i],sourceIndex=Number(box?.querySelector("select")?.value);
        const source=info.choices[sourceIndex];
        const report=info.reports.find(r=>r.fileName===source?.fileName);
        const table=report?.tables?.[source?.tableIndex];
        if(!rowNumber.value.trim()||!Number.isInteger(number)||
            !table?.rows.some(r=>r.rowNumber===number))
          throw Error("Välj ett faktiskt originalradnummer från den inspekterade tabellen.");
        if(info.rowDecisions.some(d=>d.mappingIndex===i&&d.rowNumber===number))
          throw Error("Originalraden har redan exkluderats i denna MappingView.");
        info.rowDecisions.push({mappingIndex:i,rowNumber:number,action:"exclude"});
        resetCandidate();renderRowEditor();
      }catch(error){$("external-profile-status").textContent=
        "Radbeslut avvisat: "+error.message;}
    });
    editor.append(label,rowLabel,exclude,
      txt("p","Endast explicit exkludering stöds här. Inga källcellsvärden skrivs om.",
        "muted tiny"));
    for(const entry of info.rowDecisions){
      const item=document.createElement("div");item.className="panel-section";
      item.append(txt("span","MappingView "+(entry.mappingIndex+1)+
        " · originalrad "+entry.rowNumber+" · EXCLUDED_BY_USER"));
      const undo=txt("button","Ångra exkludering");undo.type="button";
      undo.className="btn btn-ghost";
      undo.addEventListener("click",()=>{
        info.rowDecisions=info.rowDecisions.filter(x=>x!==entry);
        resetCandidate();renderRowEditor();
      });
      item.append(undo);listing.append(item);
    }
  }
  const resetMapping=()=>{
    info.rowDecisions=[];
    resetCandidate();
    renderRowEditor();
    renderCoverageDecisions();
  };
  $("external-files").addEventListener("change",e=>{
    ++info.inspectionGeneration;
    const files=[...e.target.files];
    resetGuidedImport(files.length?
      "Vald fil: "+files.map(f=>f.name).join(", ")+
      ". Klicka Inspektera valda filer för att aktivera importen.":
      "Välj en XLSX-fil för att börja.");
    $("external-inspect-files").disabled=!files.length;
    $("external-file-choices").textContent=files.map(x=>x.name+" · "+x.size+" B").join("\n");
    info.files=[];info.reports=[];info.choices=[];
    info.tableDecisions=[];info.columnDecisions=[];info.rowDecisions=[];
    info.pendingProfile=null;info.profileEpoch=null;
    $("external-views").replaceChildren();
    $("external-sources").replaceChildren();
    $("external-source-focus").textContent="";
    $("external-profile-bindings").replaceChildren();
    renderRowEditor();
    $("external-profile-confirm").disabled=true;
    $("external-bundle-export").disabled=true;
    $("external-add-view").disabled=true;
    resetCandidate();
    renderCoverageDecisions();
  });
  bind("external-inspect-files",()=>inspect([...$("external-files").files]));
  bind("external-add-view",()=>{
    if(!info.choices.length)throw Error("Inspektera originalfiler först.");
    createView($("external-views"),info.choices,resetMapping);
    $("external-plan-button").disabled=!coverageReady();
  });

  bind("external-profile-export",()=>{
    if(!info.choices.length)throw Error("Inspektera originalfiler först.");
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!boxes.length)throw Error("Skapa minst en MappingView.");
    const mappings=boxes.map(box=>{
      const mapping=mappingFor(box,info.choices);
      const source=info.choices.find(x=>x.fileName===mapping.fileName&&
        x.tableIndex===mapping.tableIndex);
      if(!source)throw Error("MappingView saknar en aktuell originaltabell.");
      return {target:mapping.target,headers:[...source.headers],
        columns:mapping.columns};
    });
    const profile={schemaVersion:1,kind:PROFILE_KIND,mappings};
    profileRules(profile);
    jsonDownload("sim-v3-mapping-profile.json",profile);
    $("external-profile-status").textContent=
      "Profil exporterad: endast fält- och rubrikregler, inga originalrader eller filer.";
  });
  $("external-profile-file").addEventListener("change",async event=>{
    info.pendingProfile=null;
    $("external-profile-confirm").disabled=true;
    $("external-profile-bindings").replaceChildren();
    const file=event.target.files?.[0];
    if(!file)return;
    try{
      if(file.size>MAX_PROFILE_BYTES)throw Error("Profilen överstiger 128 KiB.");
      const rules=profileRules(JSON.parse(await file.text()));
      if(!info.choices.length)throw Error("Inspektera nya originalfiler före profilbindning.");
      info.pendingProfile=rules;info.profileEpoch=getEpoch();
      for(const [i,rule] of rules.entries()){
        const label=txt("label","MappingView "+(i+1)+" → "+rule.target+
          ". Välj originaltabell manuellt:");
        const sel=document.createElement("select");sel.className="control";
        sel.dataset.profileBinding=String(i);
        option(sel,"","— Välj inspekterad tabell —");
        info.choices.forEach((source,index)=>option(sel,String(index),source.label));
        label.append(sel);$("external-profile-bindings").append(label);
        sel.addEventListener("change",()=>{
          $("external-profile-confirm").disabled=info.profileEpoch!==getEpoch()||
            [...$("external-profile-bindings").querySelectorAll("select")]
              .some(s=>s.value==="");
        });
      }
      $("external-profile-status").textContent=
        "Profil läst. Originaldata har INTE importerats; bind varje vy uttryckligen.";
    }catch(error){$("external-profile-status").textContent="Profil avvisad: "+error.message;
      info.pendingProfile=null;}
    finally{event.target.value="";}
  });
  bind("external-profile-confirm",()=>{
    if(!info.pendingProfile||info.profileEpoch!==getEpoch())
      throw Error("Profilen eller arbetsytan är inaktuell.");
    const picks=[...$("external-profile-bindings").querySelectorAll(
      "select[data-profile-binding]")];
    if(picks.length!==info.pendingProfile.length||picks.some(x=>x.value===""))
      throw Error("Samtliga mappningsvyer kräver explicit tabellbindning.");
    // Validate ALL selections before replacing a single existing MappingView.
    const binds=info.pendingProfile.map((rule,i)=>{
      const index=Number(picks[i].value),source=info.choices[index];
      if(!source||source.headers.length!==rule.headers.length||
          rule.headers.some((h,j)=>h!==source.headers[j]))
        throw Error("Tabell "+(i+1)+" har ändrade rubriker/kolumnordning. "+
          "Gör en ny manuell mappning i stället för att gissa.");
      return {rule,index};
    });
    $("external-views").replaceChildren();
    for(const {rule,index} of binds){
      const box=createView($("external-views"),info.choices,resetMapping);
      const [source,target]=box.querySelectorAll("select");
      source.value=String(index);target.value=rule.target;
      target.dispatchEvent(new Event("change"));
      for(const [field,column] of Object.entries(rule.columns)){
        const control=box.querySelector('select[data-map="'+field+'"]');
        if(!control)throw Error("Profilen har ett okänt mappningsfält.");
        control.value=String(column);
      }
    }
    resetCandidate();
    info.pendingProfile=null;
    $("external-profile-confirm").disabled=true;
    $("external-profile-status").textContent=
      "Explicit tabellbindning bekräftad. Kontrollera fälten och bygg ny granskningsplan.";
  });
  bind("external-bundle-export",()=>{
    const receipt=info.candidate?.receipt||info.lastReceipt;
    const files=info.candidate?info.files:info.lastReceiptFiles;
    const reports=info.candidate?info.reports:info.lastReceiptReports;
    if(!receipt||!files?.length||!reports?.length)
      throw Error("Inget komplett original- och importkvitto tillgängligt.");
    matchingSources(reports,receipt);
    jsonDownload("sim-v3-source-bundle.json",{
      schemaVersion:1,kind:BUNDLE_KIND,
      receipt:structuredClone(receipt),
      originals:files.map((file,i)=>({
        fileName:file.fileName,contentBase64:file.contentBase64,
        sizeBytes:reports[i].sizeBytes,sha256:reports[i].sha256
      }))
    });
    notify("Separat källpaket exporterat med originalbytes och SHA-256. "+
      "Projektfilen innehåller inte originalarbetsböcker.");
  });
  function refreshHistory(){
    const history=$("external-history");
    history.replaceChildren();
    const imports=getDocument()?.provenance?.imports;
    if(!Array.isArray(imports)||!imports.length){
      $("external-status").textContent="Inget historiskt importkvitto.";
      $("import-evidence-status").textContent="Inget historiskt importkvitto.";
      $("external-verification").textContent="";
      return;
    }
    const sel=document.createElement("select");
    sel.id="external-history-select";sel.className="control";
    imports.forEach((receipt,i)=>option(sel,String(i),
      "Import "+(i+1)+" · "+(receipt.appliedAt||"utan tidsstämpel")));
    sel.value=String(imports.length-1);
    history.append(txt("label","Välj importkvitto"),sel);
    function show(){
      const receipt=imports[Number(sel.value)];
      const sources=receipt?.sourceFiles||[];
      const message="Historisk proveniens: "+sources.length+
        " originalfil(er), "+(receipt?.objects?.length||0)+
        " spårbara källrader. Återanslut filerna för SHA-256-kontroll.";
      $("external-status").textContent=message;
      $("import-evidence-status").textContent=message;
      const list=txt("pre",sources.map(s=>s.fileName+" · SHA-256 "+
        s.sha256+" · "+s.sizeBytes+" bytes").join("\n"));
      history.querySelector("pre")?.remove();history.append(list);
      $("external-verification").textContent="";
    }
    sel.addEventListener("change",show);show();
  }
  async function verifyReattached(uploads,receipt){
    const checked=await api("/api/import/inspect",{files:uploads});
    matchingSources(checked.files||[],receipt);
    return checked.files.length;
  }
  $("external-reattach-files").addEventListener("change",async event=>{
    try{
      const receipt=selectedReceipt(getDocument());
      if(!receipt)throw Error("Inget historiskt importkvitto öppnat.");
      const uploads=await uploadsFrom([...event.target.files]);
      const number=await verifyReattached(uploads,receipt);
      $("external-verification").textContent="VERIFIERAT: "+number+
        " originalfiler matchar importkvittots namn, ordning, storlek och SHA-256.";
    }catch(error){$("external-verification").textContent=
      "EJ VERIFIERAT: "+error.message;}
    finally{event.target.value="";}
  });
  $("external-bundle-file").addEventListener("change",async event=>{
    try{
      const receipt=selectedReceipt(getDocument());
      if(!receipt)throw Error("Inget historiskt importkvitto öppnat.");
      const file=event.target.files?.[0];
      if(!file||file.size>15*1024*1024)
        throw Error("Källpaketet saknas eller överstiger 15 MiB.");
      const bundle=JSON.parse(await file.text());
      if(!bundle||bundle.kind!==BUNDLE_KIND||bundle.schemaVersion!==1||
          !Array.isArray(bundle.originals)||bundle.originals.length>20||
          !bundle.originals.length)
        throw Error("Ogiltigt Sim v3-källpaket.");
      const uploads=bundle.originals.map(item=>{
        if(!item||typeof item.fileName!=="string"||
            typeof item.contentBase64!=="string"||
            !/^[A-Za-z0-9+/]*={0,2}$/.test(item.contentBase64))
          throw Error("Källpaketet har en ogiltig originalfil.");
        return {fileName:item.fileName,contentBase64:item.contentBase64};
      });
      const n=await verifyReattached(uploads,receipt);
      matchingSources(bundle.originals,receipt);
      $("external-verification").textContent="VERIFIERAT KÄLLPAKET: "+
        n+" originalfiler matchar tidigare inspektion och historiskt SHA-256-kvitto.";
    }catch(error){$("external-verification").textContent=
      "EJ VERIFIERAT: "+error.message;}
    finally{event.target.value="";}
  });

  bind("external-plan-button",async()=>{
    const choices=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!choices.length)throw Error("Skapa minst en MappingView.");
    const mappings=choices.map(x=>mappingFor(x,info.choices));
    const inspection=info.inspectionGeneration,epoch=getEpoch();
    const document=getDocument();
    const result=await api("/api/import/apply",{
      document,files:info.files,mappings,
      rowDecisions:info.rowDecisions.map(x=>({...x})),
      tableDecisions:info.tableDecisions.map(x=>({...x})),
      columnDecisions:info.columnDecisions.map(x=>({...x}))
    });
    if(inspection!==info.inspectionGeneration||epoch!==getEpoch())return;
    info.candidate=result;
    info.candidateEpoch=epoch;
    $("external-bundle-export").disabled=true;
    const pane=$("external-plan-result");
    pane.replaceChildren();
    pane.append(txt("h4","Kandidat granskningsbar – INTE tillämpad"),
      txt("pre",JSON.stringify({
        added:result.added,
        excluded:result.excluded,
        excludedRows:result.receipt?.excludedRows,
        excludedTables:result.receipt?.excludedTables,
        excludedColumns:result.receipt?.excludedColumns,
        originalFiles:result.receipt?.sourceFiles,
        sourceCells:result.receipt?.objects?.slice(0,15),
        engineCompilable:result.engineCompilable,
        engineBlocker:result.engineBlocker,
      },null,2)));
    $("external-candidate-button").disabled=false;
    $("external-apply").disabled=true;
    $("external-bundle-export").disabled=false;
    notify("Granskningsplan beräknad, ingen ändring av källnätverket.");
  });
  bind("external-candidate-button",()=>{
    if(!info.candidate)throw Error("Skapa granskningsplan först.");
    const pane=$("external-candidate-result");pane.replaceChildren();
    pane.append(txt("h4","V3-kandidat med oförändrade originalceller"),
      txt("p","Kandidaten innehåller "+info.candidate.document.elements.length+
        " resurser, "+info.candidate.document.relations.length+" relationer och "+
        info.candidate.document.facts.length+" fakta. "+
        "En explicit godkännandehandling krävs innan den tillämpas."));
    $("external-apply").disabled=!$("external-warning").checked;
  });
  $("external-warning").addEventListener("change",()=>{
    $("external-apply").disabled=!(info.candidate&&
      info.candidateEpoch===getEpoch()&&$("external-warning").checked);
  });
  bind("external-apply",async()=>{
    if(!info.candidate||info.candidateEpoch!==getEpoch()||
        !$("external-warning").checked)throw Error(
        "Kandidaten är inaktuell eller saknar explicit godkännande.");
    const candidate=info.candidate;
    await applyCandidate(candidate.document,{
      isCurrent:guardApproval("external-dialog",()=>info.candidate===candidate &&
        $("external-warning").checked)
    });
    info.lastReceipt=candidate.receipt;
    info.lastReceiptFiles=info.files;
    info.lastReceiptReports=info.reports;
    $("external-dialog").close();
    info.candidate=null;
    $("external-bundle-export").disabled=false;
    refreshHistory();
    notify("Granskad tabellimport tillämpad som kanonisk Sim v3-kandidat. "+
      "Källceller och SHA-256 ingår i importkvittot.");
  });
  refreshHistory();
  return {inspect,refreshHistory};
}
