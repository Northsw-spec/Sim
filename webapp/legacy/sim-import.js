/* YadiLab legacy import/preview UI bound to Sim v3's authenticated
   source-aware CSV/XLSX/ODS inspector and explicit mapping transactions.
   No legacy file parser, no inferred topology, no importer-side simulation. */
import {attachImportSourceEvidence} from "./sim-import-source-evidence.js";
import {attachImportCoverage} from "./sim-import-coverage.js";
import {
  documentationDecisionSummary,documentationProfile,documentationProfileCandidates,
  renderDocumentationDecisions
} from "./sim-import-documentation.js";

const $ = id => document.getElementById(id);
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
  let importCoverage=null;
  function coverageReady(){return Boolean(importCoverage?.coverageReady());}
  function renderCoverageDecisions(){importCoverage?.renderCoverageDecisions();}
  function renderRowEditor(){importCoverage?.renderRowEditor();}
  function resetMapping(){importCoverage?.resetMapping();}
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
      sourceEvidence.refreshHistory();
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
              sourceEvidence.refreshHistory();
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
  importCoverage=attachImportCoverage({$,info,txt,option,resetCandidate});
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

  const sourceEvidence=attachImportSourceEvidence({
    $,api,getDocument,getEpoch,notify,info,uploadsFrom,createView,mappingFor,
    option,txt,resetCandidate,resetMapping,sourceRequired:SOURCE_REQUIRED,
    sourceOptional:SOURCE_OPTIONAL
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
    sourceEvidence.refreshHistory();
    notify("Granskad tabellimport tillämpad som kanonisk Sim v3-kandidat. "+
      "Källceller och SHA-256 ingår i importkvittot.");
  });
  sourceEvidence.refreshHistory();
  return {inspect,refreshHistory:sourceEvidence.refreshHistory};
}
