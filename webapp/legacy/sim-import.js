/* YadiLab legacy import/preview UI bound to Sim v3's authenticated
   source-aware CSV/XLSX/ODS inspector and explicit mapping transactions.
   No legacy file parser, no inferred topology, no importer-side simulation. */
import {attachImportSourceEvidence} from "./sim-import-source-evidence.js";
import {attachImportCoverage} from "./sim-import-coverage.js";
import {createImportInspector} from "./sim-import-inspection.js";
import {createMappingView,mappingFor,SOURCE_REQUIRED,SOURCE_OPTIONAL} from "./sim-import-mapping.js";
import {documentationDecisionSummary} from "./sim-import-documentation.js";

const $ = id => document.getElementById(id);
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
    createMappingView($("external-views"),info.choices,resetMapping);
    $("external-plan-button").disabled=!coverageReady();
  });

  const sourceEvidence=attachImportSourceEvidence({
    $,api,getDocument,getEpoch,notify,info,uploadsFrom,mappingFor,
    option,txt,resetCandidate,resetMapping,createView:createMappingView,sourceRequired:SOURCE_REQUIRED,
    sourceOptional:SOURCE_OPTIONAL
  });

  const importInspector=createImportInspector({
    $,api,applyCandidate,confirmReplace,dialogGenerations,error,getEpoch,
    guardApproval,info,makeEmptyDocument,notify,
    refreshSourceEvidence:()=>sourceEvidence.refreshHistory(),
    renderCoverageDecisions,renderRowEditor,resetCandidate,resetGuidedImport,
    uploadsFrom
  });
  const inspect=importInspector.inspect;
  $("preview-file").addEventListener("change",e=>{
    inspect([...e.target.files],true).catch(error);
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
