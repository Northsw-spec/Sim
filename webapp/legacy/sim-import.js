/* YadiLab legacy import/preview UI bound to Sim v3's authenticated
   source-aware CSV/XLSX/ODS inspector and explicit mapping transactions.
   No legacy file parser, no inferred topology, no importer-side simulation. */
import {attachImportSourceEvidence} from "./sim-import-source-evidence.js";
import {attachImportCoverage} from "./sim-import-coverage.js";
import {createImportInspector} from "./sim-import-inspection.js";
import {createGuidedDocumentationImport} from "./sim-import-guided-documentation.js";
import {createMappingView,mappingFor,SOURCE_REQUIRED,SOURCE_OPTIONAL} from "./sim-import-mapping.js";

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
    guidedImport.dialogClosed();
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
    guidedImport.reset(files.length?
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

  const guidedImport=createGuidedDocumentationImport({
    $,api,applyCandidate,confirmReplace,error,getEpoch,guardApproval,info,
    makeEmptyDocument,notify,
    refreshSourceEvidence:()=>sourceEvidence.refreshHistory(),txt
  });
  const importInspector=createImportInspector({
    $,api,applyCandidate,confirmReplace,dialogGenerations,error,getEpoch,
    guidedApprove:guidedImport.controls.approve,
    guidedBuild:guidedImport.controls.build,
    guidedDecisions:guidedImport.controls.decisions,
    guidedResult:guidedImport.controls.result,
    guidedStatus:guidedImport.controls.status,
    guardApproval,info,makeEmptyDocument,notify,
    refreshSourceEvidence:()=>sourceEvidence.refreshHistory(),
    renderCoverageDecisions,renderRowEditor,resetCandidate,
    resetGuidedImport:guidedImport.reset,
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
