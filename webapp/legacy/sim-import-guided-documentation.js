/* Owns the guided external-documentation import dialog and approval path. */
import {documentationDecisionSummary} from "./sim-import-documentation.js";

export function createGuidedDocumentationImport(dependencies){
  const {
    $,api,applyCandidate,confirmReplace,error,getEpoch,guardApproval,info,
    makeEmptyDocument,notify,refreshSourceEvidence,txt
  }=dependencies;
  let closeAfterDocumentationApply=false;

  const guide=document.createElement("section");
  guide.id="external-documentation-guide";
  guide.className="sim-documentation-import sim-guided-external-import";
  guide.append(txt("h3","Importera dokumentet som nätverkstopologi"),
    txt("p","1. Välj en XLSX-fil ovan. 2. Klicka Inspektera valda filer. "+
      "3. Bygg dokumentationskandidat. 4. Godkänn och visa nätverket.",
      "source-note"));
  const status=txt("p",
    "Ingen fil inspekterad ännu. Knappen för godkännande aktiveras först när "+
    "källprofilen och en granskbar kandidat har verifierats.","source-note");
  status.id="external-documentation-status";
  status.setAttribute("role","status");
  status.setAttribute("aria-live","polite");
  const decisions=document.createElement("div");
  decisions.id="external-documentation-decisions";
  decisions.className="sim-documentation-decisions";
  const build=txt("button","Bygg dokumentationskandidat");
  build.id="external-documentation-build";
  build.type="button";build.className="btn btn-primary";
  build.disabled=true;
  const result=document.createElement("div");
  result.id="external-documentation-result";
  result.setAttribute("role","status");
  result.setAttribute("aria-live","polite");
  const approve=txt("button","Godkänn och visa dokumentationsnätet");
  approve.id="external-documentation-approve";
  approve.type="button";approve.className="btn btn-primary";
  approve.disabled=true;
  guide.append(status,decisions,build,result,approve,
    txt("p","Den gamla knappen 'Godkänn och ersätt arbetsytan' längre ned "+
      "hör till avancerad MappingView-import och behövs INTE för detta "+
      "dokument. Dokumenterade samband blir inte automatiskt körbara "+
      "INET-kablar.","source-note"));
  $("external-inspect-files").after(guide);

  const controls={status,decisions,build,result,approve};
  function reset(message){
    info.externalDocumentCandidate=null;
    info.externalDocumentEpoch=null;
    info.externalDocumentationDecisions=null;
    info.externalDocumentationRecognized=false;
    build.disabled=true;
    approve.disabled=true;
    decisions.replaceChildren();
    result.replaceChildren();
    status.textContent=message||"Välj och inspektera en källfil.";
  }
  function dialogClosed(){
    reset(closeAfterDocumentationApply?
      "Dokumentationsnätet importerades. Spara projektet för att behålla det.":
      "Dialogen stängdes. Kandidaten kasserades; inspektera källan igen.");
    closeAfterDocumentationApply=false;
  }
  const bind=(id,fn)=>$(id)?.addEventListener("click",()=>Promise.resolve()
    .then(fn).catch(error));

  bind("external-documentation-build",async()=>{
    if(!info.externalDocumentationRecognized || info.files.length!==1)
      throw Error("Inspektera först en komplett XLSX-källprofil.");
    const current=info.externalDocumentationDecisions?.current();
    if(!current?.ready)
      throw Error("Exkludera varje omappat blad och varje omappad kolumn uttryckligen.");
    build.disabled=true;
    approve.disabled=true;
    result.replaceChildren();
    status.textContent="Validerar dokumentet och bygger en granskningskandidat…";
    const generation=info.inspectionGeneration,epoch=getEpoch();
    try{
      const candidate=await api("/api/import/apply",{
        document:makeEmptyDocument(),files:info.files,
        mode:"source-documented-graph-v3",
        tableDecisions:current.tableDecisions,
        columnDecisions:current.columnDecisions
      });
      if(generation!==info.inspectionGeneration||epoch!==getEpoch())
        throw Error("Filen eller arbetsytan ändrades under granskningen.");
      if(candidate.documentationOnly!==true||candidate.engineCompilable!==false||
        candidate.added?.facts!==0||!candidate.receipt?.sourceFiles?.length)
        throw Error("Kandidaten saknar källkvitto eller korrekt dokumentationsgräns.");
      info.externalDocumentCandidate=candidate;
      info.externalDocumentEpoch=epoch;
      result.append(txt("h4","Kandidat klar – ingen import har utförts"),
        txt("p",candidate.added.elements+" noder, "+
          candidate.added.relations+" dokumenterade samband och "+
          candidate.zoneCount+" zoner."),
        txt("p","Verifierat dokumentationsnät. Inga fysiska INET-portar "+
          "eller körbara kablar har hittats på.","source-note"),
        txt("p",documentationDecisionSummary(candidate.receipt),"source-note"),
        txt("p",candidate.sourceNotice||"","source-note"));
      status.textContent="Granska sammanfattningen. Godkännandeknappen är nu aktiv.";
      approve.disabled=false;
      approve.focus();
    }catch(e){
      if(generation===info.inspectionGeneration){
        build.disabled=false;
        status.textContent="Kandidaten kunde inte byggas: "+e.message;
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
    approve.disabled=true;
    try{
      await applyCandidate(candidate.document,{documentationOnly:true,
        sourceTitle:candidate.sourceTitle,
        isCurrent:guardApproval("external-dialog",()=>info.externalDocumentCandidate===candidate)});
      closeAfterDocumentationApply=true;
      $("external-dialog").close();
      info.lastReceipt=candidate.receipt;
      info.externalDocumentCandidate=null;
      reset("Dokumentationsnätet importerades. "+
        "Spara projektet för att behålla det.");
      refreshSourceEvidence();
      notify("Dokumentationsnätet importerades. "+
        "Spara projektet för att bevara topologin.");
    }catch(e){approve.disabled=false;throw e;}
  });

  return {reset,dialogClosed,controls};
}
