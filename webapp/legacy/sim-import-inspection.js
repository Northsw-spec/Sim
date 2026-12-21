/* Source inspection and preview UI for Sim's explicit import workflow. */
import {
  documentationDecisionSummary,documentationProfile,documentationProfileCandidates,
  renderDocumentationDecisions
} from "./sim-import-documentation.js";
import {mappedSources} from "./sim-import-mapping.js";

const txt=(tag,value,cls)=>{
  const element=document.createElement(tag);
  element.textContent=String(value??"");
  if(cls)element.className=cls;
  return element;
};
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

export function createImportInspector(dependencies){
  const {
    $,api,applyCandidate,confirmReplace,dialogGenerations,error,getEpoch,
    guidedApprove,guidedBuild,guidedDecisions,guidedResult,guidedStatus,
    guardApproval,info,makeEmptyDocument,notify,refreshSourceEvidence,
    renderCoverageDecisions,renderRowEditor,resetCandidate,resetGuidedImport,
    uploadsFrom
  }=dependencies;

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
              refreshSourceEvidence();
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

  return {inspect};
}
