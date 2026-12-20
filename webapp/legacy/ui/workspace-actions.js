import {attachSimImport} from "../sim-import.js";
import {attachSimProjects} from "../sim-projects.js";
import {documentationGridLayout} from "../sim-adapter.js";

/* Composes import and project services with the controls in the workspace shell. */
export function attachWorkspaceActions({
  $,state,api,emptyDocument,validateSource,setSource,capturePresentation,notice,details,
  getCanvas,waitForAutoLayout,drawCurrent,getInitializationPromise,dirty,click
}){
  const importer=attachSimImport({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    makeEmptyDocument:emptyDocument,
    confirmReplace:()=>!state.dirty||
      window.confirm("Ersätta nuvarande arbetsyta med granskad källdokumentation? "+
        "Spara först om du vill behålla nuvarande osparade ändringar."),
    notify:details,
    applyCandidate:async(candidate,options={})=>{
      const epoch=state.epoch;
      const viewLayout=options.documentationOnly?
        documentationGridLayout(candidate):{positions:{},zoom:1};
      const verified=await validateSource(candidate,viewLayout);
      if(epoch!==state.epoch||(options.isCurrent&&!options.isCurrent()))
        throw Error("Föråldrad importerad kandidat.");
      const entered=$("external-project-name").value.trim();
      setSource(verified,options.documentationOnly?
        (options.sourceTitle||"Dokumentationsnät"):(entered||state.name),{
        projectId:null,baseRevision:null,saved:false
      },!options.documentationOnly);
      if(options.documentationOnly){getCanvas().fit();drawCurrent();}
      dirty();
    }
  });
  const projects=attachSimProjects({$,state,api,validateSource,setSource,
    capturePresentation,notice,details,importer,getCanvas,waitForAutoLayout});

  click("new-project",async()=>{
    await projects.waitForSave();
    if(state.dirty&&!window.confirm("Kasta osparade ändringar?"))return;
    const ticket=projects.beginReplacement();
    const verified=await validateSource(emptyDocument(),{positions:{},zoom:1});
    projects.ensureReplacement(ticket);
    setSource(verified,"Nytt Sim-nätverk",{saved:false});
  });
  click("save-project",(...args)=>projects.saveProject(...args));
  click("export-project",(...args)=>projects.downloadProject(...args));
  click("export-xlsx",()=>projects.exportSpreadsheet("xlsx"));
  click("export-ods",()=>projects.exportSpreadsheet("ods"));
  click("open-project",(...args)=>projects.openProject(...args));
  click("import-project",()=>$("import-file").click());
  click("preview-tables",()=>$("preview-dialog").showModal());
  click("preview-close",()=>$("preview-dialog").close());
  click("preview-choose",()=>$("preview-file").click());
  $("external-import").textContent="Importera dokument";
  $("external-import").title="Välj en XLSX-källfil, granska kandidaten och godkänn topologin.";
  click("external-import",()=>{
    $("external-dialog").showModal();
    $("external-dialog").scrollTop=0;
  });
  click("external-close",()=>$("external-dialog").close());
  $("import-file").addEventListener("change",async e=>{
    try{
      const initialization=getInitializationPromise?.();
      if(initialization)await initialization;
      await projects.importProject(e.target.files);
    }catch(ex){details("Import avvisad: "+ex.message);}
    finally{e.target.value="";}
  });
  return {importer,projects};
}
