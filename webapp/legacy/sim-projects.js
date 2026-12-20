import {exportedProject} from "./sim-adapter.js";

/* Own legacy project and file lifecycles. Workspace mutations still go through
   the shell's validated setSource boundary. */
export function attachSimProjects({$,state,api,validateSource,setSource,
  capturePresentation,notice,details,importer,getCanvas,
  waitForAutoLayout=async()=>{}}){
  const clone=v=>structuredClone(v);
  let replacementGeneration=0;
  let listGeneration=0;
  let savePromise=null;

  function workspaceToken(){
    return {epoch:state.epoch,documentId:state.document?.id||null,
      revision:state.document?.revision??null};
  }
  function presentationToken(){
    capturePresentation();
    return JSON.stringify([state.layout,
      (state.view?.nodes||[]).map(({id,x,y})=>[id,x,y])]);
  }
  async function waitForSave(){
    // A save response can arrive before validation and the project-list refresh
    // finish. A subsequent replacement must wait for the whole transaction.
    if(savePromise)await savePromise;
  }
  function beginReplacement(){
    if(state.busy)throw Error("En annan operation pågår.");
    return {token:{...workspaceToken(),presentation:presentationToken()},
      generation:++replacementGeneration};
  }
  function ensureReplacement(ticket){
    ensureCurrent(ticket.token,ticket.generation);
    if(state.busy || ticket.token.presentation!==presentationToken())
      throw Error("Arbetsytan ändrades medan projektet lästes in.");
  }
  function ensureCurrent(token,generation,
    message="Arbetsytan ändrades medan projektet lästes in."){
    if(generation!==replacementGeneration||token.epoch!==state.epoch||
       token.documentId!==(state.document?.id||null)||
       token.revision!==(state.document?.revision??null))
      throw Error(message);
  }

  async function doImport(files){
    const file=files?.[0];if(!file)return;
    await waitForSave();
    const incoming=[...files];
    if(incoming.some(f=>!/\.(json|sim)$/i.test(f.name))){
      // CSV/XLSX/ODS are inspected under the ORIGINAL legacy review dialog.
      // No source facts are imported until a MappingView and explicit
      // approval have passed the Sim native /api/import/apply boundary.
      $("external-dialog").showModal();
      $("external-dialog").scrollTop=0;
      $("external-file-choices").textContent=incoming.map(x=>x.name).join("\n");
      await importer.inspect(incoming);
      return;
    }
    if(incoming.length!==1)throw Error("Importera en projektfil per gång.");
    if(state.dirty &&
        !window.confirm("Ersätta osparade ändringar med den importerade filen?"))return;
    if(file.size>4*1024*1024)throw Error("Projektfilen överskrider 4 MiB.");
    const ticket=beginReplacement();
    const text=await file.text();
    ensureReplacement(ticket);
    const parsed=JSON.parse(text);
    const wrapper=parsed.document?parsed:{document:parsed,viewLayout:{}};
    const doc=wrapper.document;
    if(doc?.schemaVersion!==3)
      throw Error("Endast NetworkDocument v3-projekt kan importeras; ingen migrering.");
    const verified=await validateSource(doc,wrapper.viewLayout||{positions:{},zoom:1});
    ensureReplacement(ticket);
    setSource(verified,wrapper.name||file.name.replace(/\.(sim|json)$/i,""),
      {saved:false},!Object.keys(verified.viewLayout.positions).length);
    details("Import verifierad som Sim v3. Inga nätverksfakta har infererats.");
  }
  function doSave(){
    if(savePromise)return savePromise;
    const token=workspaceToken(),generation=replacementGeneration;
    const pending=(async()=>{
      await waitForAutoLayout();
      ensureCurrent(token,generation,
        "Arbetsytan ändrades innan sparningen hann börja.");
      if(state.busy)throw Error("Vänta tills nätverksändringen är klar.");
      state.busy=true;
      try{return await performSave();}
      finally{state.busy=false;}
    })();
    let wrapped;
    wrapped=pending.finally(()=>{if(savePromise===wrapped)savePromise=null;});
    savePromise=wrapped;
    return wrapped;
  }
  async function performSave(){
    if(!state.document)return;
    if(getCanvas()?.interaction?.kind==='node')
      throw Error("Avsluta pågående nodflytt innan projektet sparas.");
    capturePresentation();
    const epoch=state.epoch;
    if(state.projectId&&!state.networkDirty){
      const snapshot=JSON.stringify(state.layout);
      const reply=await api("/api/projects/layout",{
        projectId:state.projectId,baseDocumentRevision:state.sourceRevision,
        baseLayoutRevision:state.baseLayoutRevision,viewLayout:clone(state.layout)
      });
      if(epoch!==state.epoch)throw Error("Layoutsvaret hör till en äldre arbetsyta.");
      if(reply.document.id!==state.document.id||
         reply.document.revision!==state.sourceRevision)
        throw Error("Layoutsvaret ändrade otillåtet nätverksrevisionen.");
      capturePresentation();
      if(JSON.stringify(state.layout)!==snapshot){
        state.layout.layoutRevision=state.baseLayoutRevision=reply.layoutRevision;
        state.dirty=true;
        throw Error("Layouten flyttades under sparningen. Spara den nya placeringen igen.");
      }
      state.layout=reply.viewLayout;
      state.baseLayoutRevision=reply.layoutRevision;
      state.dirty=false;
      notice("Sparat atomiskt: layoutrevision "+reply.layoutRevision+
        " · nätverksrevision oförändrad ("+reply.revision+").");
      await listProjects();
      return;
    }
    const layoutSnapshot=JSON.stringify(state.layout);
    const payload={name:state.name,document:state.document,
      viewLayout:clone(state.layout)};
    if(state.projectId){
      payload.projectId=state.projectId;
      payload.baseRevision=state.baseRevision;
      payload.baseLayoutRevision=state.baseLayoutRevision;
    }
    const response=await api("/api/projects/save",payload);
    if(epoch!==state.epoch)throw Error("Sparsvaret hör till en äldre arbetsyta.");
    const verified=await validateSource(response.document,response.viewLayout);
    if(epoch!==state.epoch)throw Error("Arbetsytan ändrades under kontroll av sparsvaret.");
    if(verified.document.id!==state.document.id ||
       verified.document.revision!==response.revision ||
       (state.projectId && response.id!==state.projectId))
      throw Error("Sparsvaret hör inte till det aktuella projektet.");
    // The server already committed this revision. Retain any newer view edits
    // and use the committed revision for the next layout-only save.
    capturePresentation();
    const changed=JSON.stringify(state.layout)!==layoutSnapshot;
    if(changed){
      const current=clone(state.layout);
      current.layoutRevision=verified.viewLayout.layoutRevision??0;
      verified.viewLayout=current;
    }
    setSource(verified,response.name,{saved:true,projectId:response.id,
      baseRevision:response.revision});
    if(changed){
      state.dirty=true;
      notice("Nätverket sparades. Layouten ändrades under sparningen och behöver sparas igen.");
      await listProjects();
      return;
    }
    details("Sparat atomiskt: revision "+response.revision);
    await listProjects();
  }
  async function listProjects(){
    const generation=++listGeneration;
    const response=await api("/api/projects");
    if(generation!==listGeneration)return;
    const select=$("saved-projects"),current=select.value;
    select.replaceChildren();
    const blank=document.createElement("option");blank.textContent="Välj sparat projekt…";blank.value="";
    select.append(blank);
    for(const p of response.items){
      const o=document.createElement("option");o.value=p.id;
      o.textContent=p.name+" · rev "+p.revision;select.append(o);
    }
    if([...select.options].some(o=>o.value===current))select.value=current;
  }
  async function openSaved(){
    await waitForSave();
    const id=$("saved-projects").value;if(!id)throw Error("Välj ett sparat projekt.");
    if(state.dirty && !window.confirm("Öppna sparat projekt och kasta osparade ändringar?"))return;
    const ticket=beginReplacement();
    const p=await api("/api/projects/"+encodeURIComponent(id));
    ensureReplacement(ticket);
    const doc=p.document;
    if(doc?.schemaVersion!==3)
      throw Error("Sparat projekt är inte NetworkDocument v3; ingen migrering.");
    const verified=await validateSource(doc,p.viewLayout);
    ensureReplacement(ticket);
    setSource(verified,p.name,{projectId:p.id,
      baseRevision:p.document.revision,saved:true},false);
    details("Sparat v3-projekt öppnat.");
  }
  async function exportSpreadsheet(format){
    if(format!=="xlsx"&&format!=="ods")throw Error("Okänt dokumentationsformat.");
    const epoch=state.epoch;
    const response=await api("/api/export/spreadsheet",{
      document:clone(state.document),format
    });
    if(epoch!==state.epoch)throw Error("Arbetsytan ändrades under exporten.");
    if(response.filename!=="network-documentation."+format ||
       response.sourceDocumentId!==state.document.id ||
       response.sourceRevision!==state.document.revision ||
       response.claim!=="SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE" ||
       response.excludesViewLayout!==true ||
       !/^[0-9a-f]{64}$/.test(response.sha256)){
      throw Error("Servern returnerade ett felaktigt eller otillräckligt exportkvitto.");
    }
    const bytes=Uint8Array.from(atob(response.contentBase64),
      c=>c.charCodeAt(0));
    const digest=new Uint8Array(await crypto.subtle.digest("SHA-256",bytes));
    const actual=[...digest].map(n=>n.toString(16).padStart(2,"0")).join("");
    if(actual!==response.sha256)throw Error("Dokumentationsfilens SHA-256 är felaktig.");
    if(epoch!==state.epoch)throw Error("Arbetsytan ändrades före nedladdningen.");
    const mime=format==="xlsx"?
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":
      "application/vnd.oasis.opendocument.spreadsheet";
    const blob=new Blob([bytes],{type:mime});
    const link=document.createElement("a");
    const url=URL.createObjectURL(blob);
    link.href=url;link.download=response.filename;
    document.body.append(link);link.click();link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1200);
    notice("XLSX/ODS-dokumentation skapad med SHA-256-kontroll, utan X/Y. "+
      "Detta är källfakta, INTE en observerad nätverkssimulering.");
  }
  function downloadProject(){
    capturePresentation();
    const payload=exportedProject(state.document,state.layout,state.name);
    const blob=new Blob([JSON.stringify(payload,null,2)+"\n"],{type:"application/json"});
    const link=document.createElement("a");const url=URL.createObjectURL(blob);
    link.href=url;link.download=(state.name.replace(/[^A-Za-z0-9_-]+/g,"_")||"sim")+".sim";
    document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1200);
  }
  return {importProject:doImport,saveProject:doSave,refreshProjectList:listProjects,
    openProject:openSaved,exportSpreadsheet,downloadProject,
    waitForSave,beginReplacement,ensureReplacement,
    invalidatePendingLoads(){replacementGeneration++;}};
}
