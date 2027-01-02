import {projectFromV3,positionsFromProjection} from "../sim-adapter.js";
import {newUuid} from "../sim-inspector-contracts.js";

/* Owns NetworkDocument transitions and their single validated UI projection. */
export function attachWorkspaceSession({
  $,state,api,clone,getCanvas,getLayoutController,getFeatures,
  getDocumentation,getInspector,closeMenu,details,notice
}){
  const features=()=>getFeatures?.()||{};
  const layoutController=()=>getLayoutController?.();
  const canvas=()=>getCanvas();
  const documentation=()=>getDocumentation?.();
  const inspector=()=>getInspector?.();

  // The history is scoped to the current unsaved source session. Keep
  // serialized snapshots rather than another mutable graph, and bound the
  // total memory retained across undo and redo. External loads/saves reset it.
  const undoStack=[],redoStack=[];
  const HISTORY_LIMIT=24,HISTORY_BYTES=24*1024*1024;
  function clearHistory(){undoStack.length=0;redoStack.length=0;}
  function historyState(){return {undo:undoStack.length,redo:redoStack.length};}
  function snapshotSource(){
    const text=JSON.stringify({document:state.document,layout:state.layout,selection:state.selected});
    return {text,bytes:text.length*2};
  }
  function pushHistory(stack,entry){
    if(entry.bytes>HISTORY_BYTES){clearHistory();return;}
    stack.push(entry);
    while(undoStack.length+redoStack.length>HISTORY_LIMIT||
          [...undoStack,...redoStack].reduce((sum,item)=>sum+item.bytes,0)>HISTORY_BYTES){
      // Drop the farthest undo state first; during redo it is the oldest
      // history. Never remove an intermediate snapshot.
      if(undoStack.length)undoStack.shift();
      else redoStack.shift();
    }
  }
  function captureEditPresentation(){
    if(canvas().interaction?.kind==="node")
      throw Error("Avsluta pågående nodflytt innan nätverket ändras.");
    if(!state.preview&&state.view?.nodes.length)layoutController()?.capturePresentation();
  }
  function restoreSelection(selection){
    if(!selection)return;
    const records=selection.type==="node"?state.view.nodes:
      selection.type==="link"?state.view.links:state.view.zones;
    if(records.some(x=>x.id===selection.id))select(selection);
  }
  async function restoreHistory(direction){
    if(state.busy)throw Error("En annan operation pågår.");
    const from=direction==="undo"?undoStack:redoStack;
    const to=direction==="undo"?redoStack:undoStack;
    const entry=from.at(-1);
    if(!entry)return;
    captureEditPresentation();
    const epoch=state.epoch,layoutSnapshot=JSON.stringify(state.layout);
    const current=snapshotSource(),target=JSON.parse(entry.text);
    // Never use another project's snapshot or restore an older durable
    // revision. Every history replay goes through the normal server gate.
    if(target.document.id!==state.document.id||target.document.revision!==state.document.revision)
      throw Error("Historiken hör inte till aktuell källrevision.");
    state.busy=true;
    try{
      const verified=await validateSource(target.document,target.layout);
      if(epoch!==state.epoch)throw Error("Arbetsytan ändrades under validering.");
      captureEditPresentation();
      if(JSON.stringify(state.layout)!==layoutSnapshot)
        throw Error("Vyn ändrades under valideringen. Försök igen.");
      from.pop();pushHistory(to,current);
      setSource(verified,state.name,{projectId:state.projectId,baseRevision:state.baseRevision,
        saved:false,trainingContinuation:true,retainHistory:true});
      restoreSelection(target.selection);
      dirty();details(direction==="undo"?"Nätverksändringen ångrades efter källvalidering.":
        "Nätverksändringen återställdes efter källvalidering.");
    }finally{state.busy=false;}
  }

  function emptyDocument(){
    return {schemaVersion:3,id:"sim-"+newUuid().replaceAll("-","").slice(0,20),
      revision:0,elements:[],relations:[],facts:[],
      simulation:{simTimeLimit:"10s",seed:1},
      inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
  }
  function dirty(){
    state.dirty=true;
    const badge=$("save-indicator");if(badge)badge.textContent="Ändrat – ej sparat";
  }
  function drawCurrent(highlight=[]){
    documentation()?.stopDocumentationWalk();
    const selected=state.selected;
    const docs=documentation();
    const relevant=docs?.isDocumentationMode()&&selected&&selected.type==="node"?
      state.view.links.filter(l=>l.a.node===selected.id||l.b.node===selected.id)
        .map(l=>l.id):[];
    canvas().setData(state.view,state.selected,state.pending,
      highlight.length?highlight:relevant,
      {project:state.view,paths:docs?.sourceBoundPaths()||{},preview:false});
    docs?.applyFilters();
  }
  function updateProbeSources(){
    const chosen=$("probe-source").value;
    $("probe-source").replaceChildren();
    const empty=document.createElement("option");empty.value="";empty.textContent="Välj källgränssnitt…";
    $("probe-source").append(empty);
    for(const node of state.view.nodes){
      for(const port of node.ports){
        if(!port.ipv4)continue;
        const o=document.createElement("option");o.value=port.id;
        o.textContent=node.id+" · "+port.name+" · "+port.ipv4;
        $("probe-source").append(o);
      }
    }
    if([...$("probe-source").options].some(o=>o.value===chosen))$("probe-source").value=chosen;
    $("probe-send").disabled=!state.view.nodes.some(n=>n.ports.some(p=>p.ipv4));
  }
  function renderInventory(){inspector()?.renderInventory();}
  function renderInspector(){inspector()?.renderInspector();}
  function updateView(){
    if(!state.document)return;
    const {project,coverage}=projectFromV3(state.document,state.layout,state.name);
    // Drag-only changes are kept separately from network facts. Reprojecting
    // after source edits preserves only explicit, validated viewLayout positions.
    state.view=project;
    state.coverage=coverage;
    drawCurrent();
    if(!state.selected&&!state.dirty&&!state.layout.pan)canvas().fit();
    renderInventory();
    documentation()?.updateOverview();
    updateProbeSources();
    documentation()?.updateProbeSources();
    features().faultLab?.refresh();
    if(coverage.omittedRelations.length)details(
      coverage.omittedRelations.length+" relationer är ännu inte visuellt projekterbara. "
      +"Originalets nätverksfakta har inte ändrats.");
  }
  function setSource(verified,name,info={},autoLayout=false){
    if(!/^[a-f0-9]{64}$/.test(verified?.sourceDocumentSha256||""))
      throw Error("Valideringskvittot saknar ett källbundet SHA-256.");
    if(!info.retainHistory)clearHistory();
    const current=features();
    current.projects?.invalidatePendingLoads();
    layoutController()?.cancelPreview();
    current.kernelReplay?.reset();
    current.faultLab?.reset();
    current.runTimeline?.reset();
    documentation()?.resetWorkspace();
    state.document=verified.document;
    state.sourceDocumentSha256=verified.sourceDocumentSha256;
    state.engineCompilable=verified.engineCompilable;
    state.engineBlocker=verified.engineBlocker;
    state.layout=verified.viewLayout;
    state.name=name||"Sim-projekt";
    state.sourceRevision=state.document.revision;
    state.baseLayoutRevision=state.layout.layoutRevision||0;
    state.networkDirty=!info.saved;
    state.projectId=info.projectId||null;
    state.baseRevision=info.baseRevision??null;
    state.epoch++;
    current.nativeWorkbench?.reset();
    current.trainingLab?.onWorkspaceChange(state.document,!!info.trainingContinuation);
    state.selected=null;state.pending=null;state.lastRun=null;
    $("probe-status").textContent="Ingen aktuell paketresa. Tidigare motorresultat hör till ett annat arbetsytetillstånd.";
    state.dirty=!info.saved;
    $("breadcrumb").textContent=state.name;
    $("save-indicator").textContent=state.dirty?"Ändrat – ej sparat":"Sparat";
    updateView();
    current.importer?.refreshHistory();
    layoutController()?.restorePresentation();
    if(autoLayout&&state.view.nodes.length)layoutController()?.queueAutoLayout();
  }
  async function validateSource(document,layout=state.layout){
    return api("/api/projects/validate",{project:{document,viewLayout:layout}});
  }
  async function changeSource(modify){
    if(state.busy)throw Error("En annan operation pågår.");
    const epoch=state.epoch;
    // Capture canonical presentation, not any transient preview geometry.
    captureEditPresentation();
    const candidate=clone(state.document);
    modify(candidate);
    state.busy=true;
    try{
      const surviving=new Set(candidate.elements.map(e=>e.id));
      const layoutSnapshot=JSON.stringify(state.layout);
      const validLayout=clone(state.layout);
      validLayout.positions=Object.fromEntries(Object.entries(validLayout.positions||{})
        .filter(([id])=>surviving.has(id)));
      const relations=new Map(candidate.relations.map(r=>[r.id,r]));
      const signatures=doc=>{
        const owners=new Map();
        for(const e of doc.elements){
          if(!["network.interface","network.gate"].includes(e.kind))continue;
          if(!owners.has(e.parentId))owners.set(e.parentId,[]);
          owners.get(e.parentId).push(e.id+"@"+JSON.stringify(e.properties?.binding||{}));
        }
        return new Map([...owners].map(([id,ports])=>[id,ports.sort().join("|")]));
      };
      const previous=signatures(state.document),next=signatures(candidate);
      const affected=new Set([...new Set([...previous.keys(),...next.keys()])]
        .filter(id=>previous.get(id)!==next.get(id)));
      const owners=new Map(candidate.elements.map(e=>[e.id,e.parentId]));
      validLayout.routes=Object.fromEntries(Object.entries(validLayout.routes||{})
        .filter(([id,route])=>{
          const link=relations.get(id);
          return link&&link.sourceId===route.sourcePortId&&
            link.targetId===route.targetPortId&&route.documentId===candidate.id&&
            !affected.has(owners.get(link.sourceId))&&
            !affected.has(owners.get(link.targetId));
        }));
      if(Array.isArray(validLayout.lockedPositions))
        validLayout.lockedPositions=validLayout.lockedPositions.filter(id=>surviving.has(id));
      const verified=await validateSource(candidate,validLayout);
      if(epoch!==state.epoch)throw Error("Arbetsytan ändrades under validering.");
      if(!state.preview&&state.view?.nodes.length)layoutController()?.capturePresentation();
      if(JSON.stringify(state.layout)!==layoutSnapshot)
        throw Error("Vyn ändrades under valideringen. Försök igen så att den nya placeringen bevaras.");
      // A server-confirmed no-op must not invalidate observations, history,
      // persisted revision state or the current selection.
      if(verified.sourceDocumentSha256===state.sourceDocumentSha256){
        details("Inga nätverksfakta ändrades.");return;
      }
      const priorName=state.name,selection=state.selected;
      redoStack.length=0;pushHistory(undoStack,snapshotSource());
      setSource(verified,priorName,{projectId:state.projectId,
        baseRevision:state.baseRevision,saved:false,trainingContinuation:true,retainHistory:true});
      restoreSelection(selection);
      dirty();details(verified.engineCompilable===false?
        "Nätverksändringen sparades i arbetsytan. Motorn kan ännu inte kompilera: "+
          (verified.engineBlocker?.message||"ofullständig bindning"):
        "Nätverksändringen validerades av Sim. Kör motorn för nya resultat.");
    }finally{state.busy=false;}
  }
  function select(record){
    state.selected=record;state.pending=null;closeMenu?.();
    drawCurrent();
    renderInspector();
  }
  function move(id,x,y){
    // Refuse to race a source mutation or replace the active model during validation.
    if(state.busy)return false;
    const node=state.view?.nodes.find(n=>n.id===id);
    if(!node||!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||
        Math.abs(x)>90000||Math.abs(y)>90000){
      notice("Nodflytt avvisad: placeringen ligger utanför tillåten visningsyta.");
      return false;
    }
    if(node.x===x&&node.y===y)return true;
    const previous={x:node.x,y:node.y};
    const oldRoutes={};
    for(const link of state.view.links){
      if((link.a.node===id||link.b.node===id)&&state.layout.routes&&
          Object.hasOwn(state.layout.routes,link.id))
        oldRoutes[link.id]=state.layout.routes[link.id];
    }
    node.x=x;node.y=y;
    // Invalidate only cached real-port routes incident to this node.
    for(const link of state.view.links)
      if(link.a.node===id||link.b.node===id)delete state.layout.routes?.[link.id];
    try{drawCurrent();}
    catch(error){
      node.x=previous.x;node.y=previous.y;
      if(state.layout.routes)Object.assign(state.layout.routes,oldRoutes);
      try{drawCurrent();}catch(_ignored){}
      details("Nodflytt avvisad: länkgeometrin kunde inte beräknas: "+error.message);
      return false;
    }
    layoutController()?.cancelPreview();
    state.dirty=true;
    $("save-indicator").textContent="Placering ändrad – ej sparad";
    return true;
  }
  function endMove(){
    if(!state.view||!state.document)return;
    state.layout={...state.layout,...positionsFromProjection(
      state.view,state.document,state.layout.zoom)};
    renderInspector();
    $("canvas-mode").title=documentation()?.isDocumentationMode()?
      "Nod flyttad. Dokumenterade samband omritade ortogonalt; inga INET-kablar eller motordata ändrades.":
      "Nod flyttad. Fysiska kablar omritade; inga motorkonfigurationer ändrades.";
    $("save-indicator").textContent="Placering ändrad – ej sparad";
    $("save-indicator").title="Placering ändrad – ej sparad";
  }
  async function selectPort(end){
    if(state.busy)return;
    if(!state.pending){
      state.pending=end;drawCurrent();
      notice("Port "+end.port+" vald. Välj en annan, ledig port för en kabel.");
      return;
    }
    const first=state.pending;
    state.pending=null;drawCurrent();
    if(first.node===end.node){notice("En fysisk kabel kräver två olika noder.");return;}
    const a=state.document.elements.find(e=>e.id===first.port);
    const b=state.document.elements.find(e=>e.id===end.port);
    if(!a||!b||a.kind!=="network.interface"||b.kind!=="network.interface"){
      notice("Fysisk kabel kräver två deklarerade nätverksgränssnitt.");return;
    }
    const medium=a.properties?.mediaKind;
    if(medium!==b.properties?.mediaKind||!["network.ethernet","network.ppp"].includes(medium)){
      notice("Välj två portar med samma fysiska medium (Ethernet eller PPP).");return;
    }
    if(state.document.relations.some(r=>r.kind==="network.physical-link"&&
        [r.sourceId,r.targetId].some(port=>port===a.id||port===b.id))){
      notice("En av portarna har redan en fysisk kabel.");return;
    }
    const id="cable-"+newUuid().replaceAll("-","").slice(0,20);
    const properties=medium==="network.ppp"?
      {channelType:"inet.common.Cable",channelParameters:{
        datarate:{type:"quantity",value:"100Mbps"},delay:{type:"duration",value:"1ms"}}}:
      {channelType:"inet.node.ethernet.Eth100M",channelParameters:{}};
    try{
      await changeSource(d=>d.relations.push({
        id,kind:"network.physical-link",sourceId:a.id,targetId:b.id,
        properties
      }));
    }catch(e){details("Kabel avvisad av Sim: "+e.message);}
  }
  return {emptyDocument,dirty,drawCurrent,updateView,updateProbeSources,
    renderInventory,renderInspector,setSource,validateSource,changeSource,
    select,move,endMove,selectPort,historyState,undo:()=>restoreHistory("undo"),redo:()=>restoreHistory("redo")};
}
