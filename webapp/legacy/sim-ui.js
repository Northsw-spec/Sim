/* YadiLab legacy UI shell, bound exclusively to Sim v3 + real INET.
   No legacy network/protocol simulator, no fake probe or packet animation. */
import {TopologyCanvas} from "./canvas.js";
import {attachSimImport} from "./sim-import.js";
import {attachSimProjects} from "./sim-projects.js";
import {attachSimRunEvidence} from "./sim-run-evidence.js";
import {attachSimRunController} from "./sim-run-controller.js";
import {attachSimRunTimeline} from "./sim-run-timeline.js";
import {attachSimInspector,boundFactKindsFromCapabilities,
        boundFactSchemasFromCapabilities} from "./sim-inspector.js";
import {attachSimDocumentation} from "./sim-documentation.js";
import {attachSimFaultLab} from "./sim-fault-lab.js";
import {attachSimKernelReplay} from "./sim-kernel-replay.js";
import {attachSimTraining} from "./sim-training.js";
import {computeElkPreview} from "./features/layout/elk.js";
import {setupWorkspacePanels} from "./ui/workspace-panels.js";
import {attachNativeWorkbench} from "./sim-native-workbench.js";
import {projectFromV3,positionsFromProjection,addressChoices,
        documentationGridLayout} from "./sim-adapter.js";

const $=id=>document.getElementById(id);
const clone=v=>structuredClone(v);
const KEY="sim-local-access-key";
const state={
  document:null,layout:{positions:{},zoom:1},name:"Nytt Sim-nätverk",
  projectId:null,baseRevision:null,sourceRevision:0,
  sourceDocumentSha256:null,epoch:0,
  boundFactKinds:null,factSchemas:null,
  selected:null,pending:null,view:null,preview:null,abort:null,
  dirty:false,networkDirty:true,baseLayoutRevision:0,busy:false,
  lastRun:null
};
let canvas;
let importer;
let projects;
let runEvidence;
let runController;
let runTimeline;
let inspector;
let documentation;
let faultLab;
let kernelReplay;
let trainingLab;
let nativeWorkbench;
let initializationPromise=null;
let pendingAutoLayout=null;
function notice(message){
  const node=$("save-indicator");
  if(node){node.textContent=String(message);node.title=String(message);}
  const indicator=$("canvas-mode");if(indicator)indicator.title=String(message);
}
function details(message){
  const node=$("sim-engine-info");if(node)node.textContent=String(message);
  notice(message);
}
const apiRequest=window.SimApiClient.create({
  getAccessKey:()=>sessionStorage.getItem(KEY)||"",
  csrfToken:document.body.dataset.csrfToken,
  includeErrorCode:true,
  validatePath:path=>/^\/api\/[a-zA-Z0-9_/-]+$/.test(path) ||
    path==="/api/models?kind=network&contextStatus=SOURCE_SCHEMA_READY&limit=100",
  onUnauthorized:()=>{
    $("local-api-auth-dialog")?.showModal();
    return "Lokal API-nyckel krävs.";
  },
});
const api=(path,body)=>apiRequest(path,{
  method:body===undefined?"GET":"POST",
  body,
});
api.download=(path,options={})=>apiRequest.download(path,options);
function emptyDocument(){
  return {schemaVersion:3,id:"sim-"+crypto.randomUUID().replaceAll("-","").slice(0,20),
    revision:0,elements:[],relations:[],facts:[],
    simulation:{simTimeLimit:"10s",seed:1},
    inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
}
function dirty(){
  state.dirty=true;
  const badge=$("save-indicator");if(badge)badge.textContent="Ändrat – ej sparat";
}
function cancelPreview(){
  state.abort?.abort();state.abort=null;
  state.preview=null;$("layout-controls").hidden=true;
  $("layout-apply").disabled=true;
  $("layout-cancel").disabled=true;
}
function closeMenu(){$("canvas-context-menu").hidden=true;}
function drawCurrent(highlight=[]){
  documentation?.stopDocumentationWalk();
  const selected=state.selected;
  const relevant=documentation?.isDocumentationMode()&&selected && selected.type==="node"?
    state.view.links.filter(l=>l.a.node===selected.id||l.b.node===selected.id)
      .map(l=>l.id):[];
  canvas.setData(state.view,state.selected,state.pending,
    highlight.length?highlight:relevant,
    {project:state.view,paths:documentation?.sourceBoundPaths()||{},preview:false});
  documentation?.applyFilters();
}
function capturePresentation(){
  if(!state.document)return;
  state.layout.pan={...canvas.view};
  state.layout.panelStates=[...document.querySelectorAll(
    '.dropdown-card[data-dropdown-card="true"]')].map(e=>e.open);
}
function restorePresentation(){
  const cards=[...document.querySelectorAll('.dropdown-card[data-dropdown-card="true"]')];
  if(Array.isArray(state.layout.panelStates)&&
      state.layout.panelStates.length===cards.length){
    state.restoringLayout=true;
    cards.forEach((card,i)=>{card.open=state.layout.panelStates[i];});
    state.restoringLayout=false;
  }
  if(state.layout.pan){
    canvas.view={...state.layout.pan};
    canvas.zoomOutLimit=Math.max(9000,canvas.view.w*1.5);
    canvas.setView();
  }else canvas.fit();
}
function updateView(){
  if(!state.document)return;
  const {project,coverage}=projectFromV3(state.document,state.layout,state.name);
  // Drag-only changes are kept separately from network facts. Reprojecting
  // after source edits preserves only explicit, validated viewLayout positions.
  state.view=project;
  state.coverage=coverage;
  drawCurrent();
  if(!state.selected && !state.dirty && !state.layout.pan)canvas.fit();
  renderInventory();
  documentation?.updateOverview();
  updateProbeSources();
  documentation?.updateProbeSources();
  faultLab?.refresh();
  if(coverage.omittedRelations.length)details(
    coverage.omittedRelations.length+" relationer är ännu inte visuellt projekterbara. "
    +"Originalets nätverksfakta har inte ändrats.");
}
function setSource(verified,name,info={},autoLayout=false){
  if(!/^[a-f0-9]{64}$/.test(verified?.sourceDocumentSha256||""))
    throw Error("Valideringskvittot saknar ett källbundet SHA-256.");
  projects?.invalidatePendingLoads();
  cancelPreview();
  kernelReplay?.reset();
  faultLab?.reset();
  runTimeline?.reset();
  documentation?.resetWorkspace();
  state.document=verified.document;
  state.sourceDocumentSha256=verified.sourceDocumentSha256;
  state.layout=verified.viewLayout;
  state.name=name||"Sim-projekt";
  state.sourceRevision=state.document.revision;
  state.baseLayoutRevision=state.layout.layoutRevision||0;
  state.networkDirty=!info.saved;
  state.projectId=info.projectId||null;
  state.baseRevision=info.baseRevision??null;
  state.epoch++;
  nativeWorkbench?.reset();
  trainingLab?.onWorkspaceChange(state.document,!!info.trainingContinuation);
  state.selected=null;state.pending=null;state.lastRun=null;
  $("probe-status").textContent="Ingen aktuell paketresa. Tidigare motorresultat hör till ett annat arbetsytetillstånd.";
  state.dirty=!info.saved;
  $("breadcrumb").textContent=state.name;
  $("save-indicator").textContent=state.dirty?"Ändrat – ej sparat":"Sparat";
  updateView();
  importer?.refreshHistory();
  restorePresentation();
  if(autoLayout && state.view.nodes.length){
    const pending=Promise.resolve(proposeELK({automatic:true}));
    pendingAutoLayout=pending;
    const clear=()=>{if(pendingAutoLayout===pending)pendingAutoLayout=null;};
    pending.then(clear,clear);
  }
}
async function validateSource(document,layout=state.layout){
  return api("/api/projects/validate",{project:{document,viewLayout:layout}});
}
async function changeSource(modify){
  if(state.busy)throw Error("En annan operation pågår.");
  const epoch=state.epoch;
  const candidate=clone(state.document);
  modify(candidate);
  state.busy=true;
  try{
    const surviving=new Set(candidate.elements.map(e=>e.id));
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
      validLayout.lockedPositions=validLayout.lockedPositions
        .filter(id=>surviving.has(id));
    const verified=await validateSource(candidate,validLayout);
    if(epoch!==state.epoch)throw Error("Arbetsytan ändrades under validering.");
    const priorName=state.name, selection=state.selected;
    setSource(verified,priorName,{projectId:state.projectId,
      baseRevision:state.baseRevision,saved:false,trainingContinuation:true});
    if(selection){
      const records=selection.type==="node"?state.view.nodes:
        selection.type==="link"?state.view.links:state.view.zones;
      if(records.some(x=>x.id===selection.id))select(selection);
    }
    dirty();details("Nätverksändringen validerades av Sim. Motordata är oförändrade tills ny körning begärs.");
  }finally{state.busy=false;}
}
function select(record){
  state.selected=record;state.pending=null;closeMenu();
  drawCurrent();
  renderInspector();
}
function move(id,x,y){
  // Do not race a pending source mutation or replace the active model during
  // an in-flight validation. A refused move leaves the SVG and model intact.
  if(state.busy)return false;
  const node=state.view?.nodes.find(n=>n.id===id);
  if(!node||!Number.isSafeInteger(x)||!Number.isSafeInteger(y)||
      Math.abs(x)>90000||Math.abs(y)>90000){
    notice("Nodflytt avvisad: placeringen ligger utanför tillåten visningsyta.");
    return false;
  }
  if(node.x===x && node.y===y)return true;
  const previous={x:node.x,y:node.y};
  const oldRoutes={};
  for(const link of state.view.links){
    if(link.a.node===id||link.b.node===id){
      if(state.layout.routes&&Object.hasOwn(state.layout.routes,link.id))
        oldRoutes[link.id]=state.layout.routes[link.id];
    }
  }
  node.x=x;node.y=y;
  // Invalidate only the cached real-port ELK routes incident to this node.
  // Documentation-only links are routed from their CURRENT node positions.
  for(const link of state.view.links){
    if(link.a.node===id||link.b.node===id)delete state.layout.routes?.[link.id];
  }
  try{drawCurrent();}
  catch(error){
    // A renderer failure must not silently corrupt an in-progress drag.
    node.x=previous.x;node.y=previous.y;
    if(state.layout.routes)Object.assign(state.layout.routes,oldRoutes);
    try{drawCurrent();}catch(_ignored){}
    details("Nodflytt avvisad: länkgeometrin kunde inte beräknas: "+error.message);
    return false;
  }
  cancelPreview();
  state.dirty=true;
  $("save-indicator").textContent="Placering ändrad – ej sparad";
  return true;
}
// Only a server save advances layoutRevision, including after ELK changes.
function endMove(){
  if(!state.view||!state.document)return;
  state.layout={...state.layout,...positionsFromProjection(
    state.view,state.document,state.layout.zoom)};
  renderInspector();
  // No network rerun: presentation has changed, NOT network facts.
  // A long notice would wrap the status bar during pointerup and move the
  // SVG beneath the cursor. Keep the explicit unsaved indicator stable.
  $("canvas-mode").title=documentation?.isDocumentationMode()?
    "Nod flyttad. Dokumenterade samband omritade ortogonalt; inga INET-kablar eller motordata ändrades.":
    "Nod flyttad. Fysiska kablar omritade; inga motorkonfigurationer ändrades.";
  $("save-indicator").textContent="Placering ändrad – ej sparad";
  $("save-indicator").title="Placering ändrad – ej sparad";
}
async function selectPort(end){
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
  if(!a||!b || a.kind!=="network.interface" || b.kind!=="network.interface"){
    notice("Fysisk kabel kräver två deklarerade nätverksgränssnitt.");return;
  }
  if(a.properties?.mediaKind!=="network.ethernet" ||
     b.properties?.mediaKind!=="network.ethernet"){
    notice("Endast explicit Ethernet-kabel skapbar här; andra media kräver fullständig bindning.");return;
  }
  const id="cable-"+crypto.randomUUID().replaceAll("-","").slice(0,14);
  try{
    await changeSource(d=>d.relations.push({
      id,kind:"network.physical-link",sourceId:a.id,targetId:b.id,
      properties:{channelType:"inet.node.ethernet.Eth100M",channelParameters:{}}
    }));
  }catch(e){details("Kabel avvisad av Sim: "+e.message);}
}
function renderInventory(){inspector?.renderInventory();}
function renderInspector(){inspector?.renderInspector();}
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

async function proposeELK({automatic=false}={}){
  if(state.busy||!state.view?.nodes.length)return;
  if(documentation?.isDocumentationMode()){
    const epoch=state.epoch,before=JSON.stringify(state.document);
    cancelPreview();
    try{
      const layout=documentationGridLayout(state.document);
      if(epoch!==state.epoch||before!==JSON.stringify(state.document))
        throw Error("Föråldrad dokumentationslayout avvisades.");
      const project=projectFromV3(state.document,layout,state.name).project;
      state.preview={project,paths:{},nodeCount:project.nodes.length,
        linkCount:project.links.length,documentationOnly:true};
      $("layout-controls").hidden=false;
      $("layout-cancel").disabled=false;
      $("layout-apply").disabled=false;
      $("layout-status").textContent="Zonindelad källöversikt: "+
        project.nodes.length+" noder och "+project.links.length+
        " dokumenterade samband. Endast vyplacering ändras.";
      if(automatic)applyELK();
      else{canvas.setData(state.view,state.selected,state.pending,[],
        {project,paths:{},preview:true});canvas.fit();}
    }catch(error){details("Översiktslayout avvisades: "+error.message);}
    return;
  }
  const epoch=state.epoch, before=JSON.stringify(state.document);
  const layout=state.view;
  cancelPreview();
  state.abort=new AbortController();
  const signal=state.abort.signal;
  $("layout-controls").hidden=false;
  $("layout-cancel").disabled=false;
  $("layout-status").textContent="ELK beräknar tvåstegslayout med fasta portar…";
  notice("ELK körs i lokal Web Worker, inte i nätverksmotorn.");
  try{
    const preview=await computeElkPreview(layout,{
      workerUrl:"/legacy/vendor/elk-worker.js",timeoutMs:60000,signal
    });
    if(epoch!==state.epoch||before!==JSON.stringify(state.document)||signal.aborted)
      throw Error("En äldre ELK-layout avvisades efter dokumentändring.");
    state.preview=preview;
    $("layout-status").textContent="ELK-förhandsvisning: "+preview.nodeCount+
      " noder, "+preview.linkCount+" ortogonala kablar. Kontrollera placeringen.";
    $("layout-apply").disabled=false;
    if(automatic){
      // Initial import without any source view positions: use ELK result.
      applyELK();
      notice("Automatisk ELK-layout tillämpad efter källvaliderad import.");
    }else{
      canvas.setData(layout,state.selected,state.pending,[],
        {project:preview.project,paths:preview.paths,preview:true});
      canvas.fit();
    }
  }catch(e){
    if(signal.aborted)return;
    $("layout-status").textContent="ELK avvisad: "+e.message;
    $("layout-apply").disabled=true;
    details("ELK-layout är inte verifierad: "+e.message);
  }finally{if(state.abort?.signal===signal)state.abort=null;}
}
function applyELK(){
  if(state.busy){notice("Vänta tills pågående ändring är klar.");return;}
  if(!state.preview)return;
  state.view=state.preview.project;
  const paths=state.preview.paths;
  const documentationPreview=state.preview.documentationOnly===true;
  state.layout={...state.layout,...positionsFromProjection(
    state.view,state.document,state.layout.zoom),
    routes:Object.fromEntries(state.view.links.filter(l=>
      paths[l.id]&&!l.documentationOnly).map(l=>[
      l.id,{sourcePortId:l.a.port,targetPortId:l.b.port,
        documentId:state.document.id,layoutVersion:"elkjs-0.13.0",
        path:paths[l.id]}
    ]))};
  state.preview=null;
  $("layout-controls").hidden=true;
  canvas.setData(state.view,state.selected,state.pending,[],
    {project:state.view,paths,preview:false});
  canvas.fit();dirty();renderInspector();
  if(documentationPreview)notice("Endast dokumentationslayouten omordnades, ingen motorfakta ändrades.");
}
function showContext(e){
  const nodeEl=e.target.closest?.("[data-node-id]");
  if(!nodeEl){closeMenu();return;}
  e.preventDefault();select({type:"node",id:nodeEl.dataset.nodeId});
  const menu=$("canvas-context-menu");menu.replaceChildren();
  const ips=addressChoices(state.document,nodeEl.dataset.nodeId);
  if(!ips.length){
    const button=document.createElement("button");
    button.disabled=true;button.textContent="Ingen dokumenterad IP-adress";
    menu.append(button);
  }
  for(const item of ips){
    const button=document.createElement("button");button.type="button";
    button.textContent="Kopiera IP-adress · "+item.interfaceId+" · "+item.address;
    button.addEventListener("click",async()=>{
      try{await navigator.clipboard.writeText(item.address);
        notice("IP-adress kopierad: "+item.address);}
      catch(ex){notice("Klippbord avvisat: "+ex.message);}
      closeMenu();
    });
    menu.append(button);
  }
  menu.hidden=false;
  const bounds=menu.getBoundingClientRect();
  menu.style.left=Math.max(4,Math.min(e.clientX,innerWidth-bounds.width-8))+"px";
  menu.style.top=Math.max(4,Math.min(e.clientY,innerHeight-bounds.height-8))+"px";
}
async function addNode(){
  const id=window.prompt("Nytt ID (bokstäver, siffror, bindestreck), max 128 tecken:");
  if(id===null)return;
  if(!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw Error("Ogiltigt ID.");
  const kind=window.prompt("Typ: host eller switch?","host");
  if(kind===null)return;
  if(!["host","switch"].includes(kind))throw Error("Typen måste vara host eller switch.");
  const count=kind==="switch"?2:1;
  await changeSource(d=>{
    d.elements.push({
      id,kind:"network.device",
      properties:{binding:{engine:"inet",
        nedType:kind==="switch"?"inet.node.ethernet.EthernetSwitch":"inet.node.inet.StandardHost",
        nedName:"node"+id.replace(/[^A-Za-z0-9]/g,"").slice(0,30),
        gateSizes:{ethg:count},parameters:kind==="switch"?{numEthInterfaces:count}:{}}}
    });
    for(let i=0;i<count;i++)d.elements.push({
      id:id+"-ethg-"+i,kind:"network.interface",parentId:id,
      properties:{mediaKind:"network.ethernet",adminState:"up",
        binding:{gate:"ethg",index:i}}
    });
  });
}
async function addZone(){
  const id=window.prompt("ID för nätverksgrupp (inte fysisk kabel eller IP):");
  if(id===null)return;
  if(!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw Error("Ogiltigt ID.");
  await changeSource(d=>d.elements.push({id,kind:"network.group",properties:{}}));
}

function chooseSupportedAction(){
  const supported=new Set([
    "new-project","import-project","export-project","export-xlsx","export-ods",
    "save-project",
    "open-project","layout-preview","layout-apply","layout-cancel",
    "toggle-dropdowns","zoom-in","zoom-out","zoom-fit",
    "probe-toggle","probe-send","probe-replay","run-trace","run-route-lookup",
    "run-archive-refresh",
    "training-refresh","training-load","training-run-reference","training-assess",
    "add-node","add-zone","empty-add","load-example",
    "dhcp-pcap-open","dhcp-pcap-close","dhcp-analyze",
    "native-root-open","native-root-save","native-root-close",
    "native-run-open","native-run-start","native-run-cancel",
    "native-run-observations","native-run-evidence",
    "native-live-step","native-live-inspect","native-live-resume","native-live-stop",
    "local-api-auth-submit","preview-close","external-close",
    "preview-tables","preview-choose","external-import",
    "external-inspect-files","external-add-view","external-plan-button",
    "external-candidate-button","external-apply",
    "preview-documentation-build","preview-documentation-approve",
    "preview-continue-to-import","documentation-reset","documentation-toggle-edit",
    "documentation-probe-open","documentation-probe-send","documentation-probe-clear",
    "documentation-walk-play","documentation-walk-stop"
  ]);
  document.addEventListener("click",e=>{
    const button=e.target.closest?.("button,a");
    if(!button||!button.id||supported.has(button.id))return;
    if(button.closest?.("#inspector"))return;
    // Do not silently leave legacy protocol controls interactive and inert.
    e.preventDefault();
    details("UI-kontrollen '"+button.textContent.trim()+"' finns från legacy. "
      +"Sim saknar ännu verifierad INET-bindning för detta arbetsflöde; "
      +"ingen förenklad Python-simulering körs.");
  },true);
}
function bind(){
  setupWorkspacePanels();
  nativeWorkbench=attachNativeWorkbench({$,state,api,clone,changeSource,details});
  kernelReplay=attachSimKernelReplay({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    getView:()=>state.view,
    highlightPath:relationId=>{
      for(const path of canvas.svg.querySelectorAll("path.network-edge"))
        path.classList.toggle("highlight",path.dataset.linkId===relationId);
    },
    playMarker:(frames,callbacks)=>canvas.playJourney(frames,callbacks),
    stopMarker:()=>canvas.stopJourney(),
    highlight:relationId=>{
      if(!canvas||!state.view)return;
      drawCurrent(relationId?[relationId]:[]);
    }
  });
  runTimeline=attachSimRunTimeline({$,state,api});
  runEvidence=attachSimRunEvidence({$,state,api,details,
    loadObservedTimeline:runTimeline.loadObservedTimeline,kernelReplay});
  runController=attachSimRunController({$,state,api,clone,details,runEvidence,runTimeline});
  runController.setupRunArchive();
  faultLab=attachSimFaultLab({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    downloadEvidence:runEvidence.downloadProbeEvidence,
    showCableEvidence:kernelReplay.load
  });
  trainingLab=attachSimTraining({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    confirmReplace:()=>!state.dirty||!state.view?.nodes.length||
      window.confirm("Ersätta osparade ändringar med katalogscenariot?"),
    openSource:async (doc,name,epoch,isCurrent)=>{
      const verified=await validateSource(doc,{positions:{},zoom:1});
      if(epoch!==state.epoch||!isCurrent())
        throw Error("Arbetsytan eller katalogvalet ändrades under scenarioladdning.");
      if(verified.document?.schemaVersion!==3)
        throw Error("Scenariokällan kunde inte valideras som v3.");
      setSource(verified,name,{saved:false},true);
    },
    downloadEvidence:runEvidence.downloadProbeEvidence
  });
  canvas=new TopologyCanvas($("topology"),{
    onSelect:select,onPort:selectPort,onMove:move,onEndMove:endMove,
    onScale:n=>$("scale-label").textContent=n+" %"
  });
  inspector=attachSimInspector({$,state,changeSource,select,notice,details,addressChoices});
  documentation=attachSimDocumentation({$,state,drawCurrent,getCanvas:()=>canvas});
  documentation.mount();
  const click=(id,func)=>$(id)?.addEventListener("click",e=>{
    Promise.resolve().then(()=>func(e)).catch(err=>details("Åtgärd avvisad: "+err.message));
  });
  click("zoom-in",()=>{canvas.zoom(1.18);dirty();});
  click("zoom-out",()=>{canvas.zoom(1/1.18);dirty();});
  click("zoom-fit",()=>{canvas.fit();dirty();});
  click("layout-preview",()=>proposeELK());
  click("layout-apply",applyELK);
  click("layout-cancel",()=>{
    cancelPreview();drawCurrent();
    notice("ELK-förhandsvisningen avbröts. Nätverket ändrades inte.");
  });
  click("new-project",async()=>{
    await projects.waitForSave();
    if(state.dirty&&
        !window.confirm("Kasta osparade ändringar?"))return;
    const ticket=projects.beginReplacement();
    const verified=await validateSource(emptyDocument(),{positions:{},zoom:1});
    projects.ensureReplacement(ticket);
    setSource(verified,"Nytt Sim-nätverk",{saved:false});
  });
  click("empty-add",addNode);click("add-node",addNode);click("add-zone",addZone);
  click("load-example",()=>{
    const control=document.getElementById("training-refresh");
    if(control){control.click();control.scrollIntoView({block:"center"});}
    else details("Övningskatalogen läses här i samma YadiLab-arbetsyta. Ingen annan editor öppnas.");
  });
  click("dhcp-pcap-open",()=>$("dhcp-pcap-dialog").showModal());
  click("dhcp-pcap-close",()=>$("dhcp-pcap-dialog").close());
  click("dhcp-analyze",async()=>{
    const file=$("dhcp-pcap-file").files?.[0];
    if(!file)throw Error("Välj en verklig PCAP-fil innan analys.");
    if(file.size<24||file.size>10*1024*1024)
      throw Error("PCAP måste vara mellan 24 byte och 10 MiB.");
    const button=$("dhcp-analyze"),result=$("dhcp-pcap-result");
    button.disabled=true;result.textContent="Analyserar originalbytes...";
    try{
      const data=new Uint8Array(await file.arrayBuffer());
      let text="";
      for(let offset=0;offset<data.length;offset+=8192)
        text+=String.fromCharCode(...data.slice(offset,offset+8192));
      const report=await api("/api/tools/dhcp-pcap/analyze",{pcapBase64:btoa(text)});
      result.textContent=JSON.stringify(report,null,2);
    }catch(error){result.textContent="Analys avvisad: "+error.message;}
    finally{button.disabled=false;}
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
  importer=attachSimImport({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    makeEmptyDocument:emptyDocument,
    confirmReplace:()=>!state.dirty ||
      window.confirm("Ersätta nuvarande arbetsyta med granskad källdokumentation? "+
        "Spara först om du vill behålla nuvarande osparade ändringar."),
    notify:details,
    applyCandidate:async (candidate,options={})=>{
      const epoch=state.epoch;
      const viewLayout=options.documentationOnly?
        documentationGridLayout(candidate):{positions:{},zoom:1};
      const verified=await validateSource(candidate,viewLayout);
      if(epoch!==state.epoch || (options.isCurrent && !options.isCurrent()))
        throw Error("Föråldrad importerad kandidat.");
      const entered=$("external-project-name").value.trim();
      setSource(verified,options.documentationOnly?
        (options.sourceTitle||"Dokumentationsnät"):(entered||state.name),{
        projectId:null,baseRevision:null,saved:false
      },!options.documentationOnly);
      if(options.documentationOnly){canvas.fit();drawCurrent();}
      dirty();
    }
  });
  projects=attachSimProjects({$,state,api,validateSource,setSource,
    capturePresentation,notice,details,importer,getCanvas:()=>canvas,
    waitForAutoLayout:()=>pendingAutoLayout});
  $("import-file").addEventListener("change",async e=>{
    try{
      if(initializationPromise)await initializationPromise;
      await projects.importProject(e.target.files);
    }
    catch(ex){details("Import avvisad: "+ex.message);}
    finally{e.target.value="";}
  });
  click("probe-toggle",()=>{
    const panel=$("probe-panel");panel.hidden=!panel.hidden;
    $("probe-toggle").setAttribute("aria-expanded",String(!panel.hidden));
  });
  $("probe-source").addEventListener("change",()=>{
    const id=$("probe-source").value, port=state.view?.nodes
      .flatMap(n=>n.ports).find(p=>p.id===id);
    $("probe-from-ip").value=port?.ipv4?.split("/")[0]||"";
    $("probe-from-ip-status").textContent=port?.ipv4?
      "Dokumenterad IPv4: "+port.ipv4:"Ingen dokumenterad källadress.";
  });
  click("probe-send",runController.sendProbe);
  click("probe-replay",runTimeline.replayObservedTimeline);
  click("run-trace",documentation.runDocumentedTrace);
  click("run-route-lookup",documentation.runSourceRouteLookup);
  $("topology").addEventListener("contextmenu",showContext);
  document.addEventListener("pointerdown",e=>{
    if(!e.target.closest?.("#canvas-context-menu"))closeMenu();
  });
  document.addEventListener("keydown",e=>{if(e.key==="Escape")closeMenu();});
  window.addEventListener("blur",closeMenu);
  $("local-api-auth-form").addEventListener("submit",async e=>{
    e.preventDefault();
    const key=$("local-api-access-key").value.trim();
    if(!/^[A-Za-z0-9_-]{40,128}$/.test(key)){
      $("local-api-auth-feedback").textContent="Ange fullständig åtkomstnyckel.";return;
    }
    sessionStorage.setItem(KEY,key);
    try{await api("/api/auth/check",{});$("local-api-auth-dialog").close();
      window.dispatchEvent(new Event("sim-authenticated"));
      $("local-api-access-key").value="";
      initializationPromise=initialize();
      await initializationPromise;}
    catch(error){$("local-api-auth-feedback").textContent=error.message;
      sessionStorage.removeItem(KEY);}
  });
  // Pan and wheel-zoom are independent of NetworkDocument facts.
  $("topology").addEventListener("wheel",()=>{
    if(state.document&&!state.preview)dirty();
  },{passive:true});
  $("topology").addEventListener("pointerup",e=>{
    if(e.button===1&&state.document)dirty();
  });
  document.addEventListener("toggle",e=>{
    if(e.target.matches?.(".dropdown-card[data-dropdown-card]") &&
       state.document&&!state.restoringLayout)dirty();
  },true);
  chooseSupportedAction();
  window.addEventListener("beforeunload",e=>{
    if(!state.dirty)return;
    e.preventDefault();e.returnValue="";
  });
}
async function initialize(){
  const startingEpoch=state.epoch;
  try{
    await api("/api/auth/check",{});
    if(state.boundFactKinds===null){
      const capabilities=await api("/api/capabilities");
      const boundFactKinds=boundFactKindsFromCapabilities(capabilities);
      const factSchemas=boundFactSchemasFromCapabilities(capabilities,boundFactKinds);
      state.boundFactKinds=boundFactKinds;
      state.factSchemas=factSchemas;
    }
    // Reauthentication must never replace a live workspace with a blank one.
    if(state.document){
      await projects.refreshProjectList();
      return;
    }
    const verified=await validateSource(emptyDocument(),{positions:{},zoom:1});
    // Import/Open can finish while the empty workspace validation is still
    // in flight. A late startup reply must not replace the user's newer source.
    if(state.epoch===startingEpoch)
      setSource(verified,"Nytt Sim-nätverk",{saved:false});
    await projects.refreshProjectList();
    if(state.epoch!==startingEpoch)return;
    details("Sim v3 · YadiLab-arbetsyta. "
      +"Protokollpaneler visas endast för aktiva, versionsbundna motorkontrakt.");
  }catch(e){details(e.message);if(!sessionStorage.getItem(KEY))
      $("local-api-auth-dialog").showModal();}
}
function mountProbeCaptureOption(){
  // Preserve the SHA-locked legacy HTML byte-for-byte. Sim-specific optional
  // controls belong to the integration layer, not the original UI shell.
  if($("probe-capture-pcap"))return;
  const actions=$("probe-send")?.closest(".probe-actions");
  if(!actions)throw Error("Legacy-probepanelen saknar sina åtgärdsknappar.");
  const label=document.createElement("label");
  label.className="check-line";
  const input=document.createElement("input");
  input.id="probe-capture-pcap";input.type="checkbox";input.checked=false;
  label.append(input,document.createTextNode(
    " Spela in verklig Ethernet-PCAP från INET:s portar (högst 8; extra rådata, endast vid aktivt val)"));
  actions.before(label);
}
function boot(){
  mountProbeCaptureOption();
  const limitation=document.createElement("p");
  limitation.className="muted tiny";
  limitation.textContent="Sim/INET: Request TTL och Reply TTL i legacy-panelen "+
    "är ännu inte kopplade till den typade ICMP@2-motorn. "+
    "Innan en probe körs måste användaren godkänna att INET använder "+
    "sina verkliga standardvärden; ingen TTL-uppgift fabriceras.";
  $("probe-status")?.before(limitation);
  const status=document.createElement("span");
  status.id="sim-engine-info";status.setAttribute("role","status");
  status.setAttribute("aria-live","polite");status.className="save-state";
  $("breadcrumb")?.parentElement?.append(status);
  bind();
  if(sessionStorage.getItem(KEY))initializationPromise=initialize();
  else $("local-api-auth-dialog").showModal();
}
boot();
