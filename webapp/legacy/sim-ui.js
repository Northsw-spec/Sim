/* YadiLab legacy UI shell, bound exclusively to Sim v3 + real INET.
   No legacy network/protocol simulator, no fake probe or packet animation. */
import {TopologyCanvas} from "./canvas.js";
import {attachSimImport} from "./sim-import.js";
import {attachSimProjects} from "./sim-projects.js";
import {attachSimRunEvidence} from "./sim-run-evidence.js";
import {attachSimRunTimeline} from "./sim-run-timeline.js";
import {attachSimInspector} from "./sim-inspector.js";
import {attachSimFaultLab} from "./sim-fault-lab.js";
import {attachSimKernelReplay} from "./sim-kernel-replay.js";
import {attachSimTraining} from "./sim-training.js";
import {computeElkPreview} from "./features/layout/elk.js";
import {setupWorkspacePanels} from "./ui/workspace-panels.js";
import {projectFromV3,positionsFromProjection,addressChoices,
        documentedGraphPath,documentedConnectivityProbe,
        documentationGridLayout} from "./sim-adapter.js";

const $=id=>document.getElementById(id);
const clone=v=>structuredClone(v);
const KEY="sim-local-access-key";
const SIM_STATUSES=new Set([
  "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED",
  "SCENARIO_REJECTED","REPAIR_OUTCOME_PASSED","REPAIR_OUTCOME_FAILED","ENGINE_TESTED",
  "ENGINE_ERROR","INVALID_MODEL","TIMEOUT","NOT_OBSERVABLE","CANCELLED",
  "RESOURCE_LIMIT","INTERRUPTED"
]);
const state={
  document:null,layout:{positions:{},zoom:1},name:"Nytt Sim-nätverk",
  projectId:null,baseRevision:null,sourceRevision:0,
  sourceDocumentSha256:null,epoch:0,
  selected:null,pending:null,view:null,preview:null,abort:null,
  dirty:false,networkDirty:true,baseLayoutRevision:0,busy:false,
  lastRun:null
};
// A presentation-only guided reading of source links. It NEVER invokes
// TopologyCanvas.playJourney (reserved for verified engine cable events).
let documentationWalk=null;
let canvas;
let importer;
let projects;
let runEvidence;
let runTimeline;
let inspector;
let faultLab;
let kernelReplay;
let trainingLab;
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
  validatePath:path=>/^\/api\/[a-zA-Z0-9_/-]+$/.test(path),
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
function sourceBoundPaths(){
  const result={};
  if(!state.view||!state.document)return result;
  const nodes=new Map(state.view.nodes.map(n=>[n.id,n]));
  const portCenter=(end,remoteEnd)=>{
    const node=nodes.get(end.node),remote=nodes.get(remoteEnd.node);
    if(!node||!remote)return null;
    const index=node.ports.findIndex(p=>p.id===end.port);
    if(index<0)return null;
    return {x:node.x+(remote.x<node.x?0:202),
      y:node.y+66+index*23+5};
  };
  for(const link of state.view.links){
    const entry=state.layout.routes?.[link.id];
    if(!(entry?.documentId===state.document.id &&
       entry?.sourcePortId===link.a.port &&
       entry?.targetPortId===link.b.port &&
       entry.layoutVersion==="elkjs-0.13.0"))continue;
    const numbers=entry.path.match(/-?[0-9]+(?:[.][0-9]+)?/g)?.map(Number);
    const start=portCenter(link.a,link.b),end=portCenter(link.b,link.a);
    if(!start||!end||!numbers||numbers.length<4||
       numbers[0]!==start.x||numbers[1]!==start.y||
       numbers.at(-2)!==end.x||numbers.at(-1)!==end.y){
      // A stale saved bend path is never shown with fake endpoints.
      delete state.layout.routes[link.id];
      continue;
    }
    result[link.id]=entry.path;
  }
  return result;
}
function drawCurrent(highlight=[]){
  stopDocumentationWalk();
  const selected=state.selected;
  const relevant=sourceDocumentationMode()&&selected && selected.type==="node"?
    state.view.links.filter(l=>l.a.node===selected.id||l.b.node===selected.id)
      .map(l=>l.id):[];
  canvas.setData(state.view,state.selected,state.pending,
    highlight.length?highlight:relevant,
    {project:state.view,paths:sourceBoundPaths(),preview:false});
  applyDocumentationFilters();
}
function sourceDocumentationMode(){
  return state.document?.provenance?.documentationOverview?.scope === "DOCUMENTATION_ONLY";
}
function applyDocumentationFilters(){
  if(!sourceDocumentationMode()||!state.view)return;
  const search=($("documentation-search")?.value||"").trim().toLowerCase();
  const type=$("documentation-type")?.value||"";
  const zone=$("documentation-zone")?.value||"";
  const matched=new Set(state.view.nodes.filter(node=>{
    const source=state.document.elements.find(e=>e.id===node.id);
    const addresses=(source?.properties?.documentation?.interfaces||[])
      .map(x=>x.ipv4).join(" ");
    const text=[node.id,node.label,addresses].join(" ").toLowerCase();
    return (!search||text.includes(search))&&(!type||node.kind===type)&&
      (!zone||node.zoneId===zone);
  }).map(node=>node.id));
  for(const node of document.querySelectorAll("#topology [data-node-id]"))
    node.classList.toggle("documentation-filtered",!matched.has(node.dataset.nodeId));
  for(const link of document.querySelectorAll("#topology [data-link-id]"))
    link.classList.toggle("documentation-filtered",
      !matched.has(link.dataset.fromNode)||!matched.has(link.dataset.toNode));
  const focus=state.selected?.type==="node"?state.selected.id:null;
  const related=new Set(focus?[focus]:[]);
  if(focus)for(const link of state.view.links){
    if(link.a.node===focus)related.add(link.b.node);
    if(link.b.node===focus)related.add(link.a.node);
  }
  // A deliberately requested documentation-probe route takes precedence
  // over a previously selected inspector node; do not dim its visual proof.
  const pathIds=new Set([...document.querySelectorAll(
    "#topology path.documentation-edge.highlight")].map(x=>x.dataset.linkId));
  const pathNodes=new Set();
  for(const link of state.view.links)if(pathIds.has(link.id)){
    pathNodes.add(link.a.node);pathNodes.add(link.b.node);
  }
  for(const node of document.querySelectorAll("#topology [data-node-id]"))
    node.classList.toggle("documentation-unrelated",!!focus&&
      !related.has(node.dataset.nodeId)&&!pathNodes.has(node.dataset.nodeId));
  for(const link of document.querySelectorAll("#topology path.documentation-edge"))
    link.classList.toggle("documentation-unrelated",!!focus&&
      !pathIds.has(link.dataset.linkId)&&
      link.dataset.fromNode!==focus&&link.dataset.toNode!==focus);
  const count=$("documentation-filter-count");
  if(count)count.textContent=matched.size+" av "+state.view.nodes.length+
    " noder visas tydligt."+(focus?" Markerad nod visar sina direkta dokumenterade samband.":
    " Övriga finns kvar i källdokumentet.");
}
function updateDocumentationOverview(){
  const section=$("documentation-overview");
  if(!section)return;
  const docs=sourceDocumentationMode();
  section.hidden=!docs;
  const workspace=document.querySelector(".workspace");
  const probePanel=$("probe-panel"),probeToggle=$("probe-toggle");
  probePanel?.classList.toggle("documentation-probe-mode",docs);
  if($("documentation-probe-panel"))$("documentation-probe-panel").hidden=!docs;
  if(probeToggle){
    probeToggle.textContent=docs?"Dokumentationsprobe · grafväg":
      "Skicka probe · Paketresa";
    probeToggle.title=docs?"Kontroll av källdokumenterade samband, INTE ICMP.":
      "Skicka verklig ICMP-probe via INET";
  }
  workspace?.classList.toggle("documentation-overview-mode",docs &&
    !workspace.classList.contains("documentation-edit-mode"));
  if(!docs){
    workspace?.classList.remove("documentation-edit-mode");
    $("layout-preview").textContent="Föreslå ELK-layout";
    $("layout-preview").title="Lokal ELK-layout för verklig Sim-topologi";
    return;
  }
  const title=state.document.provenance.documentationOverview.title;
  $("documentation-heading").textContent="Nätverksöversikt – "+title;
  $("layout-preview").textContent="Ordna översikten";
  $("layout-preview").title="Förhandsvisa adaptiv zonlayout utan att ändra nätverksfakta";
  const types=new Set(state.view.nodes.map(x=>x.kind));
  const typeControl=$("documentation-type"),selectedType=typeControl.value;
  typeControl.replaceChildren();
  const all=document.createElement("option");all.value="";all.textContent="Alla typer";
  typeControl.append(all);
  for(const value of [...types].sort()){
    const o=document.createElement("option");o.value=value;o.textContent=value;
    typeControl.append(o);
  }
  if(types.has(selectedType))typeControl.value=selectedType;
  const zoneControl=$("documentation-zone"),selectedZone=zoneControl.value;
  zoneControl.replaceChildren();
  const allZones=document.createElement("option");allZones.value="";allZones.textContent="Alla zoner";
  zoneControl.append(allZones);
  for(const zone of state.view.zones){
    const o=document.createElement("option");o.value=zone.id;o.textContent=zone.label;
    zoneControl.append(o);
  }
  if(state.view.zones.some(x=>x.id===selectedZone))zoneControl.value=selectedZone;
  applyDocumentationFilters();
}
function mountDocumentationOverview(){
  const section=document.createElement("section");
  section.id="documentation-overview";section.hidden=true;
  section.className="sim-overview-bar";
  const heading=document.createElement("h2");heading.id="documentation-heading";
  heading.textContent="Nätverksöversikt";
  const note=document.createElement("p");note.className="source-note";
  note.textContent="KÄLLDOKUMENTATION – INTE VERIFIERAD KABEL-, VLAN- ELLER INET-TOPOLOGI. "+
    "Ljus anslutningsprick med kort streck IN i noden = dokumenterat samband. "+
    "En linje som bara passerar förbi saknar anslutningsmarkör. "+
    "Fysiska INET-portar är inte verifierade.";
  const controls=document.createElement("div");controls.className="sim-overview-controls";
  const add=(id,label,tag,placeholder)=>{
    const holder=document.createElement("label");holder.textContent=label;
    const el=document.createElement(tag);el.id=id;el.className="control";
    if(placeholder)el.placeholder=placeholder;
    holder.append(el);controls.append(holder);return el;
  };
  const search=add("documentation-search","Sök i topologi","input",
    "Nod, ID eller IPv4-adress");search.type="search";
  const type=add("documentation-type","Typ","select");
  const zone=add("documentation-zone","Zon","select");
  for(const control of [search,type,zone]){
    control.addEventListener("input",applyDocumentationFilters);
    control.addEventListener("change",applyDocumentationFilters);
  }
  const actions=document.createElement("div");actions.className="sim-overview-actions";
  const reset=document.createElement("button");reset.id="documentation-reset";
  reset.type="button";reset.className="btn btn-ghost";reset.textContent="Återställ filter";
  reset.addEventListener("click",()=>{search.value="";type.value="";zone.value="";
    applyDocumentationFilters();});
  const edit=document.createElement("button");edit.id="documentation-toggle-edit";
  edit.type="button";edit.className="btn btn-outline";
  edit.textContent="Visa inspektör och redigering";
  edit.addEventListener("click",()=>{
    const workspace=document.querySelector(".workspace");
    workspace.classList.toggle("documentation-edit-mode");
    const editor=workspace.classList.contains("documentation-edit-mode");
    workspace.classList.toggle("documentation-overview-mode",!editor);
    edit.textContent=editor?"Visa fullbreddsöversikt":"Visa inspektör och redigering";
    canvas.fit();
  });
  const count=document.createElement("span");count.id="documentation-filter-count";
  count.setAttribute("role","status");
  const sourceProbe=document.createElement("button");
  sourceProbe.id="documentation-probe-open";sourceProbe.type="button";
  sourceProbe.className="btn btn-primary";
  sourceProbe.textContent="Kontrollera dokumenterad väg";
  sourceProbe.title="Källbaserad dokumentationsprobe. Ingen ICMP-trafik skickas.";
  sourceProbe.addEventListener("click",openDocumentationProbe);
  actions.append(reset,sourceProbe,edit,count);
  section.append(heading,note,controls,actions);
  document.querySelector(".canvas-column .canvas-toolbar").before(section);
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
  updateDocumentationOverview();
  updateProbeSources();
  updateDocumentationProbeSources();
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
  trainingLab?.onWorkspaceChange(state.document,!!info.trainingContinuation);
  state.selected=null;state.pending=null;state.lastRun=null;
  const walkPlay=$("documentation-walk-play");
  if(walkPlay){walkPlay.disabled=true;walkPlay.dataset.routeReady="false";}
  if($("documentation-walk-status"))$("documentation-walk-status").textContent=
    "Ingen aktiv illustration. Inga paket skickas.";
  if($("documentation-probe-result"))$("documentation-probe-result").textContent=
    "Ingen dokumentationsprobe utförd i detta källnät.";
  $("probe-status").textContent="Ingen aktuell paketresa. Tidigare motorresultat hör till ett annat arbetsytetillstånd.";
  state.dirty=!info.saved;
  $("breadcrumb").textContent=state.name;
  $("save-indicator").textContent=state.dirty?"Ändrat – ej sparat":"Sparat";
  updateView();
  importer?.refreshHistory();
  restorePresentation();
  if(autoLayout && state.view.nodes.length){
    proposeELK({automatic:true}).catch(e=>details(e.message));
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
function endMove(){
  if(!state.view||!state.document)return;
  state.layout={...state.layout,...positionsFromProjection(
    state.view,state.document,state.layout.zoom),
    layoutRevision:(state.layout.layoutRevision||0)+1};
  renderInspector();
  // No network rerun: presentation has changed, NOT network facts.
  // A long notice would wrap the status bar during pointerup and move the
  // SVG beneath the cursor. Keep the explicit unsaved indicator stable.
  $("canvas-mode").title=sourceDocumentationMode()?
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

// Only transient CSS classes and a timer are modified. No source, network,
// run history, replay evidence, or canvas packet marker is ever created.
function stopDocumentationWalk({keepMessage=false}={}){
  const run=documentationWalk;
  documentationWalk=null;
  if(run?.timer!==null&&run?.timer!==undefined)clearTimeout(run.timer);
  const svg=$("topology");
  if(svg)for(const item of svg.querySelectorAll(
    ".documentation-walk-active,.documentation-walk-completed,.documentation-walk-waiting")){
    item.classList.remove("documentation-walk-active",
      "documentation-walk-completed","documentation-walk-waiting");
  }
  const stop=$("documentation-walk-stop"),play=$("documentation-walk-play");
  if(stop)stop.disabled=true;
  if(play && play.dataset.routeReady==="true")play.disabled=false;
  if(!keepMessage&&run && $("documentation-walk-status"))
    $("documentation-walk-status").textContent=
      "Illustrationen avbruten. Den markerade källvägen finns kvar. Inga paket skickades.";
}
function openDocumentationProbe(){
  if(!sourceDocumentationMode())return;
  const panel=$("probe-panel");
  panel.hidden=false;
  $("probe-toggle").setAttribute("aria-expanded","true");
  panel.scrollIntoView({block:"nearest"});
}
function updateDocumentationProbeSources(){
  const from=$("documentation-probe-source"),to=$("documentation-probe-target");
  if(!from||!to)return;
  const oldFrom=from.value,oldTo=to.value;
  from.replaceChildren();to.replaceChildren();
  if(!sourceDocumentationMode()||!state.view){
    $("documentation-probe-send").disabled=true;
    return;
  }
  const names=new Set();
  for(const node of state.view.nodes){
    if(names.has(node.id))throw Error("Dokumentationsproben hittade dubbla nod-ID.");
    names.add(node.id);
    const original=state.document.elements.find(e=>e.id===node.id);
    const ips=(original?.properties?.documentation?.interfaces||[])
      .filter(x=>x.ipv4).map(x=>x.ipv4).slice(0,3).join(", ");
    const label=node.label+" · "+node.id+(ips?" · "+ips:"");
    for(const select of [from,to]){
      const option=document.createElement("option");option.value=node.id;
      option.textContent=label;select.append(option);
    }
  }
  from.value=names.has(oldFrom)?oldFrom:(state.view.nodes[0]?.id||"");
  to.value=names.has(oldTo)&&oldTo!==from.value?oldTo:
    (state.view.nodes.find(n=>n.id!==from.value)?.id||"");
  $("documentation-probe-send").disabled=state.view.nodes.length<2;
}
function mountDocumentationProbe(){
  // Source-only diagnostic, NOT PingApp. Use the existing central probe panel
  // so the full-width overview and ordinary editor share identical controls.
  const panel=$("probe-panel");
  const section=document.createElement("section");
  section.id="documentation-probe-panel";
  section.className="documentation-probe-panel";
  section.hidden=true;
  const heading=document.createElement("h3");
  heading.textContent="Dokumentationsprobe · deklarerade samband";
  const explanation=document.createElement("p");
  explanation.className="source-note";
  explanation.textContent="KÄLLGRAF, INTE ICMP. Denna kontroll söker en kedja av "+
    "dokumenterade samband mellan två valda noder. Inga paket skickas, "+
    "ingen faktisk switch-forwarding, routing, VLAN, ARP eller PingApp mäts.";
  const selectors=document.createElement("div");
  selectors.className="documentation-probe-selectors";
  const field=(id,text)=>{
    const label=document.createElement("label");label.textContent=text;
    const select=document.createElement("select");
    select.id=id;select.className="control";
    label.append(select);selectors.append(label);return select;
  };
  const from=field("documentation-probe-source","Från dokumenterad nod");
  const to=field("documentation-probe-target","Till dokumenterad nod");
  const buttons=document.createElement("div");buttons.className="probe-actions";
  const send=document.createElement("button");send.type="button";
  send.id="documentation-probe-send";send.className="btn btn-primary";
  send.textContent="Kontrollera dokumenterad väg";send.disabled=true;
  const play=document.createElement("button");play.type="button";
  play.id="documentation-walk-play";play.className="btn btn-outline";
  play.textContent="Visa väg stegvis";play.disabled=true;play.dataset.routeReady="false";
  play.title="Illustrerad genomgång av källrelationer. Ingen pakettrafik.";
  const stop=document.createElement("button");stop.type="button";
  stop.id="documentation-walk-stop";stop.className="btn btn-ghost";
  stop.textContent="Avbryt genomgång";stop.disabled=true;
  const clear=document.createElement("button");clear.type="button";
  clear.id="documentation-probe-clear";clear.className="btn btn-ghost";
  clear.textContent="Rensa vägen";
  buttons.append(send,play,stop,clear);
  const result=document.createElement("pre");result.id="documentation-probe-result";
  result.className="trace-result";result.setAttribute("role","status");
  result.setAttribute("aria-live","polite");result.textContent=
    "Välj två dokumenterade noder och kontrollera relationerna.";
  const walkStatus=document.createElement("p");
  walkStatus.id="documentation-walk-status";walkStatus.className="source-note";
  walkStatus.setAttribute("role","status");walkStatus.setAttribute("aria-live","polite");
  walkStatus.textContent="Stegvis visning är en schematisk illustration, inte animerade nätverkspaket.";
  const limitation=document.createElement("p");limitation.className="source-note";
  limitation.textContent="För riktig INET ICMP Echo krävs en separat körbar "+
    "nätverksmodell med uttryckligen valda NED-enhetstyper, fysiska portar, "+
    "kabeländar och IP-konfiguration. Dessa uppgifter finns inte i "+
    "Arvidsjaur-källdokumentet. Källnätet ändras inte av denna kontroll.";
  section.append(heading,explanation,selectors,buttons,result,walkStatus,limitation);
  panel.prepend(section);
  let lastChecked=null;
  const reset=()=>{
    stopDocumentationWalk({keepMessage:true});
    lastChecked=null;play.dataset.routeReady="false";play.disabled=true;
    walkStatus.textContent="Ingen aktiv illustration. Inga paket skickas.";
    result.textContent="Ingen aktuell dokumentationsprobe. "+
      "Tidigare grafväg är inte längre vald.";
    if(sourceDocumentationMode()&&state.view)drawCurrent();
  };
  from.addEventListener("change",reset);
  to.addEventListener("change",reset);
  clear.addEventListener("click",reset);
  stop.addEventListener("click",()=>stopDocumentationWalk());
  play.addEventListener("click",()=>{
    if(!sourceDocumentationMode()||!state.view||!state.document||!lastChecked)return;
    try{
    stopDocumentationWalk({keepMessage:true});
    const epoch=state.epoch,documentBefore=JSON.stringify(state.document);
    const answer=documentedConnectivityProbe(
      state.document,state.view,from.value,to.value);
    if(!answer.path?.links.length || epoch!==lastChecked.epoch ||
       documentBefore!==lastChecked.source ||
       answer.sourceId!==lastChecked.from||answer.targetId!==lastChecked.to ||
       JSON.stringify(answer.path)!==JSON.stringify(lastChecked.path))
      throw Error("Källvägen ändrades. Kontrollera dokumentationsproben på nytt.");
    if(answer.claim!=="DOCUMENTED_CONNECTIVITY_ONLY"||
       answer.packetsSent!==0||answer.engineExecuted!==false)
      throw Error("Källvägen är inte verifierad för illustrativ genomgång.");
    const links=answer.path.links,nodes=answer.path.nodes;
    const displayed=new Map([...document.querySelectorAll(
      "#topology path.documentation-edge")].map(el=>[el.dataset.linkId,el]));
    if(links.some(id=>!displayed.has(id)))
      throw Error("Källrelationen saknas i den ritade topologin.");
    // Freeze the source-derived sequence; no network-side timers or packets.
    const run={epoch,source:documentBefore,path:structuredClone(answer.path),
      timer:null,position:0};
    documentationWalk=run;
    play.disabled=true;stop.disabled=false;
    const tick=()=>{
      if(documentationWalk!==run)return;
      if(state.epoch!==run.epoch||!sourceDocumentationMode()||
        JSON.stringify(state.document)!==run.source){
        stopDocumentationWalk();
        return;
      }
      const index=run.position;
      if(index>=links.length){
        stopDocumentationWalk({keepMessage:true});
        walkStatus.textContent="Källvägen genomgången: "+links.length+
          " deklarerade samband. ICMP-paket skickade: 0. INGET motorbevis.";
        return;
      }
      const linkId=links[index],left=nodes[index],right=nodes[index+1];
      if(!displayed.get(linkId)?.isConnected){
        stopDocumentationWalk();return;
      }
      for(const path of document.querySelectorAll("#topology path.documentation-edge")){
        path.classList.toggle("documentation-walk-active",path.dataset.linkId===linkId);
        path.classList.toggle("documentation-walk-completed",
          links.slice(0,index).includes(path.dataset.linkId));
        path.classList.toggle("documentation-walk-waiting",
          links.slice(index+1).includes(path.dataset.linkId));
      }
      for(const node of document.querySelectorAll("#topology g.documentation-node")){
        node.classList.toggle("documentation-walk-active",
          node.dataset.nodeId===right||index===0&&node.dataset.nodeId===left);
      }
      for(const marker of document.querySelectorAll("#topology .documentation-junction")){
        marker.classList.toggle("documentation-walk-active",
          marker.dataset.documentationLinkId===linkId);
      }
      walkStatus.textContent="ILLUSTRATION – steg "+(index+1)+" av "+links.length+
        ": "+left+" → "+right+" · dokumenterad relation "+linkId+
        ". Inga paket skickas.";
      run.position++;
      run.timer=setTimeout(tick,850);
    };
    tick();
    }catch(error){
      stopDocumentationWalk({keepMessage:true});
      lastChecked=null;play.disabled=true;play.dataset.routeReady="false";
      walkStatus.textContent="Illustrationen avvisades: "+error.message;
    }
  });
  send.addEventListener("click",()=>{
    if(!sourceDocumentationMode()||!state.view||!state.document)return;
    stopDocumentationWalk({keepMessage:true});
    lastChecked=null;play.disabled=true;play.dataset.routeReady="false";
    walkStatus.textContent="Ingen aktiv illustration. Inga paket skickas.";
    const epoch=state.epoch,documentBefore=JSON.stringify(state.document);
    try{
      const answer=documentedConnectivityProbe(
        state.document,state.view,from.value,to.value);
      if(epoch!==state.epoch||documentBefore!==JSON.stringify(state.document))
        throw Error("Arbetsytan ändrades under kontrollen.");
      if(answer.claim!=="DOCUMENTED_CONNECTIVITY_ONLY"||
         answer.packetsSent!==0||answer.engineExecuted!==false)
        throw Error("Probe-resultatet överdriver källans tekniska bevis.");
      const addressText=items=>items.length?
        items.map(x=>x.address+"/"+x.prefixLength+" ("+x.interfaceId+")").join(", "):
        "Ingen IPv4 dokumenterad";
      const lines=[
        "DOKUMENTATIONSPROBE – INGA PAKET SKICKADE",
        "Källa: "+answer.sourceLabel+" ["+answer.sourceId+"]",
        "Dokumenterad IPv4 källa: "+addressText(answer.sourceAddresses),
        "Mål: "+answer.targetLabel+" ["+answer.targetId+"]",
        "Dokumenterad IPv4 mål: "+addressText(answer.targetAddresses),
        answer.path?
          "Källgraf: DEKLARERAD KEDJA FINNS ("+answer.path.links.length+" samband)":
          "Källgraf: INGEN DEKLARERAD KEDJA HITTADES",
        ...(answer.path?[
          "Noder i källkedjan: "+answer.path.nodes.join(" → "),
          "Källrelationer (ID): "+answer.path.links.join(" → ")
        ]:[]),
        "ICMP-paket skickade: 0 · Verklig INET-körning: NEJ",
        "Ping, ARP, VLAN, routing och leverans: EJ VERIFIERADE",
        "Källgrafens resultat säger INTE om ping skulle fungera."
      ];
      result.textContent=lines.join("\n");
      drawCurrent(answer.path?.links||[]);
      if(answer.path?.links.length){
        lastChecked={epoch,source:documentBefore,from:answer.sourceId,
          to:answer.targetId,path:structuredClone(answer.path)};
        play.dataset.routeReady="true";play.disabled=false;
        walkStatus.textContent="Källvägen är markerad. "+
          "Klicka Visa väg stegvis för en illustration utan nätverkspaket.";
      }

    }catch(error){
      lastChecked=null;play.dataset.routeReady="false";play.disabled=true;
      result.textContent="Dokumentationsprobe avvisad: "+error.message;
      drawCurrent();
    }
  });
}
async function proposeELK({automatic=false}={}){
  if(state.busy||!state.view?.nodes.length)return;
  if(sourceDocumentationMode()){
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
  if(!state.preview)return;
  state.view=state.preview.project;
  const paths=state.preview.paths;
  const documentationPreview=state.preview.documentationOnly===true;
  state.layout={...state.layout,...positionsFromProjection(
    state.view,state.document,state.layout.zoom),
    layoutRevision:(state.layout.layoutRevision||0)+1,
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
function probeRequest(){
  const sourceId=$("probe-source").value;
  const from=state.view.nodes.find(n=>n.ports.some(p=>p.id===sourceId));
  const port=from?.ports.find(p=>p.id===sourceId);
  const to=$("probe-destination").value.trim();
  if(!from||!port?.ipv4)throw Error("Välj ett deklarerat källgränssnitt med IPv4.");
  const selectedAddress=port.ipv4.split("/")[0];
  const enteredAddress=$("probe-from-ip").value.trim();
  if(enteredAddress!==selectedAddress)throw Error(
    "From · IPv4 måste motsvara exakt det valda källgränssnittets deklarerade adress. "
    +"Ändra gränssnittsvalet i stället för att skriva över adressen.");
  const sourceIps=from.ports.flatMap(p=>p.allIpv4||[]);
  if(sourceIps.length!==1)throw Error(
    "INET-källadress för en flerhomad värd är ännu inte explicit bunden i ICMP@2. "
    +"Välj en värd med precis ett adresserat nätverksgränssnitt.");
  const destination=state.view.nodes.find(n=>n.ports.some(p=>
    p.allIpv4?.some(ip=>ip.split("/")[0]===to)));
  if(!destination)throw Error("Destinationen måste vara en dokumenterad nodadress.");
  const ttl=Number($("probe-ttl").value),reply=Number($("probe-reply-ttl").value);
  if(!Number.isInteger(ttl)||ttl<1||ttl>255||
      !Number.isInteger(reply)||reply<1||reply>255)throw Error("TTL måste vara 1–255.");
  // The backend builds and validates the isolated v3 ICMP stimulus.
  // Never synthesize packet hops, ARP events, or PingApp TTL in the UI.
  return {document:clone(state.document),sourceInterfaceId:sourceId,
    sourceIPv4:selectedAddress,destinationIPv4:to,requestTtl:ttl,
    replyTtl:reply,acknowledgeUnboundTtl:true,
    captureEthernetPcap:$("probe-capture-pcap").checked};
}
async function sendProbe(){
  const epoch=state.epoch;
  runTimeline.reset();
  const request=probeRequest();
  if(!window.confirm(
    "INET:s ICMP@2-adapter har ännu ingen källa för Request/Reply TTL. "+
    "PingApp använder därför sin verkliga standard-hoppgräns, INTE "+
    "formulärets TTL-värden. Tidigare traffic-fakta utesluts från "+
    "den isolerade provkörningen, men det sparade projektet ändras inte. "+
    "Fortsätta utan explicit TTL-inställning?"))return;
  $("probe-send").disabled=true;
  $("probe-status").textContent="Verifierar isolerad probe-kandidat…";
  try{
    const run=await api("/api/probes/icmp",request);
    if(epoch!==state.epoch)return; // A stale request never updates a new project.
    if(run.sourceDocumentId!==state.document.id||
       run.sourceRevision!==state.document.revision||
       run.sourceDocumentSha256!==state.sourceDocumentSha256||
       run.probeSourceInterfaceId!==request.sourceInterfaceId||
       run.probeSourceIPv4!==request.sourceIPv4||
       run.probeDestinationIPv4!==request.destinationIPv4||
       run.ttlApplied!==false||run.packetPathObservable!==false||
       run.captureEthernetPcapRequested!==request.captureEthernetPcap||
       run.claim!=="REAL_INET_RUN_WITHOUT_VERIFIED_PORT_TO_PORT_TRACE")
      throw Error("Probe-kvittot saknar korrekt källbindning eller överdriver motorbeviset.");
    state.lastRun={id:run.id,epoch,sourceId:run.sourceDocumentId,
      revision:run.sourceRevision,sourceDocumentSha256:run.sourceDocumentSha256,
      sourceInterfaceId:run.probeSourceInterfaceId,
      sourceIPv4:run.probeSourceIPv4,destinationIPv4:run.probeDestinationIPv4,
      pcapRequested:request.captureEthernetPcap};
    const token=state.lastRun;
    $("probe-status").textContent="Verklig INET-körning köad: "+run.id;
    for(let n=0;n<150;n++){
      await new Promise(resolve=>setTimeout(resolve,750));
      if(token!==state.lastRun||token.epoch!==state.epoch)return; // stale run: no UI feedback
      const record=await api("/api/runs/"+run.id);
      if(!SIM_STATUSES.has(record.status)){
        $("probe-status").textContent="INET: "+record.status+" · "+run.id;
        continue;
      }
      runEvidence.displayProbeResult(record,run.id);
      return;
    }
    $("probe-status").textContent="Motorkörning fortfarande aktiv. Ingen leverans har antagits.";
  }finally{
    $("probe-send").disabled=!state.view?.nodes.some(n=>n.ports.some(p=>p.ipv4));
  }
}
function ipv4Number(value){
  const parts=String(value).split(".");
  if(parts.length!==4||parts.some(x=>!/^(0|[1-9][0-9]{0,2})$/.test(x)||
       Number(x)>255))throw Error("Ogiltig IPv4-adress: "+value);
  return parts.reduce((acc,p)=>((acc<<8)|Number(p))>>>0,0);
}
function cidrInfo(address,prefixLength){
  const bits=Number(prefixLength);
  if(!Number.isInteger(bits)||bits<0||bits>32)throw Error("Ogiltigt IPv4-prefix.");
  const mask=bits===0?0:(0xffffffff<<(32-bits))>>>0;
  const network=(ipv4Number(address)&mask)>>>0;
  const prefix=[24,16,8,0].map(shift=>(network>>>shift)&255).join(".");
  return {network,mask,bits,prefix:prefix+"/"+bits};
}
function runSourceRouteLookup(){
  const ownerId=$("route-source").value;
  const node=state.view.nodes.find(n=>n.id===ownerId);
  if(!node)throw Error("Välj en dokumenterad enhet.");
  const destination=$("route-destination-ip").value.trim();
  const address=destination?ipv4Number(destination):null;
  const byId=new Map(state.document.elements.map(e=>[e.id,e]));
  const rows=[];
  for(const port of state.document.elements.filter(e=>e.parentId===ownerId&&
      e.kind==="network.interface")){
    for(const fact of state.document.facts.filter(f=>
        f.ownerId===port.id&&f.kind==="network.ipv4.address")){
      const ip=cidrInfo(fact.data.address,fact.data.prefixLength);
      rows.push({...ip,kind:"CONNECTED",via:port.id,host:fact.data.address});
    }
  }
  for(const fact of state.document.facts.filter(f=>f.ownerId===ownerId&&
      f.kind==="network.ipv4.static-route")){
    const [addr,length]=fact.data.destination.split("/");
    const route=cidrInfo(addr,Number(length));
    const out=fact.references?.find(r=>r.role==="outgoing-interface")?.targetId;
    rows.push({...route,kind:"STATIC",via:out||"ej explicit",nextHop:fact.data.nextHop});
  }
  const matches=rows.filter(route=>address===null||
    ((address&route.mask)>>>0)===route.network);
  matches.sort((a,b)=>b.bits-a.bits||a.kind.localeCompare(b.kind));
  const lines=[
    "SOURCE_DOCUMENTATION_ONLY – EJ motorobserverad routingtabell eller paketleverans.",
    "Enhet: "+ownerId+" · "+rows.length+" deklarerade prefix.",
    ...(matches.length?matches.map((r,i)=>{
      const selected=address!==null&&i===0?" [LÄNGSTA PREFIX I KÄLLDOKUMENTET]":"";
      return r.prefix+" · "+r.kind+" · port "+r.via+
        (r.nextHop?" · next-hop "+r.nextHop:" · dokumenterad IPv4 "+r.host)+selected;
    }):["Inga dokumenterade matchande prefix."]),
    "Portstatus, ARP, dynamisk routing, INET:s faktiska forwardingtabell och leverans är EJ verifierade."
  ];
  $("route-result").textContent=lines.join("\n");
}
function runDocumentedTrace(){
  const start=$("trace-source").value,end=$("trace-target").value;
  const trace=documentedGraphPath(state.view,start,end);
  $("trace-result").textContent=trace?
    "Endast deklarerad grafväg: "+trace.nodes.join(" → ")+
    ". INTE motorobserverad routing eller paketleverans.":
    "Ingen deklarerad grafväg. INGET påstående om nätverkstrafik.";
  drawCurrent(trace?.links||[]);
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

function setupRunArchive(){
  // Run records are LOCAL archived history, not evidence that the present
  // document was ever simulated. Only the engine verifier can make that claim.
  const panel=$("probe-panel");
  const section=document.createElement("section");section.id="run-archive";
  section.className="panel-section";
  const title=document.createElement("h4");title.textContent="Lokal INET-körningshistorik";
  const explanation=document.createElement("p");explanation.className="muted tiny";
  explanation.textContent="Alla sparade körningar i detta lokala Sim-labb, "+
    "oberoende av öppet projekt. Status är en arkivuppgift, "+
    "inte ett nytt motorbevis. En råevidensnedladdning innebär ingen automatisk verifiering.";
  const refresh=document.createElement("button");
  refresh.id="run-archive-refresh";refresh.type="button";
  refresh.className="btn btn-outline";refresh.textContent="Visa sparade körningar";
  const list=document.createElement("div");list.id="run-archive-list";
  list.className="trace-result";list.setAttribute("aria-live","polite");
  list.textContent="Klicka för att läsa den lokala körningshistoriken.";
  refresh.addEventListener("click",async()=>{
    refresh.disabled=true;
    list.textContent="Läser Sims lokala körningsarkiv…";
    try{
      const data=await api("/api/runs");
      if(!Array.isArray(data.items)||data.items.length>10000)
        throw Error("Ogiltigt svar från lokalt körningsarkiv.");
      list.replaceChildren();
      if(!data.items.length){
        list.textContent="Det finns ännu inga sparade körningar.";
      }
      for(const entry of data.items){
        if(!entry||typeof entry.id!=="string"||
           !/^[a-f0-9]{32}$/.test(entry.id)||typeof entry.status!=="string")
          throw Error("Ett körningskvitto har ogiltig identitet eller status.");
        const item=document.createElement("div");
        item.className="panel-section";
        const detail=document.createElement("p");detail.className="muted tiny";
        detail.textContent=entry.id+" · "+entry.status+
          " · "+String(entry.createdAt||"tid okänd").slice(0,45)+
          (entry.scenarioId?" · scenario "+String(entry.scenarioId).slice(0,80):"");
        item.append(detail);
        const binding=entry.sourceBinding;
        if(binding&&["LINK_FAULT","ICMP"].includes(binding.kind)&&
           /^[a-f0-9]{64}$/.test(binding.sourceDocumentSha256||"")){
          const source=document.createElement("p");source.className="muted tiny";
          source.textContent="ISOLERAT MOTORPROV · "+binding.kind+
            " · källa "+String(binding.sourceDocumentId).slice(0,100)+
            " rev "+String(binding.sourceRevision)+
            " · SHA-256 "+binding.sourceDocumentSha256+
            (binding.kind==="LINK_FAULT"?" · kabel "+binding.linkId+
              " · bryt "+binding.downAt+
              (binding.restoreAt?" · återanslut "+binding.restoreAt:""):"");
          item.append(source);
        }
        if(entry.error){
          const error=document.createElement("p");error.className="muted tiny";
          error.textContent="Rapporterat fel: "+String(entry.error).slice(0,400);
          item.append(error);
        }
        if(SIM_STATUSES.has(entry.status)){
          const evidence=document.createElement("button");evidence.type="button";
          evidence.className="btn btn-outline";
          evidence.textContent="Hämta råevidens (ej automatisk verifiering)";
          evidence.addEventListener("click",()=>runEvidence.downloadProbeEvidence(entry.id)
            .catch(error=>details("Evidenshämtning avvisad: "+error.message)));
          item.append(evidence);
        }else{
          const active=document.createElement("p");active.className="muted tiny";
          active.textContent="Körningen är ännu inte avslutad. Inga resultat antas.";
          item.append(active);
        }
        list.append(item);
      }
    }catch(error){
      list.textContent="Körningshistorik kunde inte verifieras: "+error.message;
    }finally{refresh.disabled=false;}
  });
  section.append(title,explanation,refresh,list);
  panel.append(section);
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
  setupRunArchive();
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
    if(state.dirty&&state.view?.nodes.length&&
        !window.confirm("Kasta osparade ändringar?"))return;
    projects.invalidatePendingLoads();
    const verified=await validateSource(emptyDocument(),{positions:{},zoom:1});
    setSource(verified,"Nytt Sim-nätverk",{saved:false});
  });
  click("empty-add",addNode);click("add-node",addNode);click("add-zone",addZone);
  click("load-example",()=>window.location.assign("/advanced"));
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
    confirmReplace:()=>!state.view?.nodes.length || !state.dirty ||
      window.confirm("Ersätta nuvarande arbetsyta med granskad källdokumentation? "+
        "Spara först om du vill behålla nuvarande osparade ändringar."),
    notify:details,
    applyCandidate:async (candidate,options={})=>{
      const epoch=state.epoch;
      const viewLayout=options.documentationOnly?
        documentationGridLayout(candidate):{positions:{},zoom:1};
      const verified=await validateSource(candidate,viewLayout);
      if(epoch!==state.epoch)throw Error("Föråldrad importerad kandidat.");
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
    capturePresentation,notice,details,importer,getCanvas:()=>canvas});
  $("import-file").addEventListener("change",async e=>{
    try{await projects.importProject(e.target.files);}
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
  click("probe-send",sendProbe);
  click("probe-replay",runTimeline.replayObservedTimeline);
  click("run-trace",runDocumentedTrace);
  click("run-route-lookup",runSourceRouteLookup);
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
      $("local-api-access-key").value="";await initialize();}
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
  try{
    await api("/api/auth/check",{});
    const verified=await validateSource(emptyDocument(),{positions:{},zoom:1});
    setSource(verified,"Nytt Sim-nätverk",{saved:false});
    await projects.refreshProjectList();
    details("Sim v3 + verklig OMNeT++/INET · YadiLab legacy-arbetsyta. "
      +"UI är delvis inkopplat; saknade motorbindningar markeras uttryckligen.");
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
  mountDocumentationOverview();
  mountProbeCaptureOption();
  mountDocumentationProbe();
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
  if(sessionStorage.getItem(KEY))initialize();
  else $("local-api-auth-dialog").showModal();
}
boot();
