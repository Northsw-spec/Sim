/* YadiLab legacy UI shell, bound exclusively to Sim v3 + real INET.
   No legacy network/protocol simulator, no fake probe or packet animation. */
import {TopologyCanvas} from "./canvas.js";
import {attachSimRunEvidence} from "./sim-run-evidence.js";
import {attachSimRunController} from "./sim-run-controller.js";
import {attachSimRunTimeline} from "./sim-run-timeline.js";
import {attachSimInspector,boundFactKindsFromCapabilities,
        boundFactSchemasFromCapabilities} from "./sim-inspector.js";
import {attachSimDocumentation} from "./sim-documentation.js";
import {attachSimFaultLab} from "./sim-fault-lab.js";
import {attachSimKernelReplay} from "./sim-kernel-replay.js";
import {attachSimTraining} from "./sim-training.js";
import {setupWorkspacePanels} from "./ui/workspace-panels.js";
import {attachWorkspaceSession} from "./ui/workspace-session.js";
import {attachLayoutController} from "./ui/layout-controller.js";
import {attachWorkspaceActions} from "./ui/workspace-actions.js";
import {attachTopologyActions} from "./ui/topology-actions.js";
import {attachNativeWorkbench} from "./sim-native-workbench.js";
import {addressChoices} from "./sim-adapter.js";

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
let workspaceSession;
let layoutController;
let topologyActions;
let nativeWorkbench;
let initializationPromise=null;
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
function bind(){
  setupWorkspacePanels();
  workspaceSession=attachWorkspaceSession({
    $,state,api,clone,getCanvas:()=>canvas,
    getLayoutController:()=>layoutController,
    getFeatures:()=>({projects,importer,kernelReplay,faultLab,runTimeline,nativeWorkbench,trainingLab}),
    getDocumentation:()=>documentation,getInspector:()=>inspector,
    closeMenu:()=>topologyActions?.closeMenu(),details,notice
  });
  nativeWorkbench=attachNativeWorkbench({$,state,api,clone,
    changeSource:workspaceSession.changeSource,details});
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
      workspaceSession.drawCurrent(relationId?[relationId]:[]);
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
      const verified=await workspaceSession.validateSource(doc,{positions:{},zoom:1});
      if(epoch!==state.epoch||!isCurrent())
        throw Error("Arbetsytan eller katalogvalet ändrades under scenarioladdning.");
      if(verified.document?.schemaVersion!==3)
        throw Error("Scenariokällan kunde inte valideras som v3.");
      workspaceSession.setSource(verified,name,{saved:false},true);
    },
    downloadEvidence:runEvidence.downloadProbeEvidence
  });
  canvas=new TopologyCanvas($("topology"),{
    onSelect:workspaceSession.select,onPort:workspaceSession.selectPort,
    onMove:workspaceSession.move,onEndMove:workspaceSession.endMove,
    onScale:n=>$("scale-label").textContent=n+" %"
  });
  inspector=attachSimInspector({$,state,changeSource:workspaceSession.changeSource,
    select:workspaceSession.select,notice,details,addressChoices});
  documentation=attachSimDocumentation({$,state,drawCurrent:workspaceSession.drawCurrent,
    getCanvas:()=>canvas});
  documentation.mount();
  layoutController=attachLayoutController({$,state,getCanvas:()=>canvas,
    getDocumentation:()=>documentation,drawCurrent:workspaceSession.drawCurrent,
    dirty:workspaceSession.dirty,notice,details,
    renderInspector:workspaceSession.renderInspector,getName:()=>state.name});
  topologyActions=attachTopologyActions({$,state,
    changeSource:workspaceSession.changeSource,select:workspaceSession.select,notice,details});
  const click=(id,func)=>$(id)?.addEventListener("click",e=>{
    Promise.resolve().then(()=>func(e)).catch(err=>details("Åtgärd avvisad: "+err.message));
  });
  const workspaceActions=attachWorkspaceActions({$,state,api,
    emptyDocument:workspaceSession.emptyDocument,
    validateSource:workspaceSession.validateSource,setSource:workspaceSession.setSource,
    capturePresentation:layoutController.capturePresentation,notice,details,
    getCanvas:()=>canvas,waitForAutoLayout:layoutController.waitForAutoLayout,
    drawCurrent:workspaceSession.drawCurrent,
    getInitializationPromise:()=>initializationPromise,
    dirty:workspaceSession.dirty,click
  });
  importer=workspaceActions.importer;
  projects=workspaceActions.projects;
  click("zoom-in",()=>{canvas.zoom(1.18);workspaceSession.dirty();});
  click("zoom-out",()=>{canvas.zoom(1/1.18);workspaceSession.dirty();});
  click("zoom-fit",()=>{canvas.fit();workspaceSession.dirty();});
  click("layout-preview",()=>layoutController.proposeELK());
  click("layout-apply",layoutController.applyELK);
  click("layout-cancel",()=>{
    layoutController.cancelPreview();workspaceSession.drawCurrent();
    notice("ELK-förhandsvisningen avbröts. Nätverket ändrades inte.");
  });
  click("empty-add",topologyActions.addNode);
  click("add-node",topologyActions.addNode);
  click("add-zone",topologyActions.addZone);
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
  click("probe-toggle",()=>{
    const panel=$("probe-panel");panel.hidden=!panel.hidden;
    $("probe-toggle").setAttribute("aria-expanded",String(!panel.hidden));
  });
  $("probe-source").addEventListener("change",()=>{
    const id=$("probe-source").value,port=state.view?.nodes
      .flatMap(n=>n.ports).find(p=>p.id===id);
    $("probe-from-ip").value=port?.ipv4?.split("/")[0]||"";
    $("probe-from-ip-status").textContent=port?.ipv4?
      "Dokumenterad IPv4: "+port.ipv4:"Ingen dokumenterad källadress.";
  });
  click("probe-send",runController.sendProbe);
  click("probe-replay",runTimeline.replayObservedTimeline);
  click("run-trace",documentation.runDocumentedTrace);
  click("run-route-lookup",documentation.runSourceRouteLookup);
  $("topology").addEventListener("contextmenu",topologyActions.showContext);
  document.addEventListener("pointerdown",e=>{
    if(!e.target.closest?.("#canvas-context-menu"))topologyActions.closeMenu();
  });
  document.addEventListener("keydown",e=>{if(e.key==="Escape")topologyActions.closeMenu();});
  window.addEventListener("blur",topologyActions.closeMenu);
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
    if(state.document&&!state.preview)workspaceSession.dirty();
  },{passive:true});
  $("topology").addEventListener("pointerup",e=>{
    if(e.button===1&&state.document)workspaceSession.dirty();
  });
  document.addEventListener("toggle",e=>{
    if(e.target.matches?.(".dropdown-card[data-dropdown-card]")&&
        state.document&&!state.restoringLayout)workspaceSession.dirty();
  },true);
  topologyActions.guardUnsupportedActions();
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
    const verified=await workspaceSession.validateSource(
      workspaceSession.emptyDocument(),{positions:{},zoom:1});
    // Import/Open can finish while the empty workspace validation is still
    // in flight. A late startup reply must not replace the user's newer source.
    if(state.epoch===startingEpoch)
      workspaceSession.setSource(verified,"Nytt Sim-nätverk",{saved:false});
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
