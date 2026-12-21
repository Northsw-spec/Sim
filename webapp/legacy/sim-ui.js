/* YadiLab browser entry. Feature composition lives in workbench-runtime.js. */
import {createWorkbenchRuntime} from "./ui/workbench-runtime.js";

const $=id=>document.getElementById(id);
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
let initializationPromise=null;
let runtime;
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
async function initialize(){
  const startingEpoch=state.epoch;
  try{
    await api("/api/auth/check",{});
    if(state.boundFactKinds===null){
      const capabilities=await api("/api/capabilities");
      const contract=runtime.getCapabilities(capabilities);
      state.boundFactKinds=contract.factKinds;
      state.factSchemas=contract.factSchemas;
    }
    // Reauthentication must never replace a live workspace with a blank one.
    if(state.document){
      await runtime.getProjects().refreshProjectList();
      return;
    }
    const verified=await runtime.getWorkspaceSession().validateSource(
      runtime.getWorkspaceSession().emptyDocument(),{positions:{},zoom:1});
    // Import/Open can finish while the empty workspace validation is still
    // in flight. A late startup reply must not replace the user's newer source.
    if(state.epoch===startingEpoch)
      runtime.getWorkspaceSession().setSource(verified,"Nytt Sim-nätverk",{saved:false});
    await runtime.getProjects().refreshProjectList();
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
  runtime=createWorkbenchRuntime({
    $,state,api,details,notice,keyStorageName:KEY,
    getInitializationPromise:()=>initializationPromise,
    setInitializationPromise:promise=>{initializationPromise=promise;},
    initializeWorkspace:()=>initialize()
  });
  runtime.bind();
  if(sessionStorage.getItem(KEY))initializationPromise=initialize();
  else $("local-api-auth-dialog").showModal();
}
boot();
