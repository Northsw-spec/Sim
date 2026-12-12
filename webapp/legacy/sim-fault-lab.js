/* Isolated REAL INET timed cable-fault workflow. No legacy protocol engine.
   This user interaction only starts a separately compiled and verified run. */
const LINK_FACTS=new Set(["network.traffic.icmp@2",
  "network.traffic.udp-echo@1","network.traffic.tcp-session@1"]);
const DONE=new Set([
  "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED",
  "SCENARIO_REJECTED","REPAIR_OUTCOME_PASSED","REPAIR_OUTCOME_FAILED",
  "ENGINE_TESTED","ENGINE_ERROR","INVALID_MODEL","TIMEOUT",
  "NOT_OBSERVABLE","CANCELLED","RESOURCE_LIMIT","INTERRUPTED"
]);
function element(tag,text,cls){
  const node=document.createElement(tag);
  if(text!==undefined)node.textContent=text;
  if(cls)node.className=cls;
  return node;
}
export function attachSimFaultLab({api,getDocument,getEpoch,getSourceSha,downloadEvidence,showCableEvidence}){
  let generation=0,localEpoch=0;
  const panel=document.querySelector("#probe-panel");
  const section=element("section",undefined,"panel-section");
  section.id="link-fault-editor";
  const title=element("h4","INET-felprov · tidsstyrt kabelavbrott");
  const note=element("p",
    "Ny ISOLERAD verklig INET-körning via ScenarioManager. "+
    "Det sparade projektet ändras inte. Detta är inte en DHCP-session. "+
    "En köad körning är aldrig bevis för kabelavbrott, paketförlust eller återhämtning.",
    "muted tiny");
  const linkLabel=element("label","Exakt deklarerad fysisk kabel");
  const link=element("select",undefined,"control");link.id="fault-run-link";
  linkLabel.append(link);
  const downLabel=element("label","Koppla ned vid simuleringstid");
  const down=element("input",undefined,"control");down.id="fault-run-down";
  down.type="text";down.value="1s";downLabel.append(down);
  const upLabel=element("label","Återanslut vid (tomt = fortsatt avbrott)");
  const up=element("input",undefined,"control");up.id="fault-run-restore";
  up.type="text";up.placeholder="Exempel: 2s";upLabel.append(up);
  const hint=element("p","Välj en dokumenterad kabel med motorbunden trafik.","muted tiny");
  hint.id="fault-run-hint";
  const start=element("button","Starta isolerat INET-kabelfelprov","btn btn-outline");
  start.type="button";start.id="fault-run-submit";start.disabled=true;
  const status=element("p","Inget INET-kabelprov genomfört.","trace-result");
  status.id="fault-run-status";status.setAttribute("role","status");
  const evidence=element("div");evidence.id="fault-run-evidence";
  section.append(title,note,linkLabel,downLabel,upLabel,hint,start,status,evidence);
  panel.append(section);
  function refresh(){
    const doc=getDocument();
    const previous=link.value;
    link.replaceChildren();
    const empty=element("option","Välj fysisk kabel");empty.value="";link.append(empty);
    for(const relation of doc?.relations||[]){
      if(relation.kind!=="network.physical-link")continue;
      const option=element("option",relation.id+" · "+relation.sourceId+
        " ↔ "+relation.targetId);
      option.value=relation.id;link.append(option);
    }
    if([...link.options].some(o=>o.value===previous))link.value=previous;
    const validTraffic=doc?.facts?.some(f=>LINK_FACTS.has(
      f.kind+"@"+f.kindVersion));
    start.disabled=!validTraffic||link.options.length<2;
    hint.textContent=validTraffic?
      "Originalets motorbundna traffic-fakta behålls. INET avgör själv utfallet. "+
      "Ingen paketförlust eller återhämtning antas i förväg.":
      "Denna topologi saknar motorbunden ICMP/UDP/TCP-trafik. "+
      "Lägg till ett validerat traffic-faktum innan felprovet används.";
  }
  function reset(){
    generation++;
    localEpoch=getEpoch();
    evidence.replaceChildren();
    status.textContent="Arbetsytan har ändrats. Tidigare felprov hör till en annan källa.";
    refresh();
  }
  start.addEventListener("click",async()=>{
    const source=getDocument(),epoch=getEpoch();
    const selected=source?.relations.find(r=>
      r.id===link.value&&r.kind==="network.physical-link");
    if(!source||!selected){
      status.textContent="Välj en befintlig fysisk kabel.";return;
    }
    const request={document:structuredClone(source),linkId:selected.id,
      downAt:down.value.trim(),restoreAt:up.value.trim()||null};
    const token=++generation;
    start.disabled=true;evidence.replaceChildren();
    status.textContent="Validerar kabel och INET-felbindning…";
    try{
      const receipt=await api("/api/probes/link-fault",request);
      if(token!==generation||epoch!==getEpoch())return;
      if(receipt.sourceDocumentId!==source.id||
         receipt.sourceRevision!==source.revision||
         receipt.sourceDocumentSha256!==getSourceSha()||
         receipt.linkId!==selected.id||
         receipt.sourcePortId!==selected.sourceId||
         receipt.targetPortId!==selected.targetId||
         receipt.downAt!==request.downAt||
         receipt.restoreAt!==request.restoreAt||
         receipt.originalNetworkModified!==false||
         receipt.physicalTransitionObserved!==false||
         receipt.packetLossObserved!==false||
         receipt.recoveryVerified!==false||
         receipt.claim!=="REAL_INET_LINK_FAULT_RUN_WITHOUT_PACKET_DELIVERY_PROOF"||
         !/^[a-f0-9]{32}$/.test(receipt.id))
        throw Error("Run-kvittot saknar korrekt källbindning eller hävdar obestyrkt utfall.");
      status.textContent="INET-felprov köat: "+receipt.id+
        " · väntar på riktig motor; ingen paketförlust ännu konstaterad.";
      for(let i=0;i<150;i++){
        await new Promise(resolve=>setTimeout(resolve,750));
        if(token!==generation||epoch!==getEpoch())return;
        const result=await api("/api/runs/"+receipt.id);
        if(!DONE.has(result.status)){
          status.textContent="INET-felprov "+receipt.id+": "+result.status+
            " · inga motorresultat antas.";
          continue;
        }
        status.textContent="INET-felprov "+receipt.id+": "+result.status+
          " · kabelevents, paketförlust och återhämtning är INTE "+
          "automatiskt bevisade. Granska råevidensen.";
        if(result.error)evidence.append(element("p",
          "Runner: "+String(result.error).slice(0,500),"muted tiny"));
        const download=element("button","Hämta kabelprovets råevidens",
          "btn btn-outline");
        download.type="button";
        download.addEventListener("click",()=>downloadEvidence(receipt.id)
          .catch(error=>{status.textContent="Evidenshämtning avvisad: "+error.message;}));
        evidence.append(download);
        if(result.manifest&&["ENGINE_TESTED","SCENARIO_VERIFIED",
            "CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED"].includes(result.status)){
          const cable=element("button","Visa motorbevisade kabelsändningar",
            "btn btn-outline");
          cable.type="button";
          cable.addEventListener("click",()=>showCableEvidence(
            receipt.id,result.status,source.id,source.revision,
            receipt.sourceDocumentSha256
          ).catch(error=>{status.textContent="Kabelbevis avvisat: "+error.message;}));
          evidence.append(cable);
        }
        return;
      }
      status.textContent="INET-körningen är ännu aktiv. Ingen leverans har antagits.";
    }catch(error){
      if(token===generation&&epoch===getEpoch())
        status.textContent="Kabelprov avvisat: "+error.message;
    }finally{
      if(token===generation&&epoch===getEpoch())refresh();
    }
  });
  localEpoch=getEpoch();
  return {refresh,reset};
}
