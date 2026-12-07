/* Display only engine-verified OMNeT++ SendHop on exact v3 physical ports.
   No fabricated paths, packet success, ICMP RTT or protocol inference. */
const make=(tag,text,klass)=>{
  const e=document.createElement(tag);if(text!==undefined)e.textContent=text;
  if(klass)e.className=klass;return e;
};
export function attachSimKernelReplay({api,getDocument,getEpoch,highlight}){
  let observations=null,index=-1,generation=0;
  const section=make("section",undefined,"panel-section");
  section.id="verified-kernel-hops";section.hidden=true;
  const title=make("h4","Verkliga OMNeT++-kabelsändningar · kernel SendHop");
  const help=make("p","Varje markerad kabel måste motsvara kernel-gate-ID:n "+
    "och en aktiv ConnectionCreated på exakt två deklarerade v3-portar. "+
    "Kernel-SendHop bevisar INTE paketleverans, ICMP, ARP, DHCP eller RTT. "+
    "180 ms per skärmsteg är uppspelningstid, inte simulerad tid.","muted tiny");
  const summary=make("p",undefined,"muted tiny");
  summary.id="verified-kernel-hops-summary";
  const current=make("pre",undefined,"trace-result");
  current.id="verified-kernel-hop";
  const next=make("button","Nästa verifierade kabelsändning","btn btn-outline");
  next.id="kernel-hop-next";next.type="button";next.disabled=true;
  const play=make("button","Spela upp verkliga kabelsändningar","btn btn-outline");
  play.id="kernel-hop-play";play.type="button";play.disabled=true;
  const stop=make("button","Stoppa och ta bort markering","btn btn-ghost");
  stop.id="kernel-hop-stop";stop.type="button";
  section.append(title,help,summary,current,next,play,stop);
  document.getElementById("probe-panel").append(section);
  function showStep(nextIndex){
    if(!observations?.length||!Number.isInteger(nextIndex)||
       nextIndex<0||nextIndex>=observations.length)return;
    index=nextIndex;
    const h=observations[index];
    current.textContent="VERIFIERAD KÄRNSÄNDNING · "+
      (index+1)+"/"+observations.length+
      "\nSimuleringstid: "+h.simTimeSeconds+" s · event "+h.eventNumber+
      "\nKabel: "+h.relationId+
      "\nPortar: "+h.sourcePortId+" → "+h.targetPortId+
      "\nMeddelande-ID: "+h.messageId+" · klass: "+h.messageClass+
      " · namn: "+h.messageName+
      "\nKernel channelDiscarded: "+h.channelDiscarded+
      "\nRåkälla: .elog rad "+h.eventlogLine+
      (h.receiverModuleArrivalObserved?
        "\nObserverad kernel-mottagarhändelse: E #"+h.receiverEventNumber+
        " vid "+h.receiverTimeSeconds+" s · modul-ID "+h.receiverModuleId+
        " · gate-ID "+h.receiverGateId:
        "\nIngen korrelerad kernel-mottagarhändelse konstaterad")+
      "\nDetta är INTE bevis för IP-/applikationsleverans eller ICMP-RTT.";
    highlight(h.relationId);
  }
  function stopPlayback(){
    generation++;
    play.disabled=!observations?.length;
    highlight(null);
  }
  function reset(){
    generation++;observations=null;index=-1;
    section.hidden=true;summary.textContent="";current.textContent="";
    next.disabled=true;play.disabled=true;highlight(null);
  }
  async function load(runId,status,sourceId,sourceRevision){
    if(!/^[a-f0-9]{32}$/.test(runId))throw Error("Ogiltigt INET-run-ID.");
    const epoch=getEpoch(),source=getDocument(),request=++generation;
    if(!source||source.id!==sourceId||source.revision!==sourceRevision)
      throw Error("Kabelhändelsernas dokumentrevision är inaktuell.");
    const result=await api("/api/runs/"+runId+"/cable-hops");
    if(epoch!==getEpoch()||request!==generation||source!==getDocument())return;
    if(result.runId!==runId||result.status!==status||
       result.sourceDocumentId!==source.id||
       result.sourceRevision!==source.revision||
       result.claim!=="ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY"||
       result.packetDeliveryVerified!==false||result.icmpSuccessVerified!==false||
       result.messageClassIsProtocolProof!==false||
       !/^[a-f0-9]{64}$/.test(result.manifestSha256)||
       !Array.isArray(result.observations)||result.observations.length>400||
       !Number.isInteger(result.matchedHops)||
       result.matchedHops<result.observations.length||
       !Number.isInteger(result.receiverModuleArrivals)||
       result.receiverModuleArrivals<0||
       result.receiverModuleArrivals>result.observations.length||
       result.observations.some(h=>{
         if(!h||typeof h.relationId!=="string"||
            typeof h.simTimeSeconds!=="string"||
            !Number.isInteger(h.eventNumber)||
            !Number.isInteger(h.messageId)||
            typeof h.messageClass!=="string"||
            typeof h.channelDiscarded!=="boolean"||
            typeof h.receiverModuleArrivalObserved!=="boolean"||
            (h.receiverModuleArrivalObserved&&(
              !Number.isInteger(h.receiverEventNumber)||
              !Number.isInteger(h.receiverModuleId)||
              !Number.isInteger(h.receiverGateId)||
              typeof h.receiverTimeSeconds!=="string")))return true;
         const relation=source.relations.find(r=>
           r.id===h.relationId&&r.kind==="network.physical-link");
         return !relation||!(
           (relation.sourceId===h.sourcePortId&&relation.targetId===h.targetPortId)||
           (relation.targetId===h.sourcePortId&&relation.sourceId===h.targetPortId));
       }))
      throw Error("SendHop-händelserna matchar inte verifierade source-port-par.");
    observations=result.observations;index=-1;
    section.hidden=false;
    summary.textContent="Matchande kernel-SendHop: "+result.matchedHops+
      " · Korrelerade mottagarmodulhändelser: "+result.receiverModuleArrivals+
      " · Visas: "+observations.length+
      (result.truncatedForDisplay?" · Skärmvisningen begränsad":"")+
      (result.simulationEndedInLog?" · Kernel SE finns":" · Kernel SE saknas")+
      " · Manifest: "+result.manifestSha256;
    next.disabled=!observations.length;play.disabled=!observations.length;
    if(observations.length)showStep(0);
    else{
      highlight(null);
      current.textContent="Inga SendHop-händelser kunde bindas till "+
        "deklarerade fysiska portar. Ingen kabel animeras.";
    }
  }
  next.addEventListener("click",()=>{
    if(!observations?.length)return;
    stopPlayback();
    showStep((index+1)%observations.length);
  });
  play.addEventListener("click",async()=>{
    if(!observations?.length)return;
    const token=++generation,epoch=getEpoch(),snapshot=observations;
    play.disabled=true;
    try{
      for(let i=0;i<snapshot.length;i++){
        if(token!==generation||epoch!==getEpoch()||observations!==snapshot)return;
        showStep(i);
        await new Promise(resolve=>setTimeout(resolve,180));
      }
    }finally{
      if(token===generation&&epoch===getEpoch())play.disabled=false;
    }
  });
  stop.addEventListener("click",stopPlayback);
  return {load,reset};
}
