/* Display only engine-verified OMNeT++ SendHop on exact v3 physical ports.
   No fabricated paths, packet success, ICMP RTT or protocol inference. */
const make=(tag,text,klass)=>{
  const e=document.createElement(tag);if(text!==undefined)e.textContent=text;
  if(klass)e.className=klass;return e;
};

/* Translate ONLY an already verified kernel observation into an SVG path
   direction. Never infer traffic from a graph, reverse an unknown port pair,
   or synthesize missing packets. */
export function kernelFramesFromEvidence(source, renderedLinks, hops){
  if(source?.schemaVersion!==3||!Array.isArray(source.relations)||
     !Array.isArray(renderedLinks)||!Array.isArray(hops)||hops.length>400)
    throw Error("Kernelhopp saknar komplett v3-dokument och ritade kablar.");
  const relations=new Map(source.relations.filter(r=>
    r.kind==="network.physical-link").map(r=>[r.id,r]));
  const links=new Map(renderedLinks.map(link=>[link.id,link]));
  return hops.map(h=>{
    const declared=relations.get(h?.relationId),shown=links.get(h?.relationId);
    if(!declared||!shown||shown.enabled===false)
      throw Error("Observerad överföring saknar synlig fysisk kabel.");
    const canonicalForward=(declared.sourceId===h.sourcePortId&&
      declared.targetId===h.targetPortId);
    const canonicalReverse=(declared.targetId===h.sourcePortId&&
      declared.sourceId===h.targetPortId);
    const shownForward=(shown.a?.port===h.sourcePortId&&
      shown.b?.port===h.targetPortId);
    const shownReverse=(shown.b?.port===h.sourcePortId&&
      shown.a?.port===h.targetPortId);
    if((!canonicalForward&&!canonicalReverse)||
       (!shownForward&&!shownReverse))
      throw Error("Kabelns källa, mål och visade portar matchar inte motorevidensen.");
    return {linkId:h.relationId,reverse:shownReverse,stage:"verifierad kernel SendHop",
      sourcePortId:h.sourcePortId,targetPortId:h.targetPortId,eventNumber:h.eventNumber};
  });
}
export function attachSimKernelReplay({api,getDocument,getEpoch,getSourceSha,getView,
  highlight,highlightPath,playMarker,stopMarker}){
  let observations=null,index=-1,generation=0;
  const section=make("section",undefined,"panel-section");
  section.id="verified-kernel-hops";section.hidden=true;
  const title=make("h4","Verkliga OMNeT++-kabelsändningar · kernel SendHop");
  const help=make("p","Varje markerad kabel måste motsvara kernel-gate-ID:n "+
    "och en aktiv ConnectionCreated på exakt två deklarerade v3-portar. "+
    "Kernel-SendHop bevisar INTE paketleverans, ICMP, ARP, DHCP eller RTT. "+
    "Originalets paketmarkör följer den ritade kabeln i motorns observerade "+
    "riktning. Varje markörsteg tar schematiskt 520 ms: aldrig nätverks-RTT "+
    "eller uppmätt kabellatens.","muted tiny");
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
  const continuity=make("details");
  continuity.hidden=true;
  section.append(title,help,summary,continuity,current,next,play,stop);

  function showContinuity(source){
    continuity.replaceChildren();
    continuity.hidden=!source.facts?.some(f=>f.kind==="network.layer2.cfm-ccm"&&f.kindVersion===1);
    if(continuity.hidden)return;
    const directions=new Map();
    observations.forEach((hop,i)=>{
      if(!/^ContinuityCheck(?:$|[- :])/.test(hop.messageName??""))return;
      const key=JSON.stringify([hop.relationId,hop.sourcePortId,hop.targetPortId]);
      if(!directions.has(key))directions.set(key,[]);
      directions.get(key).push(i);
    });
    continuity.append(make("summary","CFM · sök i visade kabelhändelser"));
    continuity.append(make("p","Urvalet bygger på meddelandenamnet ContinuityCheck i den visade delen av loggen. Det bekräftar inte ramens innehåll eller att länken är felfri."));
    if(!directions.size)continuity.append(make("p","Inga namnträffar i den visade delen."));
    for(const indices of directions.values()){
      const first=observations[indices[0]];
      const arrivals=indices.filter(i=>observations[i].receiverModuleArrivalObserved).length;
      const row=make("p",first.sourcePortId+" → "+first.targetPortId+
        " · "+indices.length+" sändningar · "+arrivals+" matchande mottagarhändelser");
      const jump=make("button","Nästa träff","btn btn-outline");
      jump.type="button";
      jump.addEventListener("click",()=>{
        stopPlayback();
        showStep(indices.find(i=>i>index)??indices[0]);
      });
      row.append(jump);continuity.append(row);
    }
  }
  document.getElementById("probe-panel").append(section);
  function showStep(nextIndex,redraw=true){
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
    if(redraw)highlight(h.relationId);
    else highlightPath(h.relationId);
  }
  function stopPlayback(){
    generation++;
    stopMarker();
    play.disabled=!observations?.length;
    highlight(null);
  }
  function reset(){
    generation++;stopMarker();observations=null;index=-1;
    continuity.replaceChildren();continuity.hidden=true;
    section.hidden=true;summary.textContent="";current.textContent="";
    next.disabled=true;play.disabled=true;highlight(null);
  }
  async function load(runId,status,sourceId,sourceRevision,sourceSha256){
    if(!/^[a-f0-9]{32}$/.test(runId))throw Error("Ogiltigt INET-run-ID.");
    const epoch=getEpoch(),source=getDocument(),request=++generation;
    if(!/^[a-f0-9]{64}$/.test(sourceSha256||"")||
       sourceSha256!==getSourceSha()||
       !source||source.id!==sourceId||source.revision!==sourceRevision)
      throw Error("Kabelbevisets källinnehåll eller dokumentrevision matchar inte.");
    const result=await api("/api/runs/"+runId+"/cable-hops");
    if(epoch!==getEpoch()||request!==generation||source!==getDocument())return;
    if(result.runId!==runId||result.status!==status||
       sourceSha256!==getSourceSha()||
       result.sourceDocumentId!==source.id||
       result.sourceRevision!==source.revision||
       result.sourceDocumentSha256!==sourceSha256||
       result.claim!=="ENGINE_KERNEL_SENDHOP_ON_DECLARED_CABLE_ONLY"||
       result.packetDeliveryVerified!==false||result.icmpSuccessVerified!==false||
       result.messageClassIsProtocolProof!==false||
       !/^[a-f0-9]{64}$/.test(result.manifestSha256)||
       !Array.isArray(result.observations)||result.observations.length>400||
       !Number.isInteger(result.matchedHops)||result.matchedHops<0||
       result.observations.length!==Math.min(400,result.matchedHops)||
       result.truncatedForDisplay!==(result.matchedHops>result.observations.length)||
       result.receiverModuleArrivalsScope!=="displayedObservationsOnly"||
       !Number.isInteger(result.receiverModuleArrivals)||
       result.receiverModuleArrivals<0||
       result.receiverModuleArrivals>result.observations.length||
       result.observations.filter(h=>h?.receiverModuleArrivalObserved===true).length
         !==result.receiverModuleArrivals||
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
    showContinuity(source);
    section.hidden=false;
    summary.textContent="Matchande kernel-SendHop (hela loggen): "+result.matchedHops+
      " · Korrelerade mottagarmodulhändelser bland de "+observations.length+
      " visade: "+result.receiverModuleArrivals+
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
  play.addEventListener("click",()=>{
    if(!observations?.length)return;
    const token=++generation,epoch=getEpoch(),snapshot=observations;
    try{
      const frames=kernelFramesFromEvidence(getDocument(),getView()?.links,snapshot);
      // A render is allowed BEFORE marker construction; never rerender
      // between animation frames or the canvas would discard that marker.
      stopMarker();
      highlight(frames[0].linkId);
      play.disabled=true;
      playMarker(frames,{
        onFrame:(_frame,i)=>{
          if(token!==generation||epoch!==getEpoch()||observations!==snapshot){
            stopMarker();return;
          }
          showStep(i,false);
        },
        onDone:()=>{if(token===generation&&epoch===getEpoch())play.disabled=false;},
        onCancel:()=>{if(token===generation&&epoch===getEpoch())play.disabled=false;}
      });
    }catch(error){
      play.disabled=false;
      current.textContent="Kabelmarkör avvisad: "+error.message;
    }
  });
  stop.addEventListener("click",stopPlayback);
  return {load,reset};
}
