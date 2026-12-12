/* Owns motor-vector observation state and its cancellable screen playback. */
export function attachSimRunTimeline({$,state,api}){
  let playbackGeneration=0;
  let observedTimeline=null,observedIndex=-1,observedSourceFingerprint=null;
  function observedSampleDescription(sample,index,total){
    return "ENGINE VECTOR · "+(index+1)+"/"+total+"\n"+
      "Simuleringstid (från .vec): "+sample.simTimeSeconds+" s\n"+
      "INET-modul: "+sample.engineModule+"\n"+
      "Registrerad signal: "+sample.signal+"\n"+
      "Originalvärde: "+sample.rawValue+"\n"+
      "Eventnummer: "+(sample.eventNumber??"saknas")+" · vektor: "+
      sample.vectorId+" · .vec-rad: "+sample.sourceLine+"\n"+
      "INTE port-till-port-hopp, paketleverans, RTT eller fastställd kabelförbindelse.";
  }
  function showObservedSample(index){
    const timeline=observedTimeline;
    if(!timeline?.observations?.length)return;
    if(!Number.isInteger(index)||index<0||index>=timeline.observations.length)return;
    observedIndex=index;
    const output=$("observed-timeline-current");
    if(output)output.textContent=observedSampleDescription(
      timeline.observations[index],index,timeline.observations.length);
  }
  async function loadObservedTimeline(runId,status){
    if(!/^[a-f0-9]{32}$/.test(runId))throw Error("Ogiltigt INET-körnings-ID.");
    const current=state.lastRun,epoch=state.epoch;
    const fingerprint=JSON.stringify(state.document);
    if(!current||current.id!==runId||
       (current.documentFingerprint&&current.documentFingerprint!==fingerprint))
      throw Error("Körningen är inte längre aktuell.");
    const data=await api("/api/runs/"+runId+"/observations");
    if(current!==state.lastRun||epoch!==state.epoch||
       JSON.stringify(state.document)!==fingerprint)return;
    if(data.runId!==runId||data.status!==status||
       data.claim!=="ENGINE_VECTOR_OBSERVATION_ONLY"||
       data.packetHopObserved!==false||data.portToPortBinding!==false||
       data.packetDeliveryVerifiedByTimeline!==false||
       data.playbackTimeIsSimulationTime!==false||
       !/^[a-f0-9]{64}$/.test(data.manifestSha256)||
       !Array.isArray(data.observations)||data.observations.length>250||
       data.observations.some(x=>typeof x.engineModule!=="string"||
         typeof x.signal!=="string"||typeof x.simTimeSeconds!=="string"||
         typeof x.rawValue!=="string"||!Number.isInteger(x.vectorId)))
      throw Error("Tidslinjen saknar verifierbar källa eller påstår obestyrkt paketväg.");
    observedTimeline=data;observedIndex=-1;observedSourceFingerprint=fingerprint;playbackGeneration++;
    $("probe-replay").textContent="Spela upp INET-vektorsignaler";
    const prior=$("observed-timeline");prior?.remove();
    const section=document.createElement("section");section.id="observed-timeline";
    section.className="panel-section";
    const title=document.createElement("h4");title.textContent=
      "Verifierade INET-vektorsignaler · källbunden observation";
    const disclaimer=document.createElement("p");disclaimer.className="muted tiny";
    disclaimer.textContent="Visar endast registrerade .vec-signalvärden från "+
      "oberoende verifierad körning. Ingen paketanimation över kablar, "+
      "ingen RTT eller garanterad leverans. Uppspelningens 180 ms/steg "+
      "är skärmtid, inte simulerad tid. Källa: "+data.manifestSha256+".";
    const stats=document.createElement("p");stats.className="muted tiny";
    stats.textContent="Matchande råsignaler: "+data.matchingSamples+
      " · Visade: "+data.observations.length+
      (data.truncated?" · OBS: källan är avkortad för skärmvisning":"");
    const pre=document.createElement("pre");pre.id="observed-timeline-current";
    pre.className="trace-result";
    pre.textContent=data.observations.length?
      "Signalernas observationstid kommer från INET. Tryck Spela upp INET-vektorsignaler eller Nästa.":
      "Inga tidssatta paketsignaler finns i denna verifierade vektorkälla.";
    const step=document.createElement("button");step.type="button";
    step.className="btn btn-outline";step.textContent="Nästa observerade signal";
    step.disabled=data.observations.length===0;
    step.addEventListener("click",()=>{
      playbackGeneration++;
      $("probe-replay").disabled=false;
      showObservedSample((observedIndex+1)%data.observations.length);
    });
    const stop=document.createElement("button");stop.type="button";
    stop.className="btn btn-ghost";stop.textContent="Stoppa visuell uppspelning";
    stop.addEventListener("click",()=>{
      playbackGeneration++;
      $("probe-replay").disabled=data.observations.length===0;
    });
    section.append(title,disclaimer,stats,pre,step,stop);
    $("probe-panel").append(section);
    $("probe-replay").disabled=data.observations.length===0;
    if(data.observations.length)showObservedSample(0);
  }
  async function replayObservedTimeline(){
    const timeline=observedTimeline,epoch=state.epoch;
    if(!timeline?.observations?.length)
      throw Error("Ingen verifierad INET-vektortidslinje är tillgänglig.");
    const generation=++playbackGeneration;
    $("probe-replay").disabled=true;
    try{
      for(let i=0;i<timeline.observations.length;i++){
        if(generation!==playbackGeneration||epoch!==state.epoch||
           observedTimeline!==timeline||
           JSON.stringify(state.document)!==observedSourceFingerprint)return;
        showObservedSample(i);
        await new Promise(resolve=>setTimeout(resolve,180));
      }
    }finally{
      if(generation===playbackGeneration&&epoch===state.epoch&&
         JSON.stringify(state.document)===observedSourceFingerprint)
        $("probe-replay").disabled=false;
    }
  }
  function reset(){
    playbackGeneration++;observedTimeline=null;observedIndex=-1;
    observedSourceFingerprint=null;
    $("probe-replay").disabled=true;
    $("probe-replay").textContent="Spela upp igen";
    $("observed-timeline")?.remove();
  }
  return {loadObservedTimeline,replayObservedTimeline,reset};
}
