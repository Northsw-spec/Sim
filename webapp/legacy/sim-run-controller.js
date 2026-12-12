/* Owns probe submission/polling and the local run archive presentation. */
export function attachSimRunController({$,state,api,clone,details,runEvidence,runTimeline}){
  const SIM_STATUSES=new Set([
    "SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED",
    "SCENARIO_REJECTED","REPAIR_OUTCOME_PASSED","REPAIR_OUTCOME_FAILED","ENGINE_TESTED",
    "ENGINE_ERROR","INVALID_MODEL","TIMEOUT","NOT_OBSERVABLE","CANCELLED",
    "RESOURCE_LIMIT","INTERRUPTED"
  ]);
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
  // A run receipt is valid only for the immutable source document that
  // submitted it. Re-check after every async suspension, not only before it.
  function currentProbe(token){
    return token!==null && token===state.lastRun &&
      token.epoch===state.epoch &&
      token.sourceId===state.document?.id &&
      token.revision===state.document?.revision &&
      token.sourceDocumentSha256===state.sourceDocumentSha256 &&
      token.documentFingerprint===JSON.stringify(state.document);
  }
  async function sendProbe(){
    const epoch=state.epoch;
    const documentFingerprint=JSON.stringify(state.document);
    const originalSourceSha=state.sourceDocumentSha256;
    let token=null;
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
      if(epoch!==state.epoch ||
         JSON.stringify(state.document)!==documentFingerprint ||
         state.sourceDocumentSha256!==originalSourceSha)return;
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
        pcapRequested:request.captureEthernetPcap,
        documentFingerprint};
      token=state.lastRun;
      $("probe-status").textContent="Verklig INET-körning köad: "+run.id;
      for(let n=0;n<150;n++){
        await new Promise(resolve=>setTimeout(resolve,750));
        if(!currentProbe(token))return;
        const record=await api("/api/runs/"+run.id);
        // A delayed response must not write into a newly opened/edited
        // workspace; checking only before await leaves an observable race.
        if(!currentProbe(token))return;
        if(record.id!==run.id)
          throw Error("Körningsstatus tillhör inte den begärda INET-körningen.");
        if(!SIM_STATUSES.has(record.status)){
          $("probe-status").textContent="INET: "+record.status+" · "+run.id;
          continue;
        }
        runEvidence.displayProbeResult(record,run.id);
        return;
      }
      if(currentProbe(token))
        $("probe-status").textContent="Motorkörning fortfarande aktiv. Ingen leverans har antagits.";
    }finally{
      // An old submission must not re-enable a button owned by a newer run.
      if(epoch===state.epoch && (token===null || token===state.lastRun))
        $("probe-send").disabled=!state.view?.nodes.some(n=>n.ports.some(p=>p.ipv4));
    }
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
  return {sendProbe,setupRunArchive};
}
