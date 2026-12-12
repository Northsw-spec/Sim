/* Validates and presents evidence returned by real Sim/INET runs. */
export function attachSimRunEvidence({$,state,api,details,loadObservedTimeline,kernelReplay}){
  // Detect same-epoch in-memory source mutations, not only project switches.
  const sourceFingerprint=()=>JSON.stringify(state.document);
  function currentEvidence(token,epoch,fingerprint){
    return token===state.lastRun&&epoch===state.epoch&&
      token.sourceId===state.document?.id&&
      token.revision===state.document?.revision&&
      token.sourceDocumentSha256===state.sourceDocumentSha256&&
      sourceFingerprint()===fingerprint&&
      (!token.documentFingerprint||token.documentFingerprint===fingerprint);
  }
  async function downloadProbeEvidence(runId){
    if(!/^[a-f0-9]{32}$/.test(runId))throw Error("Ogiltigt körnings-ID.");
    const bytes=await api.download("/api/runs/"+runId+"/evidence");
    if(bytes.size===0)throw Error("Tomt evidensarkiv.");
    const href=URL.createObjectURL(bytes);
    const a=document.createElement("a");
    a.href=href;a.download="sim-probe-evidence-"+runId+".tar.gz";
    document.body.append(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(href),1200);
  }

  async function showVerifiedIcmpReplies(runId,status){
    const token=state.lastRun,epoch=state.epoch,fingerprint=sourceFingerprint();
    if(!token||token.id!==runId||token.epoch!==epoch||
       token.sourceId!==state.document?.id||
       token.revision!==state.document?.revision||
       token.sourceDocumentSha256!==state.sourceDocumentSha256)
      throw Error("ICMP-resultatet hör till en annan källrevision.");
    const verified=await api("/api/runs/"+runId+"/icmp-replies");
    if(!currentEvidence(token,epoch,fingerprint))return;
    if(verified.runId!==runId||verified.status!==status||
       verified.sourceDocumentId!==token.sourceId||
       verified.sourceRevision!==token.revision||
       verified.sourceDocumentSha256!==token.sourceDocumentSha256||
       verified.claim!=="REAL_INET_PINGAPP_REPLY_COUNTS_ONLY"||
       verified.packetPathVerified!==false||verified.allPacketsDelivered!==false||
       verified.perRequestReplyMatched!==false||verified.rttVerified!==false||
       verified.ttlApplied!==false||
       !/^[a-f0-9]{64}$/.test(verified.scalarSha256)||
       !/^[a-f0-9]{64}$/.test(verified.manifestSha256)||
       !Number.isSafeInteger(verified.pingRequestsSent)||
       !Number.isSafeInteger(verified.pingRepliesObserved)||
       verified.pingRequestsSent<0||verified.pingRepliesObserved<0||
       verified.pingRepliesObserved>verified.pingRequestsSent||
       verified.somePingRepliesObserved!==(verified.pingRepliesObserved>0)||
       typeof verified.sourceAppModule!=="string"||
       typeof verified.sourceAppModuleSuffix!=="string"||
       !/^SimNetwork_[a-f0-9]{12}\./.test(verified.sourceAppModule)||
       !/^\.[A-Za-z0-9_.]+\.app\[0\]$/.test(verified.sourceAppModuleSuffix)||
       !verified.sourceAppModule.endsWith(verified.sourceAppModuleSuffix)||
       verified.sourceInterfaceId!==token.sourceInterfaceId||
       verified.sourceIPv4!==token.sourceIPv4||
       verified.destinationIPv4!==token.destinationIPv4)
      throw Error("PingApp-räknarna motsäger källrevisionen eller uppger obestyrkt resultat.");
    $("verified-ping-replies")?.remove();
    const panel=document.createElement("pre");panel.id="verified-ping-replies";
    panel.className="trace-result";
    panel.textContent="VERKLIG INET PingApp · verifierad .sca" +
      "\nKälla: "+verified.sourceIPv4+" · port "+verified.sourceInterfaceId+
      "\nMål: "+verified.destinationIPv4+
      "\nVerifierad INET-applikationsmodul: "+verified.sourceAppModule+
      "\nObserverade pingförfrågningar: "+verified.pingRequestsSent+
      "\nObserverade PingApp-ekosvar: "+verified.pingRepliesObserved+
      "\nRåa scalar-rader: "+verified.sourceScalarLines["Pings sent"]+
      ", "+verified.sourceScalarLines["pingRxSeq:count"]+
      "\nSHA-256 (.sca): "+verified.scalarSha256+
      "\nDetta bekräftar bara källvärdens applikationsräknare. "+
      "Det bevisar INTE individuellt parade request/reply-paket, "+
      "hela paketvägen, RTT, tillämpad TTL eller framkomlighet för alla paket.";
    $("probe-status").append(panel);
  }

  async function showVerifiedArpCounters(runId,status){
    const token=state.lastRun,epoch=state.epoch,fingerprint=sourceFingerprint();
    if(!token||token.id!==runId||token.epoch!==epoch||
       token.sourceId!==state.document?.id||
       token.revision!==state.document?.revision||
       token.sourceDocumentSha256!==state.sourceDocumentSha256)
      throw Error("ARP-resultatet hör till en annan källrevision.");
    const verified=await api("/api/runs/"+runId+"/arp-counters");
    if(!currentEvidence(token,epoch,fingerprint))return;
    if(verified.runId!==runId||verified.status!==status||
       verified.sourceDocumentId!==token.sourceId||
       verified.sourceRevision!==token.revision||
       verified.sourceDocumentSha256!==token.sourceDocumentSha256||
       !/^[a-f0-9]{64}$/.test(verified.scalarSha256)||
       !/^[a-f0-9]{64}$/.test(verified.manifestSha256))
      throw Error("ARP-evidensens källa, revision eller råhash matchar inte.");
    const arpKeys=["arpResolutionInitiated:count","arpResolutionCompleted:count",
      "arpResolutionFailed:count","arpRequestSent:count","arpReplySent:count"];
    const validArpEndpoint=endpoint=>{
      if(!endpoint||typeof endpoint.sourceModuleId!=="string"||
         typeof endpoint.engineModule!=="string"||
         !/^SimNetwork_[a-f0-9]{12}\./.test(endpoint.engineModule)||
         !endpoint.engineModule.endsWith(".ipv4.arp"))return false;
      if(endpoint.status==="NOT_OBSERVABLE")
        return endpoint.counters===undefined&&endpoint.sourceScalarLines===undefined;
      return endpoint.status==="OBSERVED"&&endpoint.counters&&
        endpoint.sourceScalarLines&&
        Object.keys(endpoint.counters).length===arpKeys.length&&
        Object.keys(endpoint.sourceScalarLines).length===arpKeys.length&&
        arpKeys.every(key=>Number.isSafeInteger(endpoint.counters[key])&&
          endpoint.counters[key]>=0&&endpoint.counters[key]<=1000000000&&
          Number.isSafeInteger(endpoint.sourceScalarLines[key])&&
          endpoint.sourceScalarLines[key]>=1);
    };
    const expectedSource=state.document?.elements?.find(
      element=>element.id===token.sourceInterfaceId)?.parentId;
    if(verified.claim!=="REAL_INET_ARP_ENDPOINT_COUNTERS_ONLY"||
       verified.arpSessionVerified!==false||verified.requestReplyPaired!==false||
       verified.neighborMappingVerified!==false||
       verified.perInterfaceArpVerified!==false||
       verified.packetPathVerified!==false||
       !validArpEndpoint(verified.source)||
       !validArpEndpoint(verified.destination)||
       !expectedSource||verified.source.sourceModuleId!==expectedSource||
       verified.destination.sourceModuleId===expectedSource||
       verified.source.engineModule.split(".")[0]!==verified.destination.engineModule.split(".")[0])
      throw Error("ARP-räknare saknar komplett, källbunden motorevidens.");
    const arpRow=(label,endpoint)=>endpoint.status==="OBSERVED" ?
      "\n"+label+" ("+endpoint.engineModule+"):\n  "+
        arpKeys.map(key=>key+" = "+endpoint.counters[key]+
          " · rå rad "+endpoint.sourceScalarLines[key]).join("\n  "):
      "\n"+label+": INGA VERIFIERBARA ARP-RÄKNARE (inte noll).";
    $("verified-arp-counters")?.remove();
    const panel=document.createElement("pre");panel.id="verified-arp-counters";
    panel.className="trace-result";
    panel.textContent="VERKLIG INET ipv4.arp · verifierad .sca"+
      "\nKälla: "+token.sourceIPv4+" · mål: "+token.destinationIPv4+
      "\nSHA-256 (.sca): "+verified.scalarSha256+
      arpRow("Källnod",verified.source)+arpRow("Målnod",verified.destination)+
      "\nDessa per-nod-räknare bevisar INTE en ARP-session, MAC/IP-granne, "+
      "individuellt parade request/reply, portfördelning eller en paketresa.";
    $("probe-status").append(panel);
  }

  async function showVerifiedEthernetPcap(runId,status){
    const token=state.lastRun,epoch=state.epoch,fingerprint=sourceFingerprint();
    if(!token?.pcapRequested||token.id!==runId||token.epoch!==epoch||
       token.sourceId!==state.document?.id||
       token.revision!==state.document?.revision||
       token.sourceDocumentSha256!==state.sourceDocumentSha256)
      throw Error("PCAP tillhör inte den uttryckligen valda källrevisionen.");
    const verified=await api("/api/runs/"+runId+"/ethernet-pcap");
    if(!currentEvidence(token,epoch,fingerprint))return;
    if(verified.runId!==runId||verified.status!==status||
       verified.sourceDocumentId!==token.sourceId||
       verified.sourceRevision!==token.revision||
       verified.sourceDocumentSha256!==token.sourceDocumentSha256||
       verified.claim!=="REAL_INET_ETHERNET_ARP_CAPTURE_BYTES_ONLY"||
       verified.requestReplyPaired!==false||verified.packetPathVerified!==false||
       verified.neighborMappingVerified!==false||
       verified.deliveredAtDestinationVerified!==false||
       !/^[a-f0-9]{64}$/.test(verified.manifestSha256)||
       !Array.isArray(verified.captures)||verified.captures.length<1||
       verified.captures.length>8)
      throw Error("PCAP-evidensens källa, omfång eller bevisnivå är ogiltig.");
    const rows=[];
    const frameLines=[];
    for(const entry of verified.captures){
      const capture=entry?.capture,observations=entry?.observations;
      if(entry.claim!=="ENGINE_CAPTURED_ETHERNET_ARP_FRAMES_ONLY"||
         entry.packetPathVerified!==false||entry.requestReplyPaired!==false||
         entry.neighborMappingVerified!==false||
         entry.deliveredAtDestinationVerified!==false||
         !capture||typeof capture.sourceModuleId!=="string"||
         !state.document.elements.some(e=>e.id===capture.sourceModuleId)||
         !Number.isSafeInteger(capture.interfaceIndex)||capture.interfaceIndex<0||
         !/^SimNetwork_[a-f0-9]{12}\./.test(capture.engineInterfaceModule)||
         !capture.engineInterfaceModule.endsWith(".eth["+capture.interfaceIndex+"]")||
         !/^results\/sim-ethernet-[a-f0-9]{20}\.pcap$/.test(capture.relativePath)||
         !/^[a-f0-9]{64}$/.test(entry.rawSha256)||
         !Number.isSafeInteger(entry.packetRecords)||entry.packetRecords<0||
         !Number.isSafeInteger(entry.arpFrames)||entry.arpFrames<0||
         entry.arpFrames>entry.packetRecords||
         !Number.isSafeInteger(entry.truncatedPacketRecords)||
         entry.truncatedPacketRecords<0||
         entry.truncatedPacketRecords>entry.packetRecords||
         typeof entry.truncatedForDisplay!=="boolean"||
         entry.truncatedForDisplay!==(entry.arpFrames>observations?.length)||
         !Array.isArray(observations)||observations.length>500||
         observations.length>entry.arpFrames)
        throw Error("PCAP-port eller ARP-ram saknar verifierbart motorunderlag.");
      const sourcePort=state.document.elements.find(e=>e.id===capture.sourcePortId);
      if(!sourcePort||sourcePort.kind!=="network.interface"||
         sourcePort.parentId!==capture.sourceModuleId||
         sourcePort.properties?.binding?.gate!=="ethg"||
         sourcePort.properties?.binding?.index!==capture.interfaceIndex)
        throw Error("Fångstpunkten är inte knuten till en exakt deklarerad v3-port.");
      rows.push(capture.sourceModuleId+" · "+capture.sourcePortId+
        " · Ethernet["+capture.interfaceIndex+
        "] · "+entry.packetRecords+" ramar · "+entry.arpFrames+" ARP"+
        (entry.truncatedPacketRecords>0?
         " · "+entry.truncatedPacketRecords+
         " ofullständiga PCAP-poster (ingen unikhetsgaranti)":"")+
        (entry.truncatedForDisplay?
         " · ARP-vyn är avkortad (ingen unikhetsgaranti)":"")+
        "\n SHA-256: "+entry.rawSha256);
      for(const frame of observations.slice(0,20)){
        if(!["request","reply"].includes(frame.opcode)||
           typeof frame.senderIPv4!=="string"||typeof frame.targetIPv4!=="string"||
           !/^\d+\.\d{6,9}$/.test(frame.timeSeconds)||
           !/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/.test(frame.senderMac)||
           !/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/.test(frame.targetMac))
          throw Error("ARP-råfält i PCAP är inte validerbara.");
        frameLines.push(frame.timeSeconds+" s · "+capture.sourceModuleId+
          ".eth["+capture.interfaceIndex+"] · ARP "+frame.opcode+
          " · "+frame.senderIPv4+" ("+frame.senderMac+") → "+
          frame.targetIPv4+" ("+frame.targetMac+")");
      }
    }
    const matched=verified.identicalArpFrameBytes;
    if(!matched||!["NO_TWO_PORT_BYTE_COMPARISON",
        "IDENTICAL_ARP_ETHERNET_BYTES_AT_TWO_CAPTURE_POINTS_ONLY"].includes(matched.claim)||
       !Number.isSafeInteger(matched.rawByteMatches)||matched.rawByteMatches<0||
       matched.packetIdentityVerified!==false||matched.packetPathVerified!==false||
       matched.arpSessionVerified!==false||matched.requestReplyPaired!==false||
       !Array.isArray(matched.matches)||matched.rawByteMatches!==matched.matches.length||
       typeof matched.comparisonComplete!=="boolean"||
       (matched.claim==="IDENTICAL_ARP_ETHERNET_BYTES_AT_TWO_CAPTURE_POINTS_ONLY"&&
        (typeof matched.truncatedForDisplay!=="boolean"||
         matched.comparisonComplete===matched.truncatedForDisplay||
         (!matched.comparisonComplete&&matched.rawByteMatches!==0))))
      throw Error("Jämförelsen av ARP-råramar är inte tillförlitligt verifierad.");
    if(matched.declaredDirectCableId!==null&&matched.declaredDirectCableId!==undefined){
      const sourcePorts=verified.captures.map(x=>x.capture.sourcePortId);
      if(sourcePorts.length!==2||
         !state.document.relations.some(r=>r.id===matched.declaredDirectCableId&&
           r.kind==="network.physical-link"&&
           ((r.sourceId===sourcePorts[0]&&r.targetId===sourcePorts[1])||
            (r.sourceId===sourcePorts[1]&&r.targetId===sourcePorts[0]))))
        throw Error("Deklarerad PCAP-kabel stämmer inte med källmodellen.");
    }
    const matchedText=matched.matches.slice(0,20).map(m=>{
      if(!/^[a-f0-9]{64}$/.test(m.frameSha256)||
         !["request","reply"].includes(m.opcode)||
         typeof m.firstInterfaceModule!=="string"||
         typeof m.secondInterfaceModule!=="string")
        throw Error("PCAP-jämförelsen innehåller en ogiltig råram.");
      return m.opcode+" · "+m.frameSha256.slice(0,18)+"… · "+
        m.firstInterfaceModule+" / "+m.secondInterfaceModule;
    });
    const cableBytes=verified.declaredCableArpFrameBytes;
    if(!cableBytes||
       cableBytes.claim!=="IDENTICAL_ARP_CAPTURE_BYTES_ON_DECLARED_CABLES_ONLY"||
       !Number.isSafeInteger(cableBytes.rawByteMatches)||cableBytes.rawByteMatches<0||
       !Number.isSafeInteger(cableBytes.declaredCablesCompared)||
       cableBytes.declaredCablesCompared<0||
       !Number.isSafeInteger(cableBytes.incompleteCables)||
       cableBytes.incompleteCables<0||
       cableBytes.incompleteCables>cableBytes.declaredCablesCompared||
       typeof cableBytes.comparisonComplete!=="boolean"||
       cableBytes.comparisonComplete!==(cableBytes.incompleteCables===0)||
       typeof cableBytes.truncatedForDisplay!=="boolean"||
       (cableBytes.incompleteCables>0&&!cableBytes.truncatedForDisplay)||
       !Array.isArray(cableBytes.observations)||
       cableBytes.observations.length>400||
       cableBytes.observations.length>cableBytes.rawByteMatches||
       cableBytes.packetIdentityVerified!==false||cableBytes.packetPathVerified!==false||
       cableBytes.forwardingVerified!==false||cableBytes.arpSessionVerified!==false||
       cableBytes.cableDeliveryVerified!==false)
      throw Error("Bytejämförelsen på deklarerade kablar är inte verifierbar.");
    const cableLines=cableBytes.observations.slice(0,20).map(item=>{
      if(!/^[a-f0-9]{64}$/.test(item.frameSha256)||
         !state.document.relations.some(relation=>
           relation.id===item.relationId&&relation.kind==="network.physical-link"&&
           ((relation.sourceId===item.sourcePortId&&relation.targetId===item.targetPortId)||
            (relation.sourceId===item.targetPortId&&relation.targetId===item.sourcePortId))))
        throw Error("Den rapporterade PCAP-kabeln saknas i källdokumentet.");
      return item.relationId+" · "+item.opcode+" · "+item.frameSha256.slice(0,18)+"…";
    });
    const cableEcho=verified.declaredCableIcmpEchoBytes;
    if(!cableEcho||
       cableEcho.claim!=="IDENTICAL_CHECKSUM_VALID_ICMP_ECHO_BYTES_ON_DECLARED_CABLES_ONLY"||
       !Number.isSafeInteger(cableEcho.rawFrameByteMatches)||
       cableEcho.rawFrameByteMatches<0||
       !Number.isSafeInteger(cableEcho.declaredCablesCompared)||
       cableEcho.declaredCablesCompared<0||
       !Array.isArray(cableEcho.observations)||
       cableEcho.observations.length>250||
       cableEcho.observations.length>cableEcho.rawFrameByteMatches||
       typeof cableEcho.comparisonComplete!=="boolean"||
       typeof cableEcho.truncatedForDisplay!=="boolean"||
       !Number.isSafeInteger(cableEcho.incompleteCables)||
       cableEcho.incompleteCables<0||
       cableEcho.incompleteCables>cableEcho.declaredCablesCompared||
       cableEcho.comparisonComplete!==(cableEcho.incompleteCables===0)||
       cableEcho.packetIdentityVerified!==false||
       cableEcho.packetPathVerified!==false||
       cableEcho.cableDeliveryVerified!==false||
       cableEcho.icmpRequestReplyPaired!==false||
       cableEcho.rttVerified!==false||
       (!cableEcho.comparisonComplete&&
         cableEcho.truncatedForDisplay!==true))
      throw Error("Checksum-verifierade ICMP-ramars kabelobservation är ogiltig.");
    const cableEchoLines=cableEcho.observations.slice(0,20).map(item=>{
      if(!/^[a-f0-9]{64}$/.test(item.frameSha256)||
         !/^[a-f0-9]{64}$/.test(item.payloadSha256)||
         !["request","reply"].includes(item.opcode)||
         !Number.isSafeInteger(item.identifier)||item.identifier<0||
         item.identifier>65535||
         !Number.isSafeInteger(item.sequence)||item.sequence<0||
         item.sequence>65535||
         !state.document.relations.some(relation=>
           relation.id===item.relationId&&relation.kind==="network.physical-link"&&
           ((relation.sourceId===item.firstPortId&&relation.targetId===item.secondPortId)||
            (relation.sourceId===item.secondPortId&&relation.targetId===item.firstPortId))))
        throw Error("ICMP-ramens två inspelningsportar är inte en deklarerad kabel.");
      return item.relationId+" · "+item.opcode+
        " · id="+item.identifier+" seq="+item.sequence+
        " · "+item.frameSha256.slice(0,18)+"…";
    });
    const sourceArp=verified.sourceArpHeaderCandidates;
    if(!sourceArp||
       sourceArp.claim!=="UNIQUE_ARP_REQUEST_REPLY_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY"||
       !Number.isSafeInteger(sourceArp.uniqueHeaderCandidates)||
       sourceArp.uniqueHeaderCandidates<0||
       !Array.isArray(sourceArp.observations)||
       sourceArp.observations.length!==sourceArp.uniqueHeaderCandidates||
       typeof sourceArp.comparisonComplete!=="boolean"||
       (!sourceArp.comparisonComplete&&sourceArp.uniqueHeaderCandidates!==0)||
       sourceArp.arpSessionVerified!==false||sourceArp.requestReplyPaired!==false||
       sourceArp.neighborMappingVerified!==false||sourceArp.packetPathVerified!==false||
       sourceArp.rttVerified!==false)
      throw Error("ARP-rubrikkandidaterna har otillräcklig eller motstridig motorbindning.");
    const sourceArpLines=sourceArp.observations.slice(0,20).map(item=>{
      if(!/^[a-f0-9]{64}$/.test(item.requestFrameSha256)||
         !/^[a-f0-9]{64}$/.test(item.replyFrameSha256)||
         !/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/.test(item.sourceMac)||
         !/^[a-f0-9]{2}(:[a-f0-9]{2}){5}$/.test(item.targetMac))
        throw Error("ARP-rubrikkandidaten saknar granskbara råfält.");
      return item.sourceIPv4+" ("+item.sourceMac+") → "+
        item.targetIPv4+" ("+item.targetMac+")"+
        " · request "+item.requestTimeSeconds+" / reply "+item.replyTimeSeconds+" s";
    });
    const sourceEcho=verified.sourceIcmpEchoCandidates;
    const sourcePort=state.document.elements.find(e=>e.id===token.sourceInterfaceId);
    if(!sourcePort||sourcePort.parentId!==verified.sourceIcmpModuleId||
       verified.sourceIcmpPortId!==token.sourceInterfaceId||
       !sourceEcho||sourceEcho.claim!=="UNIQUE_ICMP_ECHO_HEADER_CANDIDATES_IN_ONE_PCAP_ONLY"||
       !Number.isSafeInteger(sourceEcho.uniqueHeaderCandidates)||
       sourceEcho.uniqueHeaderCandidates<0||
       !Array.isArray(sourceEcho.observations)||
       sourceEcho.observations.length!==sourceEcho.uniqueHeaderCandidates||
       typeof sourceEcho.comparisonComplete!=="boolean"||
       (!sourceEcho.comparisonComplete&&sourceEcho.uniqueHeaderCandidates!==0)||
       typeof sourceEcho.truncatedForDisplay!=="boolean"||
       sourceEcho.comparisonComplete===sourceEcho.truncatedForDisplay||
       sourceEcho.packetPathVerified!==false||sourceEcho.packetIdentityVerified!==false||
       sourceEcho.rttVerified!==false||sourceEcho.causalRequestReplyVerified!==false)
      throw Error("Källnodens ICMP-headerbevis saknas eller överdriver råevidensen.");
    const echoLines=sourceEcho.observations.slice(0,20).map(item=>{
      if(!Number.isSafeInteger(item.identifier)||item.identifier<0||
         item.identifier>65535||!Number.isSafeInteger(item.sequence)||
         item.sequence<0||item.sequence>65535||
         !/^[a-f0-9]{64}$/.test(item.payloadSha256))
        throw Error("ICMP-headeridentifieringen saknar giltiga råfält.");
      return "id="+item.identifier+" seq="+item.sequence+" · "+
        item.sourceIPv4+" → "+item.destinationIPv4+
        " · request "+item.requestTimeSeconds+" s / reply "+item.replyTimeSeconds+" s";
    });
    $("verified-pcap-evidence")?.remove();
    const panel=document.createElement("pre");
    panel.id="verified-pcap-evidence";panel.className="trace-result";
    panel.textContent="VERKLIG INET Ethernet-PCAP · endast inspelade råramar"+
      "\n"+rows.join("\n")+
      "\n\nTidsstämplade ARP-ramar (högst 20 per port):\n"+
      (frameLines.join("\n")||"Inga inspelade ARP-ramar.")+
      "\n\nIdentiska råbyte vid två inspelningsportar: "+
        (matched.claim==="NO_TWO_PORT_BYTE_COMPARISON"?
         "INTE TILLÄMPLIGT – fler eller färre än två portar":
         matched.comparisonComplete?matched.rawByteMatches:
         "EJ VERIFIERBART – ofullständig ARP-inspelning")+
      (matched.declaredDirectCableId?"\nDeklarerad direktkabel: "+matched.declaredDirectCableId:"")+
      "\n"+matchedText.join("\n")+
      "\n\nDeklarerade kabeländar med identiska kompletta ARP-ramars råbyte: "+
        cableBytes.rawByteMatches+
      "\nJämförda kablar: "+cableBytes.declaredCablesCompared+
      " · ej fullständigt observerbara kablar: "+cableBytes.incompleteCables+
      (cableBytes.comparisonComplete?"": "\nENDAST HELT OBSERVERADE ARP-KABLAR HAR JÄMFÖRTS.")+
      "\n"+cableLines.join("\n")+
      "\n\nARP · unika request/reply-rubrikkandidater på källporten: "+
        (sourceArp.comparisonComplete?sourceArp.uniqueHeaderCandidates:
         "EJ VERIFIERBART – ofullständig PCAP-inspelning")+
      "\n"+sourceArpLines.join("\n")+
      "\nARP-rubrikmatchning bevisar INTE en session, granne eller kausal paketleverans."+
      "\n\nICMP Echo · unika headerkandidater på källporten: "+
        (sourceEcho.comparisonComplete?sourceEcho.uniqueHeaderCandidates:
         "EJ VERIFIERBART – ofullständig ICMP-inspelning")+
      "\n"+echoLines.join("\n")+
      "\n\nICMP Echo · kompletta, checksumverifierade och identiska Ethernetbytes på deklarerade kabeländar: "+
        cableEcho.rawFrameByteMatches+
      "\nJämförda kablar: "+cableEcho.declaredCablesCompared+
      " · ej fullständigt observerbara kablar: "+cableEcho.incompleteCables+
      (cableEcho.comparisonComplete?"": "\nENDAST HELT OBSERVERADE KABLAR HAR JÄMFÖRTS; ej ett påstående om övriga.")+
      "\n"+cableEchoLines.join("\n")+
      "\nICMP-ramarnas bytejämförelse bevisar INTE paketidentitet, leverans, RTT eller en komplett väg."+
      "\nID/sekvens/payload kan matcha på en port, men bevisar inte RTT eller kausal leverans."+
      "\n\nIdentiska råbyte bevisar inte samma fysiska paketinstans eller dess väg."+
      "\nInga påståenden om ihopparade ARP-sessioner, mottagen "+
      "paketleverans eller fullständig genomgående paketresa.";
    $("probe-status").append(panel);
  }

  function displayProbeResult(record,runId){
    const area=$("probe-status");
    area.replaceChildren();
    const status=document.createElement("span");
    status.textContent="INET-status: "+record.status+" · "+runId+
      ". TTL från legacy-formuläret har INTE tillämpats. "+
      "Paketresa animeras först efter verifierade port-till-port-händelser. ";
    area.append(status);
    // A verified runner summary contains genuine scalar records. Render
    // verbatim names/values rather than fabricating a hop path or ping RTT.
    if(record.manifest && ["ENGINE_TESTED","SCENARIO_VERIFIED",
        "CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED"].includes(record.status)){
      const scalars=(record.manifest.scalars||[]).filter(s=>
        /ping|roundtrip|rtt|packetdrop|loss/i.test(s.name)).slice(0,12);
      if(scalars.length){
        const pre=document.createElement("pre");
        pre.textContent=scalars.map(s=>s.module+" · "+s.name+" = "+s.rawValue).join("\n");
        area.append(pre);
      }
      const download=document.createElement("button");
      download.type="button";download.className="btn btn-outline";
      download.textContent="Hämta verifierbar råevidens (tar.gz)";
      download.addEventListener("click",()=>downloadProbeEvidence(runId)
        .catch(error=>details(error.message)));
      area.append(download);
      const observe=document.createElement("button");
      observe.type="button";observe.className="btn btn-outline";
      observe.textContent="Visa motorobserverade .vec-signaler";
      observe.addEventListener("click",()=>loadObservedTimeline(runId,record.status)
        .catch(error=>details("Tidslinjen är inte verifierbar: "+error.message)));
      area.append(observe);
      const ping=document.createElement("button");
      ping.type="button";ping.className="btn btn-outline";
      ping.id="verified-icmp-replies-button";
      ping.textContent="Visa verkligt observerade ICMP-ekosvar";
      ping.addEventListener("click",()=>showVerifiedIcmpReplies(runId,record.status)
        .catch(error=>details("PingApp-räknarna är inte verifierbara: "+error.message)));
      area.append(ping);
      const arpButton=document.createElement("button");
      arpButton.type="button";arpButton.className="btn btn-outline";
      arpButton.id="verified-arp-counters-button";
      arpButton.textContent="Visa verkligt observerade ARP-räknare";
      arpButton.addEventListener("click",()=>showVerifiedArpCounters(runId,record.status)
        .catch(error=>details("ARP-räknarna är inte verifierbara: "+error.message)));
      area.append(arpButton);
      if(record.sourceBinding?.pcapCaptureRequested===true){
        const pcap=document.createElement("button");
        pcap.type="button";pcap.className="btn btn-outline";
        pcap.id="verified-pcap-button";
        pcap.textContent="Visa verkligt inspelade Ethernet-/ARP-ramar (PCAP)";
        pcap.addEventListener("click",()=>showVerifiedEthernetPcap(runId,record.status)
          .catch(error=>details("PCAP-resultatet är inte verifierbart: "+error.message)));
        area.append(pcap);
      }
      const kernel=document.createElement("button");
      kernel.type="button";kernel.className="btn btn-outline";
      kernel.textContent="Visa verkliga kernel-SendHop på kablar";
      kernel.addEventListener("click",()=>kernelReplay.load(
        runId,record.status,state.document.id,state.document.revision,
        state.sourceDocumentSha256
      ).catch(error=>details("Kabelhändelser avvisades: "+error.message)));
      area.append(kernel);
    }
    if(record.error)details("Motorstatus "+record.status+": "+record.error);
  }

  return {downloadProbeEvidence,showVerifiedIcmpReplies,showVerifiedArpCounters,
    showVerifiedEthernetPcap,displayProbeResult};
}
