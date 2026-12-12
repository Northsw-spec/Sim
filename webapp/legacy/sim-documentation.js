import {documentedGraphPath,documentedConnectivityProbe} from "./sim-adapter.js";

/* Owns source-only documentation filters, paths and guided graph inspection.
   This module never sends packets or writes protocol facts. */
export function attachSimDocumentation({$,state,drawCurrent,getCanvas}){
  let documentationWalk=null;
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
      getCanvas().fit();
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
  function resetWorkspace(){
    stopDocumentationWalk({keepMessage:true});
    const play=$("documentation-walk-play");
    if(play){play.disabled=true;play.dataset.routeReady="false";}
    if($("documentation-walk-status"))
      $("documentation-walk-status").textContent="Ingen aktiv illustration. Inga paket skickas.";
    if($("documentation-probe-result"))
      $("documentation-probe-result").textContent="Ingen dokumentationsprobe utförd i detta källnät.";
  }
  function mount(){mountDocumentationOverview();mountDocumentationProbe();}
  return {mount,resetWorkspace,sourceBoundPaths,
    isDocumentationMode:sourceDocumentationMode,applyFilters:applyDocumentationFilters,
    updateOverview:updateDocumentationOverview,updateProbeSources:updateDocumentationProbeSources,
    stopDocumentationWalk,runSourceRouteLookup,runDocumentedTrace};
}
