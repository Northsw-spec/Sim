"use strict";
/* Canonical NetworkDocument v3 editor. No v1/v2 projections are used for editing. */
(() => {
  const $ = id => document.getElementById(id);
  const ROOT_KIND = "network.device";
  const ACCESS_KEY = "sim-local-access-key";
  const statusText = text => { $("status").textContent = text; };
  const clone = value => structuredClone(value);
  const state = {
    document: newGraph(), layout: {positions: {}, zoom: 1}, projectId: null,
    baseRevision: null, name: "Nytt v3-nätverk", epoch: 0,
    busy: false, dirty: true, readiness: null, run: null, schema: {},
    models: [], editing: null, poll: 0
  };

  function newGraph() {
    return {schemaVersion:3, id:"network-"+crypto.randomUUID().replace(/-/g,"").slice(0,20),
      revision:0, elements:[], relations:[], facts:[],
      simulation:{simTimeLimit:"10s",seed:1},
      inetOverrides:{settings:[],status:"NO_OVERRIDES"}};
  }

  async function api(path, body) {
    const headers = {"X-Sim-Access-Key":sessionStorage.getItem(ACCESS_KEY)||""};
    if (body !== undefined) {
      headers["Content-Type"]="application/json";
      headers["X-Sim-CSRF"]=document.body.dataset.csrfToken;
    }
    const response = await fetch(path, {
      method:body===undefined?"GET":"POST", headers, cache:"no-store",
      body:body===undefined?undefined:JSON.stringify(body)
    });
    const data = await response.json().catch(()=>({}));
    if (!response.ok) {
      const error = data.error || {};
      throw Error((error.code ? error.code+": " : "") + (error.message || "HTTP "+response.status));
    }
    return data;
  }


  function dhcpReportLines(result) {
    const lines = [
      "DHCP-PCAP · faktisk paketanalys (inte motorverifiering)",
      "SHA-256: " + result.captureSha256,
      "Paketrader: " + result.capturedFrameRecords +
        " · DHCP: " + result.observedDhcpFrames,
      "Klienter: " + result.clients.length +
        " · observerade leaseposter: " + result.observedLeases.length +
        " · avvikelser: " + result.issues.length,
      ""
    ];
    lines.push("KLIENTER");
    for (const client of result.clients) {
      lines.push(client.clientMac +
        " | DISCOVER " + client.discovers + " | OFFER " + client.offers +
        " | REQUEST " + client.requests + " | ACK " + client.acks +
        " | senaste ACK " + (client.lastAckAddress || "ingen") +
        " | annonserad lease t.o.m. " + (client.lastLeaseExpiresSeconds || "okänd") + "s");
    }
    if (!result.clients.length) lines.push("Inga DHCP-paket i inspelningen.");
    lines.push("", "AVVIKELSER");
    if (!result.issues.length) lines.push("Inga av de kontrollerade avvikelserna observerades.");
    for (const issue of result.issues) {
      lines.push("[" + issue.severity.toUpperCase() + "] " + issue.code +
        " | " + issue.timeSeconds + "s | " + issue.clientMac +
        (issue.address ? " | " + issue.address : "") +
        " | " + issue.description);
    }
    lines.push("", "DHCP-PACKET");
    for (const event of result.events) {
      lines.push(event.timeSeconds + "s " + event.messageType.toUpperCase() +
        " | " + event.clientMac + " | xid " + event.xid +
        (event.requestPhase ? " | " + event.requestPhase : "") +
        (event.yiaddr !== "0.0.0.0" ? " | yiaddr " + event.yiaddr : "") +
        (event.ciaddr !== "0.0.0.0" ? " | ciaddr " + event.ciaddr : "") +
        (event.requestedIPv4 ? " | option50 " + event.requestedIPv4 : "") +
        " | " + event.sourceIPv4 + " → " + event.destinationIPv4);
    }
    return lines.join("\n");
  }

  async function analyzeDhcpFile() {
    const file = $("dhcp-pcap-file").files[0];
    const button = $("dhcp-analyze");
    const report = $("dhcp-report");
    if (!file || file.size < 24 || file.size > 8 * 1024 * 1024) {
      report.textContent = "Välj en giltig PCAP mellan 24 byte och 8 MiB.";
      return;
    }
    const start = $("dhcp-pool-start").value.trim();
    const end = $("dhcp-pool-end").value.trim();
    if (Boolean(start) !== Boolean(end)) {
      report.textContent = "Ange både poolstart och poolslut, eller lämna båda tomma.";
      return;
    }
    button.disabled = true;
    report.textContent = "Läser och analyserar DHCP-paket...";
    try {
      const encoded = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onerror = () => reject(Error("Kunde inte läsa PCAP-filen."));
        reader.onload = () => {
          const value = reader.result;
          if (typeof value !== "string" || !value.includes(";base64,")) {
            reject(Error("PCAP kan inte kodas som base64."));
          } else {
            resolve(value.split(";base64,")[1]);
          }
        };
        reader.readAsDataURL(file);
      });
      const request = {pcapBase64: encoded};
      if (start && end) request.expectedPool = {start, end};
      const response = await api("/api/tools/dhcp-pcap/analyze", request);
      report.textContent = dhcpReportLines(response);
      statusText("DHCP-PCAP analyserad · " + response.observedDhcpFrames +
        " observerade paket · " + response.issues.length + " avvikelser.");
    } catch (error) {
      report.textContent = "DHCP-analys avvisad: " + error.message;
      statusText("DHCP-PCAP kunde inte analyseras.");
    } finally {
      button.disabled = false;
    }
  }

  function ensureUnchanged(epoch) {
    if (state.epoch !== epoch) throw Error("Arbetsytan ändrades under förfrågan; inget skrevs över.");
  }

  function updateReadiness(result) {
    state.readiness = {compilable: result.engineCompilable, blocker: result.engineBlocker};
    $("readiness").textContent = result.engineCompilable
      ? "Källdokumentet är giltigt och den aktuella adapterkedjan kan kompilera. Det är INTE ett verifierat motorresultat."
      : "Giltigt dokument, men motorblockerat: " + (result.engineBlocker?.code || "UNKNOWN") +
        " – " + (result.engineBlocker?.message || "Ingen exekveringsadapter");
    $("run").disabled = !result.engineCompilable || state.busy;
  }

  async function validate(candidate, layout=state.layout) {
    return api("/api/projects/validate", {project:{document:candidate, viewLayout:layout}});
  }

  async function commit(change) {
    if (state.busy) throw Error("En annan operation pågår.");
    const epoch = state.epoch;
    const candidate = clone(state.document);
    const layout = clone(state.layout);
    change(candidate, layout);
    state.busy = true;
    try {
      const verified = await validate(candidate, layout);
      ensureUnchanged(epoch);
      state.document = verified.document;
      state.layout = verified.viewLayout;
      state.epoch++;
      state.dirty = true;
      state.run = null;
      $("run-status").textContent = "Dokumentet har ändrats. Tidigare motorresultat gäller inte denna revision.";
      updateReadiness(verified);
      render();
      statusText("Validerad v3-ändring · osparad");
    } finally {
      state.busy = false;
      $("run").disabled = !state.readiness?.compilable;
    }
  }

  function setDocument(verified, options={}) {
    if (verified.document.schemaVersion !== 3) throw Error("Redigering kräver NetworkDocument v3.");
    state.document = verified.document;
    state.layout = verified.viewLayout;
    state.projectId = options.id || null;
    state.baseRevision = options.revision ?? null;
    state.name = options.name || "Nytt v3-nätverk";
    state.dirty = !options.saved;
    state.run = null;
    state.epoch++;
    updateReadiness(verified);
    $("run-status").textContent = "Ingen motorkörning för aktuell dokumentrevision.";
    render();
  }

  function button(label, fn, title=label) {
    const el = document.createElement("button");
    el.type="button"; el.textContent=label;el.title=title;el.addEventListener("click",fn);
    return el;
  }

  function uniqueId(prefix) {
    const ids = new Set([...state.document.elements,...state.document.relations,...state.document.facts].map(e=>e.id));
    for (let k=1; k<100000; k++) {
      const id=prefix+"-"+k;
      if (!ids.has(id)) return id;
    }
    throw Error("Kunde inte skapa en unik identitet.");
  }

  function recordCard(collection, record) {
    const div=document.createElement("div");div.className="v3-record";
    const text=document.createElement("div"), strong=document.createElement("strong"),small=document.createElement("small");
    strong.textContent=record.id;small.textContent=record.kind +
      (record.kindVersion ? "@"+record.kindVersion : "") +
      (record.ownerId ? " · ägare "+record.ownerId : "");
    text.append(strong,small);
    const actions=document.createElement("span");actions.className="v3-record-actions";
    actions.append(
      button("Redigera",()=>openRaw(collection,record)),
      button("Ta bort",async()=>{
        if (!confirm("Ta bort "+record.id+"? Servern avvisar kvarvarande referenser."))return;
        try { await commit(doc=> { doc[collection]=doc[collection].filter(x=>x.id!==record.id); }); }
        catch(e){statusText(e.message);}
      })
    );
    div.append(text,actions);
    return div;
  }

  // Keep the entire canonical source in memory. Rendering only a bounded
  // batch of cards changes neither the document nor its engine capabilities.
  // Stable JSON fingerprints detect *in-place* changes as well as replaced
  // source objects, so the optimization cannot hide an edited record.
  const RECORD_PAGE_SIZE=160;
  const visibleRecords={elements:RECORD_PAGE_SIZE,relations:RECORD_PAGE_SIZE,facts:RECORD_PAGE_SIZE};
  const renderCache={lists:new Map(),graph:null,documentId:null};

  function render() {
    const d=state.document;
    $("project-title").textContent=state.name+(state.dirty?" · osparad":"");
    $("project-name").value=state.name;
    $("time-limit").value=d.simulation.simTimeLimit;
    $("seed").value=String(d.simulation.seed);
    const native=d.simulation.nativeRoot;
    $("native-root-status").textContent=native
      ? "Native OMNeT++/INET-rot: "+native.nedType+
        " · källbundet konfigurerade undermoduler: "+Object.keys(native.moduleParameters||{}).length+
        " · native beteende verifieras separat."
      : "Genererad NED-nätverksrot för v3-grafen.";
    for(const id of ["new-device","new-element","new-link","new-relation",
                     "new-fact","edit-overrides","arrange"]){
      $(id).disabled=Boolean(native);
    }
    if(renderCache.documentId!==d.id){
      for(const key of Object.keys(visibleRecords))visibleRecords[key]=RECORD_PAGE_SIZE;
      renderCache.lists.clear();
      renderCache.graph=null;
      renderCache.documentId=d.id;
    }
    for(const [key,output] of [["elements","elements-list"],["relations","relations-list"],["facts","facts-list"]]) {
      const records=d[key],fingerprint=JSON.stringify(records);
      const visible=Math.min(records.length,visibleRecords[key]);
      const stamp=fingerprint+"|"+visible;
      if(renderCache.lists.get(key)===stamp)continue;
      const target=$(output),fragment=document.createDocumentFragment();
      for(let index=0;index<visible;index++)fragment.append(recordCard(key,records[index]));
      if(records.length>visible){
        const more=button("Visa "+Math.min(RECORD_PAGE_SIZE,records.length-visible)+
          " fler av "+records.length,()=>{
            visibleRecords[key]+=RECORD_PAGE_SIZE;
            render();
        });
        more.className="v3-show-more";
        more.setAttribute("aria-label","Visa fler "+key+" i källdokumentet");
        fragment.append(more);
      }
      target.replaceChildren(fragment);
      if(!records.length)target.textContent="Inga "+(key==="facts"?"fakta":"objekt")+" ännu.";
      renderCache.lists.set(key,stamp);
    }
    const graphSignature=JSON.stringify([
      d.elements,d.relations,d.facts,d.simulation.nativeRoot||null,
      state.layout?.positions,state.layout?.zoom
    ]);
    if(renderCache.graph!==graphSignature){
      draw(d);
      renderCache.graph=graphSignature;
    }
  }

  function draw(d) {
    // All coordinates are view-only. Draw from source objects; never infer
    // missing links, interfaces, addresses or executable capabilities.
    const svg=$("graph"), ns="http://www.w3.org/2000/svg";
    // Construct a detached scene; commit one DOM update after all nodes,
    // physical relations and explicit ports have been composed.
    const scene=document.createDocumentFragment();
    const make=(tag,attrs={},value)=>{const el=document.createElementNS(ns,tag);
      for(const [key,item] of Object.entries(attrs))el.setAttribute(key,String(item));
      if(value!==undefined)el.textContent=String(value);return el;};
    const shorten=(s,n)=>String(s).length>n?String(s).slice(0,n-1)+"…":String(s);
    const kindOrder=["network.group","network.device","network.module"];
    const byId=new Map(d.elements.map(e=>[e.id,e]));
    const drawable=d.elements.filter(e=>kindOrder.includes(e.kind))
      .slice().sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
    const drawableById=new Map(drawable.map(e=>[e.id,e]));
    const children=new Map();
    for(const entry of drawable){
      const parent=drawableById.get(entry.parentId);
      const owner=parent?.kind==="network.group"?parent.id:null;
      if(!children.has(owner))children.set(owner,[]);
      children.get(owner).push(entry);
    }
    const groupGates=new Map(),nodePorts=new Map();
    for(const item of d.elements){
      if(item.kind!=="network.gate" && item.kind!=="network.interface")continue;
      if(!nodePorts.has(item.parentId))nodePorts.set(item.parentId,[]);
      nodePorts.get(item.parentId).push(item);
      if(item.kind==="network.gate" && drawableById.get(item.parentId)?.kind==="network.group"){
        if(!groupGates.has(item.parentId))groupGates.set(item.parentId,[]);
        groupGates.get(item.parentId).push(item);
      }
    }
    const portBinding=port=>{
      const binding=port.properties?.binding||{};
      const suffix=Number.isInteger(binding.index)?"["+binding.index+"]":"";
      const direction=port.properties?.direction?" "+port.properties.direction:"";
      const medium=port.properties?.mediaKind||binding.mediaKind;
      return port.id+" ("+(binding.gate||"obunden")+suffix+direction+
        (medium?" · "+medium:"")+")";
    };
    const ipFacts=new Map();
    for(const fact of d.facts){
      if(fact.kind!=="network.ipv4.address")continue;
      if(!ipFacts.has(fact.ownerId))ipFacts.set(fact.ownerId,[]);
      ipFacts.get(fact.ownerId).push(fact.data.address+"/"+fact.data.prefixLength);
    }
    const sizes=new Map(), boxes=new Map();
    const cardW=204,cardH=98,groupPad=24,groupHeader=63,gap=18;
    const measure=e=>{
      if(sizes.has(e.id))return sizes.get(e.id);
      if(e.kind!=="network.group"){
        const size={w:cardW,h:cardH};sizes.set(e.id,size);return size;
      }
      const members=children.get(e.id)||[];
      const measured=members.map(measure);
      const size={
        w:Math.max(260, ...measured.map(x=>x.w+2*groupPad)),
        h:Math.max(120,groupHeader+groupPad+measured.reduce((n,x)=>n+x.h,0)+
          Math.max(0,members.length-1)*gap)
      };
      sizes.set(e.id,size);return size;
    };
    const place=(e,x,y)=>{
      const size=measure(e);
      boxes.set(e.id,{x,y,w:size.w,h:size.h,kind:e.kind});
      if(e.kind==="network.group"){
        let childY=y+groupHeader;
        for(const child of children.get(e.id)||[]){
          place(child,x+groupPad,childY);
          childY+=measure(child).h+gap;
        }
      }
    };
    const flat=drawable.every(e=>e.kind==="network.device"&&!e.parentId);
    let extentX=980,extentY=560;
    if(flat){
      for(const [i,e] of drawable.entries()){
        const candidate=state.layout.positions?.[e.id];
        const safe=candidate&&Number.isFinite(candidate.x)&&Number.isFinite(candidate.y);
        const x=safe?candidate.x:140+(i%4)*230;
        const y=safe?candidate.y:130+Math.floor(i/4)*150;
        boxes.set(e.id,{x:x-cardW/2,y:y-cardH/2,w:cardW,h:cardH,kind:e.kind});
        extentX=Math.max(extentX,x+150);
        extentY=Math.max(extentY,y+100);
      }
    }else{
      let x=38,y=38,rowHeight=0;
      for(const entry of children.get(null)||[]){
        const size=measure(entry);
        if(x>38&&x+size.w>1080){x=38;y+=rowHeight+32;rowHeight=0;}
        place(entry,x,y);
        extentX=Math.max(extentX,x+size.w+36);
        rowHeight=Math.max(rowHeight,size.h);
        x+=size.w+32;
      }
      extentY=Math.max(extentY,y+rowHeight+38);
    }
    svg.setAttribute("viewBox","0 0 "+Math.ceil(extentX)+" "+Math.ceil(extentY));
    const defs=make("defs"),marker=make("marker",{
      id:"v3-direction-arrow",viewBox:"0 0 10 10",refX:9,refY:5,
      markerWidth:7,markerHeight:7,orient:"auto-start-reverse"
    });
    marker.append(make("path",{d:"M0 0 L10 5 L0 10 Z",fill:"#efb86a"}));
    defs.append(marker);scene.append(defs);

    const groups=drawable.filter(e=>e.kind==="network.group");
    const depth=e=>{
      let n=0,cur=e,seen=new Set();
      while(cur?.parentId&&drawableById.get(cur.parentId)?.kind==="network.group"&&!seen.has(cur.parentId)){
        seen.add(cur.parentId);n++;cur=drawableById.get(cur.parentId);
      }
      return n;
    };
    groups.sort((a,b)=>depth(a)-depth(b));
    for(const group of groups){
      const p=boxes.get(group.id),g=make("g",{
        "data-node-id":group.id,"data-node-kind":group.kind,
        role:"group","aria-label":group.id+" · nätverksgrupp"
      });
      g.append(make("rect",{
        x:p.x,y:p.y,width:p.w,height:p.h,rx:11,
        fill:"#192b3d",stroke:"#6888a9","stroke-width":2
      }));
      g.append(make("text",{x:p.x+15,y:p.y+23,fill:"#f1f5fa","font-size":15},shorten(group.id,46)));
      g.append(make("text",{x:p.x+15,y:p.y+40,fill:"#b4cade","font-size":11},
        "network.group · "+(children.get(group.id)||[]).length+" resurser"));
      const portList=groupGates.get(group.id)||[];
      if(portList.length){
        g.append(make("text",{x:p.x+15,y:p.y+54,fill:"#eed0a6","font-size":10},
          shorten(portList.map(portBinding).join(" · "),Math.max(22,Math.floor(p.w/7.5)))));
      }
      g.append(make("title",{},"Grupp "+group.id+"\n"+
        portList.map(portBinding).join("\n")));
      scene.append(g);
    }

    // Every authored interface/gate receives a real, addressable SVG
    // marker. Relation lines connect these exact source port identities,
    // not merely inferred module-to-module visual links.
    const portPositions=new Map();
    for(const [ownerId,ports] of nodePorts){
      const owner=boxes.get(ownerId);
      if(!owner)continue;
      for(const [index,port] of ports.slice().sort(
        (a,b)=>a.id<b.id?-1:a.id>b.id?1:0).entries()){
        const slot=index%10,row=Math.floor(index/10);
        portPositions.set(port.id,{
          x:owner.x+24+slot*16,
          y:owner.y+(owner.kind==="network.group"?owner.h<125?owner.h-19:groupHeader-2:owner.h-9)+row*8
        });
      }
    }
    const positionForPort=id=>{
      let element=byId.get(id),hops=0;
      while(element&&hops++<=d.elements.length){
        const p=boxes.get(element.id);
        if(p)return {id:element.id,box:p,port:byId.get(id)};
        element=byId.get(element.parentId);
      }
      return null;
    };
    let hiddenRelations=0;
    for(const link of d.relations.slice().sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0)){
      const left=positionForPort(link.sourceId),right=positionForPort(link.targetId);
      if(!left||!right){hiddenRelations++;continue;}
      const a=left.box,b=right.box;
      const centerA={x:a.x+a.w/2,y:a.y+(a.kind==="network.group"?34:a.h/2)};
      const centerB={x:b.x+b.w/2,y:b.y+(b.kind==="network.group"?34:b.h/2)};
      const lineStart=portPositions.get(link.sourceId)||{
        x:centerA.x+(centerB.x>centerA.x?Math.min(a.w/2,80):-Math.min(a.w/2,80)),
        y:centerA.y
      };
      const lineEnd=portPositions.get(link.targetId)||{
        x:centerB.x+(centerA.x>centerB.x?Math.min(b.w/2,80):-Math.min(b.w/2,80)),
        y:centerB.y
      };
      const physical=link.kind==="network.physical-link";
      const directed=link.kind==="network.directed-connection";
      const g=make("g",{
        "data-relation-id":link.id,"data-relation-kind":link.kind,
        role:"group","aria-label":link.id+" · "+link.kind
      });
      const paint=physical?"#48b1d1":directed?"#efb86a":"#a8b5c6";
      const attrs={stroke:paint,"stroke-width":physical?3:2,fill:"none"};
      if(directed){attrs["stroke-dasharray"]="7 4";attrs["marker-end"]="url(#v3-direction-arrow)";}
      if(centerA.x===centerB.x&&centerA.y===centerB.y){
        g.append(make("path",{d:"M"+lineStart.x+" "+lineStart.y+
          " c45 -80 105 80 0 25",...attrs}));
      }else{
        g.append(make("line",{x1:lineStart.x,y1:lineStart.y,
          x2:lineEnd.x,y2:lineEnd.y,...attrs}));
      }
      g.append(make("title",{},link.kind+" "+link.id+"\n"+
        portBinding(byId.get(link.sourceId)||{id:link.sourceId})+"\n→ "+
        portBinding(byId.get(link.targetId)||{id:link.targetId})+
        "\nscopeGroupId: "+(link.properties?.scopeGroupId??"root")));
      const cx=(lineStart.x+lineEnd.x)/2,cy=(lineStart.y+lineEnd.y)/2;
      g.append(make("text",{
        x:cx,y:cy-9,fill:physical?"#dcebf8":"#f5c990",
        "font-size":11,"text-anchor":"middle"
      },shorten(link.id,36)));
      scene.append(g);
    }

    for(const node of drawable.filter(e=>e.kind!=="network.group")){
      const p=boxes.get(node.id),g=make("g",{
        "data-node-id":node.id,"data-node-kind":node.kind,
        role:"group","aria-label":node.id+" · "+node.kind
      });
      const isDevice=node.kind==="network.device";
      g.append(make("rect",{
        x:p.x,y:p.y,width:p.w,height:p.h,rx:9,
        fill:isDevice?"#264866":"#423758",
        stroke:isDevice?"#7eabc9":"#baa3d7","stroke-width":2
      }));
      const ports=(nodePorts.get(node.id)||[]).slice().sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      const addresses=ports.flatMap(port=>ipFacts.get(port.id)||[]);
      const ned=(node.properties?.binding?.nedType||"utan explicit NED-typ").split(".").at(-1);
      g.append(make("text",{
        x:p.x+p.w/2,y:p.y+22,fill:"#fff","font-size":15,"text-anchor":"middle"
      },shorten(node.id,23)));
      g.append(make("text",{
        x:p.x+p.w/2,y:p.y+43,fill:"#c2dcec","font-size":11,"text-anchor":"middle"
      },shorten(ned,27)));
      g.append(make("text",{
        x:p.x+p.w/2,y:p.y+63,fill:"#eac9a5","font-size":10,"text-anchor":"middle"
      },shorten(ports.map(port=>port.properties?.binding?.gate+
        (Number.isInteger(port.properties?.binding?.index)?
          "["+port.properties.binding.index+"]":"")).join(", ")||"inga portar",31)));
      g.append(make("text",{
        x:p.x+p.w/2,y:p.y+81,fill:"#d0dce8","font-size":10,"text-anchor":"middle"
      },shorten(addresses.join(", "),31)));
      g.append(make("title",{},node.kind+" "+node.id+"\n"+ned+
        "\n"+ports.map(portBinding).join("\n")+
        (addresses.length?"\nIPv4: "+addresses.join(", "):"")));
      scene.append(g);
    }
    for(const [portId,position] of portPositions){
      const port=byId.get(portId);
      const gate=port?.properties?.direction;
      const marker=make("circle",{
        cx:position.x,cy:position.y,r:5,
        fill:gate==="input"?"#f1bd76":gate==="output"?"#a8e0ad":"#7fd0e8",
        stroke:"#172433","stroke-width":1.5,
        "data-port-id":portId,"data-port-kind":port.kind
      });
      marker.append(make("title",{},portBinding(port)+"\n"+
        (ipFacts.get(portId)||[]).join(", ")));
      scene.append(marker);
    }
    if(!drawable.length)scene.append(make("text",{
      x:490,y:280,fill:"#b7c8db","font-size":19,"text-anchor":"middle"
    },d.simulation.nativeRoot
      ? "Native INET root: "+shorten(d.simulation.nativeRoot.nedType,65)
      : "Lägg till eller importera en nätverksresurs"));
    const coveredKinds=new Set([...kindOrder,"network.interface","network.gate"]);
    const others=d.elements.filter(e=>!coveredKinds.has(e.kind));
    $("graph-coverage").textContent=
      "Källgraf: "+groups.length+" grupper · "+
      drawable.filter(e=>e.kind==="network.device").length+" enheter · "+
      drawable.filter(e=>e.kind==="network.module").length+" moduler · "+
      d.elements.filter(e=>e.kind==="network.interface"||e.kind==="network.gate").length+" portar · "+
      (d.relations.length-hiddenRelations)+"/"+d.relations.length+" relationer ritade"+
      (others.length?" · "+others.length+" andra resurser visas endast i listan":"")+
      (hiddenRelations?" · "+hiddenRelations+" relationer saknar synlig ägare":"")+
      (d.simulation.nativeRoot
        ? ". Native root: "+d.simulation.nativeRoot.nedType+
          ". Den interna NED-topologin ägs av INET; ingen intern nod eller länk har ritats upp utifrån antaganden."
        : ". Ritat från källdokumentet; motorresultat visas separat.");
    svg.replaceChildren(scene);
  }

  function createField(container, label, name, value, type="text", opts=null) {
    const block=document.createElement("div"),heading=document.createElement("label");
    heading.htmlFor="field-"+name;heading.textContent=label;
    let control;
    if(type==="textarea"){
      control=document.createElement("textarea");
      control.value=typeof value==="string"?value:JSON.stringify(value,null,2);
    }else if(type==="select"){
      control=document.createElement("select");
      for(const [val,title] of opts||[]){const option=document.createElement("option");option.value=val;
        option.textContent=title;control.append(option);}
      control.value=value??"";
    }else {
      control=document.createElement("input");control.type=type;
      control.value=value??"";
    }
    control.id="field-"+name;control.dataset.field=name;block.append(heading,control);
    container.append(block);return control;
  }
  function jsonField(name){
    try {return JSON.parse($("field-"+name).value);}
    catch(e){throw Error("Fältet "+name+" måste innehålla giltig JSON: "+e.message);}
  }

  function showForm(title,build,apply){
    const dialog=$("editor-dialog");
    $("editor-title").textContent=title;
    $("editor-error").textContent="";
    $("editor-fields").replaceChildren();
    build($("editor-fields"));
    $("record-form").onsubmit=async event=>{
      event.preventDefault();
      if(state.busy)return;
      $("confirm-edit").disabled=true;
      try{await apply();dialog.close();}catch(e){$("editor-error").textContent=e.message;}
      finally{$("confirm-edit").disabled=false;}
    };
    dialog.showModal();
  }

  function openRaw(collection,existing=null) {
    const defaultRecord=collection==="elements"?
      {id:uniqueId("resource"),kind:"network.logical-interface",properties:{}}:
      collection==="relations"?
      {id:uniqueId("relation"),kind:"network.logical-relation",sourceId:"",targetId:"",properties:{}}:
      {id:uniqueId("fact"),kind:"network.ipv4.address",kindVersion:1,
        ownerId:"",data:{address:"192.0.2.1",prefixLength:24},references:[]};
    showForm((existing?"Redigera ":"Skapa ")+collection, container=>{
      createField(container,"Kanoniskt v3-objekt (JSON)","record",existing||defaultRecord,"textarea");
      const note=document.createElement("p");note.className="v3-note";
      note.textContent="Redigera endast v3-fälten. Okända protokollfakta kan sparas men inte köras. En befintlig identitet får inte ändras av misstag.";
      container.append(note);
    }, async()=>{
      const record=jsonField("record");
      if(!record || typeof record!=="object" || Array.isArray(record))
        throw Error("v3-objektet måste vara ett JSON-objekt.");
      if(existing && record.id!==existing.id)throw Error("Objektets identitet får inte bytas vid redigering.");
      await commit(d=>{
        const array=d[collection],index=existing?array.findIndex(x=>x.id===existing.id):-1;
        if(existing && index<0)throw Error("Objektet finns inte längre.");
        if(existing)array[index]=record;else array.push(record);
      });
    });
  }

  function openDevice() {
    const modelOptions=[
      ["inet.node.inet.StandardHost","StandardHost"],
      ["inet.node.inet.Router","Router"],
      ["inet.node.ethernet.EthernetSwitch","EthernetSwitch"],
      ["inet.node.ospfv2.OspfRouter","OspfRouter"],
      ["inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator","Ipv4NetworkConfigurator"],
      ["inet.linklayer.configurator.common.L2NetworkConfigurator","L2NetworkConfigurator"]
    ];
    showForm("Ny fysisk v3-enhet med explicita portar",container=>{
      createField(container,"Stabilt enhets-ID","id",uniqueId("device"));
      createField(container,"Versionbunden NED-modell","type",modelOptions[0][0],"select",modelOptions);
      createField(container,"Gate-storlekar (JSON-objekt, t.ex. ethg:2)","gates",{"ethg":1},"textarea");
      createField(container,"NED-parametrar (JSON-objekt)","params",{},"textarea");
      $("field-type").addEventListener("change",()=>{
        if($("field-type").value.includes("Configurator")) $("field-gates").value="{}";
      });
    },async()=>{
      const id=$("field-id").value.trim(),type=$("field-type").value;
      const gates=jsonField("gates"),params=jsonField("params");
      if(!gates||typeof gates!=="object"||Array.isArray(gates)||!params||
         typeof params!=="object"||Array.isArray(params))throw Error("Gates och parametrar måste vara JSON-objekt.");
      await commit(d=>{
        const occupied=new Set([...d.elements,...d.relations,...d.facts].map(x=>x.id));
        if(occupied.has(id))throw Error("Dubblett-ID");
        const items=[{id,kind:ROOT_KIND,properties:{
          binding:{engine:"inet",nedType:type,gateSizes:gates,parameters:params}
        }}];
        for(const [gate,count] of Object.entries(gates)){
          if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(gate)||
             !Number.isInteger(count)||count<1||count>8192)throw Error("Ogiltigt gate-värde.");
          for(let index=0;index<count;index++){
            const proposed=("port-"+id+"-"+gate+"-"+index).slice(0,128);
            let port=proposed,n=1;
            while(occupied.has(port)||items.some(x=>x.id===port)){port=("port-"+id).slice(0,96)+"-"+n++; }
            items.push({id:port,kind:"network.interface",parentId:id,properties:{
              mediaKind:gate==="ethg"?"network.ethernet":"network.other",
              adminState:"up",binding:{gate,index}
            }});
          }
        }
        d.elements.push(...items);
      });
    });
  }

  function openLink() {
    const ports=state.document.elements.filter(e=>e.kind==="network.interface"&&e.properties?.binding);
    const occupied=new Set(state.document.relations.filter(r=>r.kind==="network.physical-link")
      .flatMap(r=>[r.sourceId,r.targetId]));
    const options=ports.filter(p=>!occupied.has(p.id)).map(p=>[
      p.id,p.parentId+"."+p.properties.binding.gate+"["+p.properties.binding.index+"] ("+p.id+")"
    ]);
    if(options.length<2){statusText("Två lediga fysiska portar krävs.");return;}
    showForm("Ny explicit fysisk länk",container=>{
      createField(container,"Länk-ID","id",uniqueId("link"));
      createField(container,"Källport","source",options[0][0],"select",options);
      createField(container,"Målport","target",options[1][0],"select",options);
      createField(container,"NED-kanal (tomt = direkt koppling)","channel",
        "inet.node.ethernet.Eth100M");
    },async()=>{
      const id=$("field-id").value.trim(),sourceId=$("field-source").value;
      const targetId=$("field-target").value,channel=$("field-channel").value.trim();
      await commit(d=>{
        const properties=channel?{channelType:channel,channelParameters:{}}:{};
        d.relations.push({id,kind:"network.physical-link",sourceId,targetId,properties});
      });
    });
  }

  function openFact() {
    const entries=Object.keys(state.schema);
    const choices=entries.map(value=>[value,value]);
    choices.push(["other","Annat okänt versionsbundet faktum"]);
    const owners=[["","Ingen ägare"],...[...state.document.elements,...state.document.relations,
      ...state.document.facts].map(e=>[e.id,e.id+" ("+e.kind+")"])];
    showForm("Nytt versionerat v3-protokollfaktum",container=>{
      const kindSelect=createField(container,"Faktatyp (kind@version)","kind",entries[0]||"other","select",choices);
      createField(container,"Faktum-ID","id",uniqueId("fact"));
      createField(container,"Ägar-ID","owner","", "select",owners);
      createField(container,"Data (JSON, deklarativa fält i faktaschemat)","data",{},"textarea");
      createField(container,"Referenser (JSON-lista med role/targetId)","references",[],"textarea");
      const note=document.createElement("p");note.className="v3-note";note.id="kind-note";
      container.append(note);
      const renderNote=()=>{
        const s=state.schema[kindSelect.value]||{};
        note.textContent="Obligatoriska fält: "+JSON.stringify(s.required||[])+
          " · Roller: "+Object.keys(s.roles||{}).join(", ");
      };
      kindSelect.addEventListener("change",renderNote);renderNote();
    },async()=>{
      const rawKind=$("field-kind").value;
      const kindKey=rawKind==="other"?prompt("Ange kind@version, t.ex. vendor.routing.bgp@1"):rawKind;
      const match=/^([a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+)@([1-9][0-9]*)$/.exec(kindKey||"");
      if(!match)throw Error("Faktatyp kräver namnrymd och @version.");
      const record={id:$("field-id").value.trim(),kind:match[1],kindVersion:Number(match[2]),
        data:jsonField("data"),references:jsonField("references")};
      const owner=$("field-owner").value;if(owner)record.ownerId=owner;
      await commit(d=>d.facts.push(record));
    });
  }

  async function openNativeRoot() {
    try {
      const epoch=state.epoch;
      const response=await api("/api/models?kind=network&contextStatus=SOURCE_SCHEMA_READY&limit=100");
      ensureUnchanged(epoch);
      const options=[["","Genererat nätverk från v3-graf"]];
      for(const row of response.items||[]) {
        const ready=row.classification?.contextCoverage?.some(
          item=>item.context==="simulation_root"&&item.status==="SOURCE_SCHEMA_READY");
        if(ready)options.push([row.type,row.type]);
      }
      const current=state.document.simulation.nativeRoot;
      showForm("Välj native OMNeT++/INET-nätverksrot",container=>{
        createField(container,"NED-nätverkstyp","native-root-type",
                    current?.nedType||"","select",options);
        createField(container,"Typade NED-rootparametrar (JSON-objekt)",
                    "native-root-parameters",current?.parameters||{},"textarea");
        createField(container,"Native NED-modulvägars parametrar (slot eller slot.child → parametrar, JSON)",
                    "native-root-module-parameters",current?.moduleParameters||{},"textarea");
        $("field-native-root-type").addEventListener("change",()=>{
          $("field-native-root-parameters").value="{}";
          $("field-native-root-module-parameters").value="{}";
        });
        const note=document.createElement("p");note.className="v3-note";
        note.textContent="Native root kräver en tom v3-graf. Befintliga resurser raderas inte. "+
          "Exempel: client med numApps=0 eller client.interfaceTable med displayAddresses=true. "+
          "Skalära INET-slots (1–4 steg) kräver källkontrakt; enkla villkor kräver uttryckligt true-värde på förälderns booleska parameter. "+
          "NED-källschema innebär inte observerad paketleverans.";
        container.append(note);
      },async()=>{
        const type=$("field-native-root-type").value;
        const params=jsonField("native-root-parameters");
        const moduleParams=jsonField("native-root-module-parameters");
        if(!params || typeof params!=="object" || Array.isArray(params))
          throw Error("Rootparametrar måste vara ett JSON-objekt.");
        if(!moduleParams || typeof moduleParams!=="object" || Array.isArray(moduleParams))
          throw Error("Undermodulparametrar måste vara ett JSON-objekt.");
        await commit(d=>{
          if(type){
            if(d.elements.length||d.relations.length||d.facts.length)
              throw Error("Native root kan bara väljas i en tom v3-graf. Exportera eller skapa ett nytt nätverk först.");
            if(d.inetOverrides.settings.length)
              throw Error("Native root kan inte kombineras med fria INI-expertinställningar.");
            d.simulation.nativeRoot={
              nedType:type,modelContract:"inet-ast-4.7.0",
              parameters:params,moduleParameters:moduleParams
            };
          }else{
            delete d.simulation.nativeRoot;
          }
        });
      });
    }catch(error){statusText("Native root: "+error.message);}
  }

  function openOverrides() {
    showForm("V3: explicita INET-expertinställningar",container=>{
      createField(container,"inetOverrides-objekt (JSON)","overrides",state.document.inetOverrides,"textarea");
    },async()=>{
      const overrides=jsonField("overrides");
      await commit(d=>{d.inetOverrides=overrides;});
    });
  }

  function checkAbandon() {
    return !state.dirty || confirm("Osparade v3-ändringar går förlorade. Fortsätta?");
  }

  async function validateCurrent() {
    const epoch=state.epoch;statusText("Validerar…");
    try{const response=await validate(state.document,state.layout);
      ensureUnchanged(epoch);updateReadiness(response);statusText("Dokumentvalidering klar.");
    }catch(error){statusText(error.message);}
  }

  async function doSave(){
    if(state.busy)return;
    const name=$("project-name").value.trim();
    if(!name) {statusText("Projektnamn saknas.");return;}
    const epoch=state.epoch;
    state.busy=true;
    try{
      const payload={name,document:state.document,viewLayout:state.layout};
      if(state.projectId){
        payload.projectId=state.projectId;payload.baseRevision=state.baseRevision;
        payload.baseLayoutRevision=state.layout.layoutRevision ?? 0;
      }
      const result=await api("/api/projects/save",payload);
      ensureUnchanged(epoch);
      state.projectId=result.id;state.baseRevision=result.revision;
      state.document=result.document;state.layout=result.viewLayout;
      state.name=result.name;state.dirty=false;state.epoch++;
      render();statusText("Sparat atomiskt: revision "+result.revision);
    }catch(error){statusText("Sparning avvisad: "+error.message);}
    finally{state.busy=false;}
  }

  async function doOpen(){
    if(!checkAbandon())return;
    try{
      const items=(await api("/api/projects")).items;
      const select=$("projects");select.replaceChildren();
      for(const project of items){
        const option=document.createElement("option");
        option.value=project.id;option.textContent=project.name+" (revision "+project.revision+")";
        select.append(option);
      }
      $("projects-error").textContent="";
      $("projects-dialog").showModal();
    }catch(e){statusText(e.message);}
  }

  async function confirmOpen(){
    const id=$("projects").value;if(!id)return;
    const epoch=state.epoch;$("confirm-open").disabled=true;
    try{
      const project=await api("/api/projects/"+encodeURIComponent(id));
      let d=project.document, saved=d.schemaVersion===3;
      if(!saved){
        const migrated=await api("/api/projects/migrate",{document:d,targetVersion:3});
        d=migrated.document;
      }
      const verified=await validate(d,project.viewLayout);
      ensureUnchanged(epoch);
      setDocument(verified,{id:saved?id:null,revision:saved?project.document.revision:null,
        name:project.name,saved});
      $("projects-dialog").close();
      statusText(saved?"V3-projekt öppnat.":"Äldre projekt migrerat till v3 som ny osparad kopia.");
    }catch(e){$("projects-error").textContent=e.message;}
    finally{$("confirm-open").disabled=false;}
  }

  async function doImport(file){
    if(!file||!checkAbandon())return;
    const epoch=state.epoch;
    try{
      if(file.size>4*1024*1024)throw Error("Projektfilen överskrider 4 MiB.");
      const parsed=JSON.parse(await file.text());
      const project=parsed.document?parsed:{document:parsed,viewLayout:{}};
      if(!project.document || typeof project.document!=="object")throw Error("Saknar dokument.");
      let d=project.document;
      if(d.schemaVersion!==3){
        d=(await api("/api/projects/migrate",{document:d,targetVersion:3})).document;
      }
      const result=await validate(d,project.viewLayout||{});
      ensureUnchanged(epoch);
      setDocument(result,{name:project.name||file.name.replace(/\.(sim|json)$/i,""),saved:false});
      statusText("Projektfil validerad och importerad som v3. Inga nätverksfakta infererades.");
    }catch(e){statusText("Import avvisad: "+e.message);}
    finally{$("import-file").value="";}
  }

  function doExport(){
    const project={schemaVersion:1,name:state.name,document:state.document,viewLayout:state.layout};
    const blob=new Blob([JSON.stringify(project,null,2)+"\n"],{type:"application/json"});
    const url=URL.createObjectURL(blob),anchor=document.createElement("a");
    anchor.download=(state.name.toLowerCase().replace(/[^a-z0-9_-]+/g,"-")||"sim-v3")+".sim";
    anchor.href=url;document.body.append(anchor);anchor.click();anchor.remove();
    setTimeout(()=>URL.revokeObjectURL(url),1200);
    statusText("Källtroget v3-projekt exporterat.");
  }

  async function doRun(){
    if(!state.readiness?.compilable || state.busy)return;
    const epoch=state.epoch;
    try{
      const documentSnapshot=clone(state.document),fingerprint=JSON.stringify(documentSnapshot);
      const result=await api("/api/runs",{document:documentSnapshot});
      ensureUnchanged(epoch);
      state.run={id:result.id,epoch,fingerprint};
      $("run-status").textContent="Körning köad: "+result.id+"\n"+"Status: "+result.status;
      statusText("Verklig motorstart begärd. Körresultat är ännu inte verifierat.");
      pollRun(state.run);
    }catch(e){statusText("Motorstart avvisad: "+e.message);}
  }

  async function pollRun(token){
    if(!state.run||state.run!==token)return;
    try{
      const run=await api("/api/runs/"+encodeURIComponent(token.id));
      if(state.run!==token||state.epoch!==token.epoch||
         JSON.stringify(state.document)!==token.fingerprint)return;
      $("run-status").textContent=JSON.stringify({
        id:run.id,status:run.status,verification:run.verificationStatus||null,
        scenarioId:run.scenarioId||null,
        engineStatus:run.engineStatus||null,error:run.error||null
      },null,2);
      if(["QUEUED","PREPARING","RUNNING"].includes(run.status)){
        setTimeout(()=>pollRun(token),1300);
      }else{
        statusText("Körning avslutad: "+run.status+". Läs observerad evidens och körstatus separat.");
      }
    }catch(e){statusText("Kunde inte läsa körstatus: "+e.message);}
  }

  const sourceImport = {uploads:[],reports:[],candidate:null,epoch:null};
  const sourceRequired = {
    elements:["id","kind","properties"],
    relations:["id","kind","sourceId","targetId","properties"],
    facts:["id","kind","kindVersion","data","references"]
  };
  const sourceOptional = {
    elements:["parentId","sourceIdentity"],relations:["sourceIdentity"],
    facts:["ownerId","sourceIdentity"]
  };

  function resetTablePreview(){
    sourceImport.candidate=null;sourceImport.epoch=null;
    $("table-apply").disabled=true;
    $("table-receipt").textContent="";
  }

  function tableSource(){
    const pair=$("table-source").value.split(":").map(Number);
    const report=sourceImport.reports[pair[0]],table=report?.tables[pair[1]];
    if(!report||!table)throw Error("Välj en inspekterad källtabell.");
    return {report,table,index:pair[1]};
  }

  function renderTableFields(){
    resetTablePreview();
    const fields=$("table-fields");fields.replaceChildren();
    if(!$("table-source").value)return;
    const source=tableSource(),target=$("table-target").value;
    for(const field of [...sourceRequired[target],...sourceOptional[target]]){
      const label=document.createElement("label");label.textContent=
        field+(sourceRequired[target].includes(field)?" (obligatoriskt)":" (valfritt)");
      label.htmlFor="table-map-"+field;
      const selection=document.createElement("select");
      selection.id="table-map-"+field;selection.dataset.map=field;
      const blank=document.createElement("option");blank.value="";blank.textContent="— Ej mappad —";
      selection.append(blank);
      source.table.headers.forEach((value,i)=>{
        const option=document.createElement("option");
        option.value=String(i);option.textContent=(value||"(utan rubrik)")+" [kolumn "+(i+1)+"]";
        selection.append(option);
      });
      selection.addEventListener("change",resetTablePreview);
      fields.append(label,selection);
    }
  }

  function fileToBase64(file){
    return new Promise((resolve,reject)=>{
      const reader=new FileReader();
      reader.onerror=()=>reject(Error("Kunde inte läsa källfil: "+file.name));
      reader.onload=()=>{
        const result=String(reader.result||"");
        const comma=result.indexOf(",");
        if(comma<0)return reject(Error("Felaktig källfilskodning."));
        resolve(result.slice(comma+1));
      };
      reader.readAsDataURL(file);
    });
  }

  async function inspectTableFiles(){
    $("table-error").textContent="";
    $("table-mapping").hidden=true;
    resetTablePreview();
    const files=[...$("table-files").files];
    if(!files.length||files.length>20)throw Error("Välj 1–20 källfiler.");
    const total=files.reduce((sum,f)=>sum+f.size,0);
    if(total>10*1024*1024)throw Error("Välj högst 10 MiB i webbläsaren för säker begäransstorlek.");
    sourceImport.uploads=await Promise.all(files.map(async file=>({
      fileName:file.name,contentBase64:await fileToBase64(file)
    })));
    const inspected=await api("/api/import/inspect",{files:sourceImport.uploads});
    sourceImport.reports=inspected.files||[];
    const options=$("table-source");
    options.replaceChildren();
    for(let i=0;i<sourceImport.reports.length;i++){
      const report=sourceImport.reports[i];
      report.tables.forEach((table,j)=>{
        if(!table.headers.length)return;
        const option=document.createElement("option");option.value=i+":"+j;
        option.textContent=report.fileName+" · "+table.name+
          " ("+table.rows.length+" datarader)";
        options.append(option);
      });
    }
    if(!options.options.length)throw Error("Inga läsbara tabeller med rubriker hittades.");
    $("table-mapping").hidden=false;
    renderTableFields();
  }

  async function previewTableImport(){
    resetTablePreview();
    const source=tableSource(),target=$("table-target").value;
    const columns={};
    for(const selection of $("table-fields").querySelectorAll("[data-map]")){
      if(selection.value!=="")columns[selection.dataset.map]=Number(selection.value);
    }
    const missing=sourceRequired[target].filter(field=>!(field in columns));
    if(missing.length)throw Error("Ange källkolumn för obligatoriska fält: "+missing.join(", "));
    const unique=new Set(Object.values(columns));
    if(unique.size!==Object.values(columns).length)
      throw Error("Samma källkolumn får inte användas för flera olika v3-fält.");
    const epoch=state.epoch;
    const result=await api("/api/import/apply",{
      document:state.document,files:sourceImport.uploads,
      mappings:[{fileName:source.report.fileName,tableIndex:source.index,target,columns}]
    });
    ensureUnchanged(epoch);
    sourceImport.candidate=result;
    sourceImport.epoch=epoch;
    $("table-apply").disabled=false;
    $("table-receipt").textContent=JSON.stringify({
      previewOnly:true,added:result.added,
      sourceFiles:result.receipt?.sourceFiles,
      sourceCells:result.receipt?.objects?.slice(0,20),
      engineCompilable:result.engineCompilable,
      engineBlocker:result.engineBlocker,
      note:"Förhandsgranskningen har INTE ändrat ditt v3-dokument."
    },null,2);
  }

  async function applyTableImport(){
    if(!sourceImport.candidate||sourceImport.epoch!==state.epoch)
      throw Error("Förhandsgranskningen är inaktuell. Granska igen.");
    const candidate=clone(sourceImport.candidate.document);
    await commit(document=>Object.assign(document,candidate));
    resetTablePreview();
    $("table-dialog").close();
    statusText("Källtroget v3-importkvitto verifierat; projektet har osparade ändringar.");
  }

  function bind(){
    $("cancel-edit").addEventListener("click",()=>$("editor-dialog").close());
    $("cancel-open").addEventListener("click",()=>$("projects-dialog").close());
    $("new-device").addEventListener("click",openDevice);
    $("new-link").addEventListener("click",openLink);
    $("new-element").addEventListener("click",()=>openRaw("elements"));
    $("new-relation").addEventListener("click",()=>openRaw("relations"));
    $("new-fact").addEventListener("click",openFact);
    $("edit-overrides").addEventListener("click",openOverrides);
    $("edit-native-root").addEventListener("click",openNativeRoot);
    $("apply-simulation").addEventListener("click",async()=>{
      try{
        const time=$("time-limit").value.trim(),seed=Number($("seed").value);
        await commit(d=>{d.simulation={...d.simulation,simTimeLimit:time,seed};});
      }catch(e){statusText(e.message);}
    });
    $("project-name").addEventListener("change",()=>{
      state.name=$("project-name").value.trim();state.dirty=true;render();
    });
    $("new").addEventListener("click",async()=>{
      if(!checkAbandon())return;
      try{const result=await validate(newGraph(),{positions:{},zoom:1});
        setDocument(result,{name:"Nytt v3-nätverk"});statusText("Ny v3-graf skapad.");}
      catch(e){statusText(e.message);}
    });
    $("validate").addEventListener("click",validateCurrent);
    $("save").addEventListener("click",doSave);
    $("open").addEventListener("click",doOpen);
    $("confirm-open").addEventListener("click",confirmOpen);
    $("table-import").addEventListener("click",()=>{
      $("table-error").textContent="";
      $("table-dialog").showModal();
    });
    $("table-close").addEventListener("click",()=>$("table-dialog").close());
    $("table-inspect").addEventListener("click",async()=>{
      try{await inspectTableFiles();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("table-target").addEventListener("change",renderTableFields);
    $("table-source").addEventListener("change",renderTableFields);
    $("table-preview").addEventListener("click",async()=>{
      try{await previewTableImport();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("table-apply").addEventListener("click",async()=>{
      try{await applyTableImport();}
      catch(e){$("table-error").textContent=e.message;}
    });
    $("import").addEventListener("click",()=>$("import-file").click());
    $("import-file").addEventListener("change",e=>doImport(e.target.files[0]));
    $("export").addEventListener("click",doExport);
    $("run").addEventListener("click",doRun);
    $("dhcp-analyze").addEventListener("click",analyzeDhcpFile);
    $("arrange").addEventListener("click",async()=>{
      try{
        await commit((d,l)=>{l.positions={};
          d.elements.filter(e=>e.kind===ROOT_KIND).forEach((e,i)=>{
            l.positions[e.id]={x:140+(i%4)*230,y:130+Math.floor(i/4)*150};
          });
        });
      }catch(e){statusText(e.message);}
    });
    $("unlock").addEventListener("click",async()=>{
      sessionStorage.setItem(ACCESS_KEY,$("access-key").value);
      try{await api("/api/auth/check",{});$("auth-dialog").close();
        window.dispatchEvent(new Event("sim-authenticated"));
        await initialize();}
      catch(e){$("auth-error").textContent=e.message;}
    });
    window.addEventListener("beforeunload",e=>{
      if(!state.dirty)return;
      e.preventDefault();e.returnValue="";
    });
  }

  async function initialize(){
    try{
      const [schema,models,verified]=await Promise.all([
        api("/api/fact-schema-v3"),
        api("/api/models?limit=100"),
        validate(state.document,state.layout)
      ]);
      state.schema=schema.kinds||{};
      state.models=(models.items||[]).filter(x=>["module","network","simple"].includes(x.kind)).map(x=>x.type);
      updateReadiness(verified);
      state.document=verified.document;state.layout=verified.viewLayout;render();
      statusText("Autentiserad · v3-dokument giltigt.");
    }catch(e){statusText("Initiering avvisad: "+e.message);}
  }

  bind();render();
  if(sessionStorage.getItem(ACCESS_KEY)){
    api("/api/auth/check",{}).then(initialize).catch(()=>$("auth-dialog").showModal());
  }else $("auth-dialog").showModal();
})();
