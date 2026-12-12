/* Source-backed v3 list and SVG projection. Layout is read from view state;
   this renderer never infers protocol facts from coordinates. */
(() => {
  "use strict";

  function createV3Renderer({ $, state, button, commit, openRaw, statusText }) {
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
    const GRAPH_PAGE_SIZE=256;
    const GRAPH_RELATION_PAGE_SIZE=512;
    const visibleRecords={elements:RECORD_PAGE_SIZE,relations:RECORD_PAGE_SIZE,facts:RECORD_PAGE_SIZE};
    const renderCache={lists:new Map(),graph:null,documentId:null};
    let visibleGraphObjects=GRAPH_PAGE_SIZE;
    let visibleGraphRelations=GRAPH_RELATION_PAGE_SIZE;
    const graphMore=$("graph-load-more");
    graphMore.addEventListener("click",()=>{
      visibleGraphObjects+=GRAPH_PAGE_SIZE;
      visibleGraphRelations+=GRAPH_RELATION_PAGE_SIZE;
      // The full canonical source remains unchanged; only the SVG window expands.
      renderCache.graph=null;
      render();
    });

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
        visibleGraphObjects=GRAPH_PAGE_SIZE;
        visibleGraphRelations=GRAPH_RELATION_PAGE_SIZE;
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
      const drawableAll=d.elements.filter(e=>kindOrder.includes(e.kind))
        .slice().sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      const allById=new Map(drawableAll.map(e=>[e.id,e]));
      const chosen=new Set();
      for(const entry of drawableAll){
        if(chosen.size>=visibleGraphObjects)break;
        // Never render a child without its authored parent group: a partial
        // hierarchy would make source relations visually misleading.
        const ancestry=[],seen=new Set();
        let current=entry;
        while(current&&!chosen.has(current.id)&&!seen.has(current.id)){
          ancestry.push(current);seen.add(current.id);
          current=allById.get(current.parentId);
        }
        if(chosen.size+ancestry.length>visibleGraphObjects)continue;
        for(const ancestor of ancestry.reverse())chosen.add(ancestor.id);
      }
      const drawable=drawableAll.filter(e=>chosen.has(e.id));
      const hiddenDrawable=drawableAll.length-drawable.length;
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
          // Do not collapse a hidden device/group endpoint onto an unrelated
          // visible ancestor when the SVG page has not loaded that node.
          if(kindOrder.includes(element.kind)&&!chosen.has(element.id))return null;
          const p=boxes.get(element.id);
          if(p)return {id:element.id,box:p,port:byId.get(id)};
          element=byId.get(element.parentId);
        }
        return null;
      };
      // Filter before sorting so 100k source relations need not all be sorted
      // or turned into SVG nodes when only the first graph page is visible.
      const renderableRelations=d.relations.filter(link=>
        positionForPort(link.sourceId)&&positionForPort(link.targetId));
      renderableRelations.sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
      const visibleRelations=renderableRelations.slice(0,visibleGraphRelations);
      const hiddenRelations=d.relations.length-visibleRelations.length;
      const pendingRelations=renderableRelations.length-visibleRelations.length;
      for(const link of visibleRelations){
        const left=positionForPort(link.sourceId),right=positionForPort(link.targetId);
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
        "Grafvy: "+drawable.length+"/"+drawableAll.length+" noder/grupper ritade · "+
        "Källgraf: "+groups.length+" grupper · "+
        drawable.filter(e=>e.kind==="network.device").length+" enheter · "+
        drawable.filter(e=>e.kind==="network.module").length+" moduler · "+
        d.elements.filter(e=>e.kind==="network.interface"||e.kind==="network.gate").length+" portar · "+
        (d.relations.length-hiddenRelations)+"/"+d.relations.length+" relationer ritade"+
        (others.length?" · "+others.length+" andra resurser visas endast i listan":"")+
        (hiddenRelations?" · "+hiddenRelations+" relationer inte ritade (ändpunkter saknas i aktuell grafvy)":"")+
        (hiddenDrawable?" · "+hiddenDrawable+" källresurser ännu inte ritade":"")+
        (d.simulation.nativeRoot
          ? ". Native root: "+d.simulation.nativeRoot.nedType+
            ". Den interna NED-topologin ägs av INET; ingen intern nod eller länk har ritats upp utifrån antaganden."
          : ". Ritat från källdokumentet; motorresultat visas separat.");
      svg.replaceChildren(scene);
      graphMore.hidden=hiddenDrawable===0&&pendingRelations===0;
      graphMore.textContent=hiddenDrawable||pendingRelations
        ?"Visa fler i grafen ("+drawable.length+"/"+drawableAll.length+
          " noder/grupper, "+visibleRelations.length+"/"+renderableRelations.length+
          " ritbara relationer)"
        :"";
    }
    return Object.freeze({render});
  }

  globalThis.SimV3Renderer = Object.freeze({create:createV3Renderer});
})();
