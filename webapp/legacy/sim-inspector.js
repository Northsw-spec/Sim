/* Inspector composition and inventory rendering. */
import {newUuid,isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS,
  planSourceRemoval,applySourceRemoval} from "./sim-inspector-contracts.js";
import {createFactEditors} from "./sim-inspector-facts.js";
import {createLayer2Editors} from "./sim-inspector-layer2.js";
import {createRoutingEditors} from "./sim-inspector-routing.js";
import {createServiceEditors} from "./sim-inspector-services.js";
import {createApplicationEditors} from "./sim-inspector-applications.js";
import {createMediaEditors} from "./sim-inspector-media.js";
import {createOperationsEditors} from "./sim-inspector-operations.js";
import {createInspectorNodeEditor} from "./sim-inspector-node-editor.js";
export {boundFactKindsFromCapabilities,boundFactSchemasFromCapabilities,
  areFactKindsBound,PROTOCOL_EDITOR_FACTS,isProtocolEditorAvailable} from "./sim-inspector-contracts.js";

export function attachSimInspector({$,state,changeSource,select,notice,details,addressChoices,historyState,undo,redo}){
  function renderInventory(){
    const view=state.view;if(!view)return;
    $("count-nodes").textContent=view.nodes.length;
    $("count-links").textContent=view.links.length;
    $("count-zones").textContent=view.zones.length;
    $("node-list-size").textContent=view.nodes.length;
    $("link-list-size").textContent=view.links.length;
    const renderList=(id,records,type)=>{
      const parent=$(id);parent.replaceChildren();
      for(const entry of records){
        const button=document.createElement("button");
        button.type="button";button.className="btn btn-ghost object-item";
        button.textContent=(type==="node"?entry.label:entry.id);
        button.title=(type==="node"?"NED: "+(entry.nedType||entry.kind)+" · ":"")+entry.id;
        button.dataset.itemId=entry.id;
        button.addEventListener("click",()=>select({type,id:entry.id}));
        parent.append(button);
      }
    };
    renderList("node-list",view.nodes,"node");
    renderList("link-list",view.links,"link");
    renderList("zone-list",view.zones,"zone");
    const sourceSelect=$("route-source"),selectedSource=sourceSelect.value;
    sourceSelect.replaceChildren();
    for(const node of view.nodes){
      const o=document.createElement("option");o.value=node.id;o.textContent=node.label;
      sourceSelect.append(o);
    }
    if(view.nodes.some(n=>n.id===selectedSource))sourceSelect.value=selectedSource;
    for(const id of ["trace-source","trace-target"]){
      const select=$(id);const current=select.value;
      select.replaceChildren();
      for(const node of view.nodes){
        const o=document.createElement("option");o.value=node.id;o.textContent=node.label;select.append(o);
      }
      if(view.nodes.some(n=>n.id===current))select.value=current;
    }
    $("empty-state").hidden=view.nodes.length>0;
    renderInspector();
  }
  function paragraph(parent,text,css="muted tiny"){
    const p=document.createElement("p");p.className=css;p.textContent=text;parent.append(p);return p;
  }
  function action(parent,label,callback){
    const b=document.createElement("button");b.type="button";
    b.className="btn btn-outline full";b.textContent=label;
    b.addEventListener("click",()=>Promise.resolve().then(callback)
      .catch(error=>details("Åtgärd avvisad: "+error.message)));
    parent.append(b);return b;
  }

  const editorContext={$,state,changeSource,select,notice,details,addressChoices,
    newUuid,paragraph,action,isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS};
  const factEditors=createFactEditors(editorContext);
  const sharedEditorContext={...editorContext,...factEditors};
  const editors={
    ...factEditors,
    ...createLayer2Editors(sharedEditorContext),
    ...createRoutingEditors(sharedEditorContext),
    ...createServiceEditors(sharedEditorContext),
    ...createApplicationEditors(sharedEditorContext),
    ...createMediaEditors(sharedEditorContext),
    ...createOperationsEditors(sharedEditorContext),
  };
  const {registeredFactEditor,factTransaction}=editors;
  const editorForNode=createInspectorNodeEditor({...editorContext,editors});

  function physicalLinkEditor(box,source){
    const endpoints=[source.sourceId,source.targetId].map(id=>
      state.document.elements.find(e=>e.id===id));
    const medium=endpoints[0]?.properties?.mediaKind;
    const types=medium==="network.ethernet"?
      ["inet.node.ethernet.Eth100M","inet.node.ethernet.Eth1G"]:
      medium==="network.ppp"?["inet.common.Cable"]:[];
    const current=source.properties?.channelType;
    if(types.includes(current)&&endpoints.every(e=>e?.properties?.mediaKind===medium)){
      const section=document.createElement("fieldset");
      const legend=document.createElement("legend");legend.textContent="Fysisk kabel";
      section.append(legend);box.append(section);
      function field(label,control){
        const row=document.createElement("label");row.textContent=label;
        control.className="control";row.append(control);section.append(row);return control;
      }
      const type=field("Kabeltyp",document.createElement("select"));
      for(const value of types)type.add(new Option(value.split(".").at(-1),value));
      type.value=current;
      const parameters=source.properties.channelParameters||{};
      const delay=field("Fördröjning"+(medium==="network.ethernet"?" (valfri)":""),document.createElement("input"));
      delay.value=parameters.delay?.value??(medium==="network.ppp"?"1ms":"");
      let rate=null;
      if(medium==="network.ppp"){
        rate=field("Bithastighet",document.createElement("input"));
        rate.value=parameters.datarate?.value??"100Mbps";
      }
      action(section,"Spara kabelinställningar",()=>{
        const nextParameters={};
        if(delay.value.trim())nextParameters.delay={type:"duration",value:delay.value.trim()};
        else if(rate)throw Error("PPP kräver en explicit fördröjning.");
        if(rate){
          if(!rate.value.trim())throw Error("PPP kräver en explicit bithastighet.");
          nextParameters.datarate={type:"quantity",value:rate.value.trim()};
        }
        // Preserve unrecognized author-supplied parameters for source fidelity.
        // They are still subject to the backend's normal channel validation.
        for(const [key,value] of Object.entries(parameters))
          if(!["delay","datarate"].includes(key)||(key==="datarate"&&!rate))
            nextParameters[key]=value;
        return changeSource(d=>{
          const link=d.relations.find(r=>r.id===source.id);
          link.properties.channelType=type.value;
          link.properties.channelParameters=nextParameters;
        });
      });
    }
    action(box,"Ta bort kabel",()=>{
      const plan=planSourceRemoval(state.document,[],[source.id]);
      if(!window.confirm("Ta bort kabeln och "+plan.factCount+" tillhörande fakta?"))return;
      return changeSource(d=>applySourceRemoval(d,planSourceRemoval(d,[],[source.id])));
    });
  }

  function renderInspector(){
    const box=$("inspector");box.replaceChildren();
    const rec=state.selected;
    if(historyState){
      const history=historyState();
      if(history.undo||history.redo){
        const group=document.createElement("div");group.className="panel-section";
        action(group,"Ångra nätverksändring ("+history.undo+")",undo).disabled=!history.undo;
        action(group,"Gör om nätverksändring ("+history.redo+")",redo).disabled=!history.redo;
        paragraph(group,"Historiken gäller osparade källändringar med tillhörande vy; sparning eller projektbyte avslutar historiken.");
        box.append(group);
      }
    }
    if(state.boundFactKinds===null){
      paragraph(box,"Sim-motorns protokollregister kunde inte verifieras. "+
        "Protokollredigering är avstängd tills bindningsregistret har laddats.");
    }else{
      const unbound=state.document.facts.filter(f=>
        !state.boundFactKinds.has(f.kind+"@"+f.kindVersion));
      if(unbound.length){
        const kinds=[...new Set(unbound.map(f=>f.kind+"@"+f.kindVersion))].sort();
        paragraph(box,unbound.length+" faktum saknar aktiv Sim-motorbindning ("+
          kinds.join(", ")+"), bevaras i källan men kan inte köras.");
      }
    }
    paragraph(box,"Protokollpaneler visas endast när samtliga faktaversioner har registrerad "+
      "bindning i Sim-motorns register.");
    if(!rec){
      $("inspector-heading").textContent="Projekt";
      $("inspector-subtitle").textContent="Sim NetworkDocument v3";
      paragraph(box,"Källa: "+state.document.id);
      paragraph(box,"Simuleringstid: "+state.document.simulation.simTimeLimit+
        " · Seed: "+state.document.simulation.seed);
      if(state.engineCompilable===false)
        paragraph(box,"Motorn kan ännu inte kompilera: "+(state.engineBlocker?.message||"ofullständig bindning"));
      else if(state.engineCompilable===true)
        paragraph(box,"Källan kan kompileras. Kör motorn för att observera nätverksbeteendet.");
      const settings=document.createElement("fieldset");
      const legend=document.createElement("legend");legend.textContent="Simuleringsinställningar";
      settings.append(legend);box.append(settings);
      const timeLabel=document.createElement("label");timeLabel.textContent="Simuleringstid";
      const time=document.createElement("input");time.className="control";
      time.value=state.document.simulation.simTimeLimit;timeLabel.append(time);settings.append(timeLabel);
      const seedLabel=document.createElement("label");seedLabel.textContent="Seed";
      const seed=document.createElement("input");seed.className="control";
      Object.assign(seed,{type:"number",min:0,max:Number.MAX_SAFE_INTEGER,step:1,required:true,
        value:state.document.simulation.seed});seedLabel.append(seed);settings.append(seedLabel);
      action(settings,"Spara simuleringsinställningar",()=>{
        if(!seed.reportValidity()||!Number.isSafeInteger(seed.valueAsNumber)||!time.value.trim())
          throw Error("Ange en giltig simuleringstid och ett heltals-seed.");
        return changeSource(d=>{
          d.simulation.simTimeLimit=time.value.trim();d.simulation.seed=seed.valueAsNumber;
        });
      });
      const documentationOnly=state.document.provenance?.documentationOverview?.scope === "DOCUMENTATION_ONLY";
      paragraph(box,(documentationOnly?"Dokumenterade samband: ":"Relationer: ")+
        state.document.relations.length+" · versionerade fakta: "+state.document.facts.length);
      if(documentationOnly)paragraph(box,"DOKUMENTATION – EJ MOTOR: portidentitet och "+
        "riktig kabelkonfiguration saknas i källan. Inga motorhändelser antas.");
      registeredFactEditor(box,null);
      factTransaction(box);
      return;
    }
    const el=rec.type==="node"?state.view.nodes.find(n=>n.id===rec.id):
      rec.type==="link"?state.view.links.find(x=>x.id===rec.id):
      state.view.zones.find(x=>x.id===rec.id);
    if(!el)return;
    $("inspector-heading").textContent=el.label||el.id;
    $("inspector-subtitle").textContent=rec.type==="node"?
      (el.nedType||el.sourceKind||el.kind):rec.type==="link"?"Deklarerad relation":"Grupp";
    paragraph(box,"Käll-ID: "+el.id);
    if(rec.type==="link"){
      if(el.documentationOnly){
        paragraph(box,"DOKUMENTERAT SAMBAND – EJ FYSISK INET-KABEL");
        paragraph(box,"Från "+el.a.node+" till "+el.b.node);
        paragraph(box,"Källan innehåller INGA verifierade portnummer.");
        paragraph(box,"Medium: "+(el.medium||"Ej dokumenterat"));
      }else{
        paragraph(box,"Från "+el.a.node+" / "+el.a.port);
        paragraph(box,"Till "+el.b.node+" / "+el.b.port);
        paragraph(box,"Källtyp: "+el.sourceKind);
      }
      const source=state.document.relations.find(x=>x.id===el.id);
      if(source){
        if(source.kind==="network.physical-link"&&!el.documentationOnly)
          physicalLinkEditor(box,source);
        registeredFactEditor(box,source);
      }
    }else if(rec.type==="node"){
      paragraph(box,"Visuell position: "+el.x+", "+el.y);
      if(el.documentationOnly){
        paragraph(box,"DOKUMENTATIONSNOD – inget INET-enhets- eller portbeteende infererat.");
        const original=state.document.elements.find(x=>x.id===el.id);
        const doc=original?.properties?.documentation;
        if(doc?.department)paragraph(box,"Avdelning: "+doc.department);
        if(doc?.area)paragraph(box,"Område: "+doc.area);
        for(const row of doc?.interfaces||[]){
          paragraph(box,"Källdokumenterat gränssnitt "+row.id+": "+
            (row.ipv4?row.ipv4+"/"+row.prefix:"Ingen IPv4")+
            " · fysisk INET-port ej känd","muted tiny");
        }
      }else{
        for(const p of el.ports){
          paragraph(box,p.name+" · "+p.id+
            (p.ipv4?" · "+p.ipv4:" · ingen dokumenterad IPv4"),"muted tiny");
        }
      }
      action(box,"Kopiera dokumenterade IP-adresser",async()=>{
        const values=addressChoices(state.document,el.id);
        if(!values.length){notice("Ingen dokumenterad IP-adress.");return;}
        try{await navigator.clipboard.writeText(values.map(x=>x.address).join("\n"));
          notice("Dokumenterade adresser kopierade.");}
        catch(e){notice("Klippbord nekade: "+e.message);}
      });
      if(!el.documentationOnly){
        editorForNode(box,el);
        paragraph(box,"Avancerade v3-fakta redigeras i den kanoniska käll- och egenskapsinspektören. Separat editor finns inte längre.");
      }else{
        paragraph(box,"För att skapa ett exekverbart labb krävs separat "+
          "källvaliderad mappning till verkliga NED-typer och portar.");
      }
    }else {
      paragraph(box,"network.group – visuell zon bygger endast på deklarerat parentId.");
    }
  }
  return {renderInventory,renderInspector};
}
