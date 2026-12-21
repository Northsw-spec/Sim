/* Inspector composition and inventory rendering. */
import {newUuid,isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS} from "./sim-inspector-contracts.js";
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

export function attachSimInspector({$,state,changeSource,select,notice,details,addressChoices}){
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
  const {registeredFactEditor}=editors;
  const editorForNode=createInspectorNodeEditor({...editorContext,editors});

  function renderInspector(){
    const box=$("inspector");box.replaceChildren();
    const rec=state.selected;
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
      const documentationOnly=state.document.provenance?.documentationOverview?.scope === "DOCUMENTATION_ONLY";
      paragraph(box,(documentationOnly?"Dokumenterade samband: ":"Relationer: ")+
        state.document.relations.length+" · versionerade fakta: "+state.document.facts.length);
      if(documentationOnly)paragraph(box,"DOKUMENTATION – EJ MOTOR: portidentitet och "+
        "riktig kabelkonfiguration saknas i källan. Inga motorhändelser antas.");
      registeredFactEditor(box,null);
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
      if(source)registeredFactEditor(box,source);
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
