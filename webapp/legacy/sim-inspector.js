/* Inspector composition and inventory rendering. */
import {newUuid,isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS} from "./sim-inspector-contracts.js";
import {createFactEditors} from "./sim-inspector-facts.js";
import {createLayer2Editors} from "./sim-inspector-layer2.js";
import {createRoutingEditors} from "./sim-inspector-routing.js";
import {createServiceEditors} from "./sim-inspector-services.js";
import {createApplicationEditors} from "./sim-inspector-applications.js";
import {createMediaEditors} from "./sim-inspector-media.js";
import {createOperationsEditors} from "./sim-inspector-operations.js";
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
  function runBoundEditor(editorName,render){
    if(!isProtocolEditorAvailable(editorName,state.boundFactKinds))return false;
    render();return true;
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
  const {
    registeredFactEditor,inspectorEditor,inspectorVlanMembership,
    inspectorBoundVlanPolicy,ripngPort,pimPort,igmpGroups,eigrpEditor,
    igmpQuerier,arpEditor,mrpEditor,timingTreeEditor,spanningTreeEditor,
    bfdEditor,ssdpEditor,llmnrEditor,mdnsEditor,stunEditor,tftpEditor,
    syslogEditor,snmpEditor,ntpEditor,sctpEditor,rtpEditor,sipEditor,
    smtpEditor,mqttEditor,modbusEditor,coapEditor,ftpEditor,ldapEditor,
    telnetEditor,httpEditor,dsdvEditor,gpsrEditor,aodvEditor,
  }=editors;

  function editorForNode(box,node){
    const source=state.document.elements.find(e=>e.id===node.id);
    if(!source||source.kind==="network.group")return;
    inspectorEditor(box,"visningsnamn",source.properties?.label||source.id,value=>{
      if(!value||value.length>120)throw Error("Visningsnamn måste vara 1–120 tecken.");
      return changeSource(d=>{
        d.elements.find(e=>e.id===source.id).properties.label=value;
      });
    });
    if(source.properties?.binding?.nedType==="inet.node.inet.AdhocHost")
      runBoundEditor("aodvEditor",()=>aodvEditor(box,source));
    if(["inet.node.inet.AdhocHost","inet.node.inet.ManetRouter"].includes(source.properties?.binding?.nedType)){
      runBoundEditor("gpsrEditor",()=>gpsrEditor(box,source));
      runBoundEditor("dsdvEditor",()=>dsdvEditor(box,source));
    }
    if(source.kind==="network.device"&&source.properties?.binding?.nedType==="inet.node.ethernet.EthernetSwitch"){
      runBoundEditor("spanningTreeEditor",()=>spanningTreeEditor(box,source));
      runBoundEditor("mrpEditor",()=>mrpEditor(box,source));
      runBoundEditor("timingTreeEditor",()=>timingTreeEditor(box,source));
    }
    if(source.kind==="network.device"&&source.properties?.binding?.nedType==="inet.node.inet.StandardHost")
      {runBoundEditor("sctpEditor",()=>sctpEditor(box,source));
       runBoundEditor("ntpEditor",()=>ntpEditor(box,source));
       runBoundEditor("snmpEditor",()=>snmpEditor(box,source));
       runBoundEditor("syslogEditor",()=>syslogEditor(box,source));
       runBoundEditor("tftpEditor",()=>tftpEditor(box,source));
       runBoundEditor("stunEditor",()=>stunEditor(box,source));
       runBoundEditor("httpEditor",()=>httpEditor(box,source));
       runBoundEditor("telnetEditor",()=>telnetEditor(box,source));
       runBoundEditor("ldapEditor",()=>ldapEditor(box,source));
       runBoundEditor("ftpEditor",()=>ftpEditor(box,source));
       runBoundEditor("coapEditor",()=>coapEditor(box,source));
       runBoundEditor("modbusEditor",()=>modbusEditor(box,source));
       runBoundEditor("mqttEditor",()=>mqttEditor(box,source));
       runBoundEditor("smtpEditor",()=>smtpEditor(box,source));
       runBoundEditor("sipEditor",()=>sipEditor(box,source));
       runBoundEditor("rtpEditor",()=>rtpEditor(box,source));
       runBoundEditor("mdnsEditor",()=>mdnsEditor(box,source));
       runBoundEditor("llmnrEditor",()=>llmnrEditor(box,source));
       runBoundEditor("ssdpEditor",()=>ssdpEditor(box,source));
       runBoundEditor("bfdEditor",()=>bfdEditor(box,source));}
    if(source.kind==="network.device"&&["inet.node.inet.StandardHost","inet.node.inet.Router"]
        .includes(source.properties?.binding?.nedType))
      runBoundEditor("arpEditor",()=>arpEditor(box,source));
    if(source.properties?.binding?.nedType==="inet.node.inet.Router"){
      runBoundEditor("eigrpEditor",()=>eigrpEditor(box,source));
      runBoundEditor("igmpQuerier",()=>igmpQuerier(box,source));
    }
    registeredFactEditor(box,source);
    const related=state.document.elements.filter(e=>e.parentId===node.id);
    for(const port of related.filter(e=>e.kind==="network.interface")){
      const section=document.createElement("fieldset");section.className="panel-section";
      const title=document.createElement("legend");
      title.textContent="Port "+port.id;section.append(title);
      paragraph(section,"Media: "+port.properties.mediaKind+
        " · admin: "+port.properties.adminState);
      const addressFacts=state.document.facts.filter(f=>
        f.kind==="network.ipv4.address"&&f.ownerId===port.id);
      if(source.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&
         port.properties.mediaKind==="network.ethernet")
        runBoundEditor("igmpGroups",()=>
          igmpGroups(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      if(source.properties?.binding?.nedType==="inet.node.inet.Router"&&
         port.properties.mediaKind==="network.ethernet"){
        runBoundEditor("ripngPort",()=>ripngPort(section,port));
        runBoundEditor("pimPort",()=>
          pimPort(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      }
      registeredFactEditor(section,port);
      for(const fact of addressFacts){
        inspectorEditor(section,"IPv4/CIDR",fact.data.address+"/"+fact.data.prefixLength,value=>{
          const parts=new RegExp("^([0-9.]+)/([0-9]{1,2})$").exec(value);
          if(!parts)throw Error("IPv4/CIDR krävs, t.ex. 10.77.0.1/24.");
          return changeSource(d=>{
            const f=d.facts.find(x=>x.id===fact.id);
            for(const member of d.facts){
              if(member.kind==="network.routing.pim-sm"&&member.kindVersion===1&&
                 member.data.rpAddress===f.data.address)member.data.rpAddress=parts[1];
            }
            f.data={address:parts[1],prefixLength:Number(parts[2])};
          });
        });
        action(section,"Ta bort IPv4 "+fact.data.address,()=>changeSource(d=>{
          if(d.facts.some(member=>member.kind==="network.routing.pim-sm"&&
            member.data.rpAddress===fact.data.address))
            throw Error("Byt mötespunkt eller stäng av PIM-SM innan adressen tas bort.");
          d.facts=d.facts.filter(f=>f.id!==fact.id);
        }));
      }
      action(section,"Lägg till IPv4-adress",()=>{
        const raw=window.prompt("IPv4/CIDR, exempel 10.77.0.1/24:");
        if(raw===null)return;
        const parts=new RegExp("^([0-9.]+)/([0-9]{1,2})$").exec(raw.trim());
        if(!parts)throw Error("Felaktig IPv4/CIDR.");
        return changeSource(d=>d.facts.push({
          id:"ui-ipv4-"+newUuid().replaceAll("-","").slice(0,20),
          kind:"network.ipv4.address",kindVersion:1,ownerId:port.id,
          data:{address:parts[1],prefixLength:Number(parts[2])},references:[]
        }));
      });
      action(section,port.properties.adminState==="up"?
        "Stäng port administrativt":"Aktivera port administrativt",()=>changeSource(d=>{
        d.elements.find(e=>e.id===port.id).properties.adminState=
          port.properties.adminState==="up"?"down":"up";
      }));
      action(section,"Ta bort sista oanvända port",()=>{
        const binding=port.properties.binding, parent=source.properties.binding;
        if(binding?.gate!=="ethg"||binding.index!==parent?.gateSizes?.ethg-1)
          throw Error("Endast högsta ethg-index kan tas bort utan omnumrering.");
        if(state.document.relations.some(x=>x.sourceId===port.id||x.targetId===port.id)||
           state.document.facts.some(x=>x.ownerId===port.id||
             x.references?.some(ref=>ref.targetId===port.id)))
          throw Error("Porten används av kabel eller faktum.");
        if(!window.confirm("Ta bort port "+port.id+"?"))return;
        return changeSource(d=>{
          d.elements=d.elements.filter(x=>x.id!==port.id);
          const binding=d.elements.find(x=>x.id===source.id).properties.binding;
          binding.gateSizes.ethg--;
          if(Object.hasOwn(binding.parameters||{},"numEthInterfaces"))
            binding.parameters.numEthInterfaces--;
        });
      });
      inspectorVlanMembership(section,port);
      paragraph(section,"MAC: "+
        (port.properties?.macAddress||"Ingen källdokumenterad MAC; INET kan skapa en dynamisk."));
      box.append(section);
    }
    if(source.kind!=="network.device")return;
    inspectorBoundVlanPolicy(box,source.id);
    action(box,"Lägg till Ethernetport",()=>{
      const binding=source.properties?.binding;
      const count=binding?.gateSizes?.ethg;
      if(!Number.isInteger(count)||count>=2024)
        throw Error("Endast explicit ethg-vektor med ledigt portutrymme stöds.");
      const id=source.id+"-ethg-"+String(count).padStart(3,"0");
      if(state.document.elements.some(e=>e.id===id))
        throw Error("Port-ID redan upptaget.");
      return changeSource(d=>{
        const b=d.elements.find(e=>e.id===source.id).properties.binding;
        b.gateSizes.ethg=count+1;
        if(Object.hasOwn(b.parameters||{},"numEthInterfaces"))
          b.parameters.numEthInterfaces=count+1;
        d.elements.push({id,kind:"network.interface",parentId:source.id,
          properties:{mediaKind:"network.ethernet",adminState:"up",
            binding:{gate:"ethg",index:count}}});
      });
    });
    const routes=state.document.facts.filter(f=>
      f.kind==="network.ipv4.static-route"&&f.ownerId===source.id);
    paragraph(box,"Statiska rutter: "+routes.length);
    for(const route of routes){
      paragraph(box,route.data.destination+" via "+route.data.nextHop);
      inspectorEditor(box,"destination CIDR",route.data.destination,value=>changeSource(d=>{
        d.facts.find(f=>f.id===route.id).data.destination=value;
      }));
      inspectorEditor(box,"nästa hopp IPv4",route.data.nextHop,value=>changeSource(d=>{
        d.facts.find(f=>f.id===route.id).data.nextHop=value;
      }));
      action(box,"Ta bort statisk route "+route.id,()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>f.id!==route.id);
      }));
    }
    action(box,"Lägg till statisk route",()=>{
      const destination=window.prompt("Destination CIDR (ex. 192.0.2.0/24):");
      if(destination===null)return;
      const nextHop=window.prompt("Nästa hopp IPv4 (ex. 10.0.0.1):");
      if(nextHop===null)return;
      return changeSource(d=>d.facts.push({
        id:"ui-route-"+newUuid().replaceAll("-","").slice(0,20),
        kind:"network.ipv4.static-route",kindVersion:1,ownerId:source.id,
        data:{destination:destination.trim(),nextHop:nextHop.trim()},references:[]
      }));
    });
    action(box,"Ta bort enhet",()=>{
      const children=state.document.elements.filter(e=>e.parentId===source.id);
      if(children.some(e=>e.kind!=="network.interface"))
        throw Error("Nästlade moduler/grupper får inte tas bort som en enkel enhet.");
      const removed=new Set([source.id,...children.map(e=>e.id)]);
      for(const f of state.document.facts.filter(f=>removed.has(f.ownerId)))
        removed.add(f.id);
      if(state.document.facts.some(f=>!removed.has(f.id)&&
         f.references?.some(r=>removed.has(r.targetId))))
        throw Error("Externa fakta refererar till enheten; åtgärden avvisades.");
      const nLinks=state.document.relations.filter(l=>
        removed.has(l.sourceId)||removed.has(l.targetId)).length;
      if(!window.confirm("Ta bort enheten, "+children.length+
        " portar och "+nLinks+" kablar?"))return;
      return changeSource(d=>{
        d.relations=d.relations.filter(l=>
          !removed.has(l.sourceId)&&!removed.has(l.targetId));
        d.facts=d.facts.filter(f=>!removed.has(f.id));
        d.elements=d.elements.filter(e=>!removed.has(e.id));
      });
    });
  }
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
