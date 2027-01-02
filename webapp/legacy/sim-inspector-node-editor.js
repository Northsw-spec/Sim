/* Device and port inspector editor dispatch. */
import {isProtocolEditorAvailable,planSourceRemoval,applySourceRemoval} from "./sim-inspector-contracts.js";

export function createInspectorNodeEditor({
  $,state,changeSource,newUuid,paragraph,action,editors
}) {
  const {
    registeredFactEditor,inspectorEditor,inspectorVlanMembership,
    inspectorBoundVlanPolicy,ripngPort,pimPort,igmpGroups,eigrpEditor,
    igmpQuerier,arpEditor,mrpEditor,timingTreeEditor,spanningTreeEditor,
    bfdEditor,ssdpEditor,llmnrEditor,mdnsEditor,stunEditor,tftpEditor,
    syslogEditor,snmpEditor,bfdSessionEditor,vxlanEditor,ipfixEditor,ntpEditor,sctpEditor,rtpEditor,sipEditor,
    smtpEditor,mqttEditor,modbusEditor,coapEditor,ftpEditor,ldapEditor,
    telnetEditor,httpEditor,dsdvEditor,gpsrEditor,aodvEditor,udpMulticastEditor,
  }=editors;
  function runBoundEditor(editorName,render){
    if(!isProtocolEditorAvailable(editorName,state.boundFactKinds))return false;
    render();return true;
  }
  function editorForNode(box,node){
    const source=state.document.elements.find(e=>e.id===node.id);
    if(!source||source.kind==="network.group")return;
    inspectorEditor(box,"visningsnamn",source.properties?.label||source.id,value=>{
      if(!value||value.length>120)throw Error("Visningsnamn måste vara 1–120 tecken.");
      return changeSource(d=>{
        d.elements.find(e=>e.id===source.id).properties.label=value;
      });
    });
    if(["inet.node.inet.AdhocHost","inet.node.gpsr.GpsrRouter","inet.node.dsdv.DsdvRouter"]
        .includes(source.properties?.binding?.nedType)){
      runBoundEditor("aodvEditor",()=>aodvEditor(box,source));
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
       runBoundEditor("udpMulticastEditor",()=>udpMulticastEditor(box,source));
       runBoundEditor("bfdSessionEditor",()=>bfdSessionEditor(box,source));
       runBoundEditor("vxlanEditor",()=>vxlanEditor(box,source));
       runBoundEditor("ipfixEditor",()=>ipfixEditor(box,source));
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
    }
    if(["inet.node.inet.Router","inet.node.inet.MulticastRouter"].includes(source.properties?.binding?.nedType)){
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
        f.kind==="network.ipv4.address"&&f.kindVersion===1&&f.ownerId===port.id);
      if(source.properties?.binding?.nedType==="inet.node.inet.StandardHost"&&
         port.properties.mediaKind==="network.ethernet")
        runBoundEditor("igmpGroups",()=>
          igmpGroups(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      if(source.properties?.binding?.nedType==="inet.node.inet.Router"&&
         port.properties.mediaKind==="network.ethernet")
        runBoundEditor("ripngPort",()=>ripngPort(section,port));
      if(source.properties?.binding?.nedType==="inet.node.inet.MulticastRouter"&&
         port.properties.mediaKind==="network.ethernet")
        runBoundEditor("pimPort",()=>
          pimPort(section,port,addressFacts.length>0&&port.properties.adminState==="up"));
      registeredFactEditor(section,port);
      for(const fact of addressFacts){
        inspectorEditor(section,"IPv4/CIDR",fact.data.address+"/"+fact.data.prefixLength,value=>{
          const parts=new RegExp("^([0-9.]+)/([0-9]{1,2})$").exec(value);
          if(!parts)throw Error("IPv4/CIDR krävs, t.ex. 10.77.0.1/24.");
          return changeSource(d=>{
            const f=d.facts.find(x=>x.id===fact.id);
            if(parts[1]!==f.data.address&&d.facts.some(member=>
                member.kind==="network.routing.pim-sm"&&member.kindVersion===1&&
                member.data.rpAddress===f.data.address))
              throw Error("Adressen används som PIM-SM RP. Ändra båda samtidigt via projektets faktatransaktion.");
            f.data={address:parts[1],prefixLength:Number(parts[2])};
          });
        });
        action(section,"Ta bort IPv4 "+fact.data.address,()=>changeSource(d=>{
          if(d.facts.some(member=>member.kind==="network.routing.pim-sm"&&
            member.data.rpAddress===fact.data.address))
            throw Error("Byt mötespunkt eller stäng av PIM-SM innan adressen tas bort.");
          applySourceRemoval(d,planSourceRemoval(d,[],[],[fact.id]));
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
        const gate=binding?.gate;
        if(!["ethg","pppg"].includes(gate)||binding.index!==parent?.gateSizes?.[gate]-1)
          throw Error("Endast högsta portindex i respektive gate-vektor kan tas bort utan omnumrering.");
        if(state.document.relations.some(x=>x.sourceId===port.id||x.targetId===port.id)||
           state.document.facts.some(x=>x.ownerId===port.id||
             x.references?.some(ref=>ref.targetId===port.id)))
          throw Error("Porten används av kabel eller faktum.");
        if(!window.confirm("Ta bort port "+port.id+"?"))return;
        return changeSource(d=>{
          applySourceRemoval(d,planSourceRemoval(d,[port.id]));
          const binding=d.elements.find(x=>x.id===source.id).properties.binding;
          binding.gateSizes[gate]--;
          const parameter=gate==="ethg"?"numEthInterfaces":"numPppInterfaces";
          if(Object.hasOwn(binding.parameters||{},parameter))binding.parameters[parameter]--;
        });
      });
      inspectorVlanMembership(section,port);
      paragraph(section,"MAC: "+
        (port.properties?.macAddress||"Ingen källdokumenterad MAC; INET kan skapa en dynamisk."));
      box.append(section);
    }
    function removeModule(){
      const children=state.document.elements.filter(e=>e.parentId===source.id);
      if(children.some(e=>!["network.interface","network.gate"].includes(e.kind)))
        throw Error("Nästlade moduler/grupper får inte tas bort som en enkel enhet.");
      const ids=[source.id,...children.map(e=>e.id)];
      const plan=planSourceRemoval(state.document,ids,[],[],true);
      if(!window.confirm("Ta bort objektet, "+children.length+" portar/gates, "+
        plan.relationCount+" relationer, "+plan.factCount+" fakta och "+
        plan.overrideCount+" explicita modulinställningar?"))return;
      return changeSource(d=>applySourceRemoval(d,planSourceRemoval(d,ids,[],[],true)));
    }
    if(source.kind!=="network.device"){
      if(source.kind==="network.module")action(box,"Ta bort modul",removeModule);
      return;
    }
    const radioPosition=source.properties?.binding?.nedPosition;
    if(radioPosition)inspectorEditor(box,"fysisk radioposition x,y (meter)",
      radioPosition.x+","+radioPosition.y,value=>{
        const m=/^\s*(\d{1,6})\s*,\s*(\d{1,6})\s*$/.exec(value);
        if(!m||Number(m[1])>100000||Number(m[2])>100000)
          throw Error("Ange x,y inom 0–100000 meter.");
        return changeSource(d=>{
          d.elements.find(e=>e.id===source.id).properties.binding.nedPosition={x:Number(m[1]),y:Number(m[2])};
        });
      });
    inspectorBoundVlanPolicy(box,source.id);
    function addPort(gate,mediaKind,label){
      const binding=source.properties?.binding;
      action(box,label,()=>{
        const count=binding?.gateSizes?.[gate]??0;
        if(!Number.isInteger(count)||count<0||count>=8192)
          throw Error("Portvektorn kan inte utökas.");
        const preferred=source.id+"-"+gate+"-"+String(count).padStart(3,"0");
        const occupied=id=>[...state.document.elements,...state.document.relations,...state.document.facts]
          .some(e=>e.id===id);
        const id=preferred.length<=128&&!occupied(preferred)?preferred:
          "port-"+newUuid().replaceAll("-","");
        return changeSource(d=>{
          const b=d.elements.find(e=>e.id===source.id).properties.binding;
          b.gateSizes??={};
          b.gateSizes[gate]=count+1;
          const parameter=gate==="ethg"?"numEthInterfaces":"numPppInterfaces";
          if(Object.hasOwn(b.parameters||{},parameter))b.parameters[parameter]=count+1;
          d.elements.push({id,kind:"network.interface",parentId:source.id,
            properties:{mediaKind,adminState:"up",binding:{gate,index:count}}});
        });
      });
    }
    const binding=source.properties?.binding;
    if(Number.isInteger(binding?.gateSizes?.ethg))
      addPort("ethg","network.ethernet","Lägg till Ethernetport");
    if(["inet.node.inet.StandardHost","inet.node.inet.Router","inet.node.ospfv2.OspfRouter"]
        .includes(binding?.nedType))
      addPort("pppg","network.ppp","Lägg till PPP-port");

    const routeKind="network.ipv4.static-route";
    const routes=state.document.facts.filter(f=>
      f.kind===routeKind&&f.kindVersion===1&&f.ownerId===source.id);
    const ports=related.filter(e=>e.kind==="network.interface"&&
      ["network.ethernet","network.ppp"].includes(e.properties?.mediaKind));
    const addresses=new Map();
    for(const f of state.document.facts)
      if(f.kind==="network.ipv4.address"&&f.kindVersion===1)
        addresses.set(f.ownerId,f.data.address);
    function routeEditor(route){
      const section=document.createElement("fieldset");
      const legend=document.createElement("legend");
      legend.textContent=route?route.data.destination:"Ny statisk IPv4-route";
      section.append(legend);box.append(section);
      function field(label,control){
        const row=document.createElement("label");row.textContent=label;
        control.className="control";row.append(control);section.append(row);return control;
      }
      const destination=field("Destination CIDR",document.createElement("input"));
      destination.value=route?.data.destination??"0.0.0.0/0";
      const nextHop=field("Nästa hopp IPv4",document.createElement("input"));
      nextHop.value=route?.data.nextHop??"";
      const metric=field("Metrik (valfri)",document.createElement("input"));
      Object.assign(metric,{type:"number",min:0,max:65535,step:1,value:route?.data.metric??""});
      const outgoing=field("Utgående gränssnitt",document.createElement("select"));
      outgoing.add(new Option("Välj automatiskt utifrån nästa hopp",""));
      for(const port of ports)
        outgoing.add(new Option(port.id+(addresses.has(port.id)?" · "+addresses.get(port.id):"")+
          (port.properties.adminState==="down"?" · stängd":""),port.id));
      const currentPort=route?.references.find(r=>r.role==="outgoing-interface")?.targetId;
      if(currentPort&&!ports.some(p=>p.id===currentPort))
        outgoing.add(new Option(currentPort+" · befintlig referens",currentPort));
      outgoing.value=currentPort??"";
      action(section,route?"Spara statisk route":"Lägg till statisk route",()=>{
        if(!destination.value.trim()||!nextHop.value.trim()||!metric.reportValidity())
          throw Error("Ange destination, nästa hopp och giltig metrik.");
        const data={destination:destination.value.trim(),nextHop:nextHop.value.trim()};
        if(metric.value!=="")data.metric=metric.valueAsNumber;
        const references=outgoing.value?[{role:"outgoing-interface",targetId:outgoing.value}]:[];
        return changeSource(d=>{
          if(route){
            const target=d.facts.find(f=>f.id===route.id);
            target.data=data;target.references=references;
          }else d.facts.push({id:"ui-route-"+newUuid().replaceAll("-","").slice(0,20),
            kind:routeKind,kindVersion:1,ownerId:source.id,data,references});
        });
      });
      if(route)action(section,"Ta bort statisk route",()=>changeSource(d=>
        applySourceRemoval(d,planSourceRemoval(d,[],[],[route.id]))));
    }
    if(routes.length||["inet.node.inet.StandardHost","inet.node.inet.Router",
        "inet.node.inet.MulticastRouter","inet.node.ospfv2.OspfRouter"].includes(binding?.nedType)){
      paragraph(box,"Statiska rutter: "+routes.length);
      for(const route of routes)routeEditor(route);
      routeEditor(null);
    }
    action(box,"Ta bort enhet",removeModule);
  }
  return editorForNode;
}
