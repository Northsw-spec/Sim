import {addressChoices} from "../sim-adapter.js";
import {newUuid} from "../sim-inspector-contracts.js";

// Keep this authoring menu limited to the reviewed physical node profiles.
const NODE_PROFILES=Object.freeze({
  host:{nedType:"inet.node.inet.StandardHost",ethg:1},
  switch:{nedType:"inet.node.ethernet.EthernetSwitch",ethg:2},
  router:{nedType:"inet.node.inet.Router",ethg:2},
  multicast:{nedType:"inet.node.inet.MulticastRouter",ethg:2},
  ospf:{nedType:"inet.node.ospfv2.OspfRouter",ethg:2},
  ospf6:{nedType:"inet.node.ospfv3.Ospfv3Router",ethg:2},
  hub:{nedType:"inet.node.ethernet.EthernetHub",ethg:2},
  wlan:{nedType:"inet.node.inet.WirelessHost",wlan:true},
  ap:{nedType:"inet.node.wireless.AccessPoint",ethg:1,wlan:true},
  adhoc:{nedType:"inet.node.inet.AdhocHost",wlan:true},
  gpsr:{nedType:"inet.node.gpsr.GpsrRouter",wlan:true},
  dsdv:{nedType:"inet.node.dsdv.DsdvRouter",wlan:true},
  ipv4:{nedType:"inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",module:true},
});

/* Owns topology-specific actions and the fail-closed legacy-control guard. */
export function attachTopologyActions({$,state,changeSource,select,notice,details}){
  function closeMenu(){$("canvas-context-menu").hidden=true;}
  function showContext(e){
    const nodeEl=e.target.closest?.("[data-node-id]");
    if(!nodeEl){closeMenu();return;}
    e.preventDefault();select({type:"node",id:nodeEl.dataset.nodeId});
    const menu=$("canvas-context-menu");menu.replaceChildren();
    const ips=addressChoices(state.document,nodeEl.dataset.nodeId);
    if(!ips.length){
      const button=document.createElement("button");
      button.disabled=true;button.textContent="Ingen dokumenterad IP-adress";
      menu.append(button);
    }
    for(const item of ips){
      const button=document.createElement("button");button.type="button";
      button.textContent="Kopiera IP-adress · "+item.interfaceId+" · "+item.address;
      button.addEventListener("click",async()=>{
        try{await navigator.clipboard.writeText(item.address);
          notice("IP-adress kopierad: "+item.address);}
        catch(ex){notice("Klippbord avvisat: "+ex.message);}
        closeMenu();
      });
      menu.append(button);
    }
    menu.hidden=false;
    const bounds=menu.getBoundingClientRect();
    menu.style.left=Math.max(4,Math.min(e.clientX,innerWidth-bounds.width-8))+"px";
    menu.style.top=Math.max(4,Math.min(e.clientY,innerHeight-bounds.height-8))+"px";
  }
  async function addNode(){
    const id=window.prompt("Nytt ID (bokstäver, siffror, bindestreck), max 128 tecken:");
    if(id===null)return;
    if(!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw Error("Ogiltigt ID.");
    const kind=window.prompt("Typ: host, switch, router, multicast, ospf, ospf6, hub, wlan, ap, adhoc, gpsr, dsdv eller ipv4?","host");
    if(kind===null)return;
    if(!Object.hasOwn(NODE_PROFILES,kind))throw Error("Välj en typ från listan.");
    const profile=NODE_PROFILES[kind];
    let nedPosition;
    if(profile.wlan){
      const xy=window.prompt("Fysisk radioposition x,y (meter, heltal 0–100000; separat från canvas):","180,120");
      if(xy===null)return;
      const match=/^\s*(\d{1,6})\s*,\s*(\d{1,6})\s*$/.exec(xy);
      if(!match||Number(match[1])>100000||Number(match[2])>100000)
        throw Error("Ange en giltig fysisk radioposition.");
      nedPosition={x:Number(match[1]),y:Number(match[2])};
    }
    const gateSizes=Object.fromEntries(["ethg","pppg"].filter(gate=>Object.hasOwn(profile,gate))
      .map(gate=>[gate,profile[gate]]));
    await changeSource(d=>{
      if(d.elements.some(e=>e.id===id)||d.relations.some(r=>r.id===id)||d.facts.some(f=>f.id===id))
        throw Error("ID används redan.");
      if(kind==="ipv4"&&d.elements.some(e=>e.properties?.binding?.nedType===profile.nedType))
        throw Error("Projektet har redan en IPv4-konfigurator.");
      d.elements.push({
        id,kind:profile.module?"network.module":"network.device",
        properties:{binding:{engine:"inet",
          nedType:profile.nedType,
          ...(nedPosition?{nedPosition}:{}),
          gateSizes,parameters:profile.wlan?{numWlanInterfaces:1}:
            kind==="switch"?{numEthInterfaces:profile.ethg}:{}}}
      });
      if(profile.wlan){
        const medium="inet.physicallayer.wireless.ieee80211.packetlevel.Ieee80211ScalarRadioMedium";
        const existing=d.elements.filter(e=>e.properties?.binding?.nedType===medium);
        if(existing.length>1||existing.some(e=>e.properties.binding.nedName!=="radioMedium"||e.parentId))
          throw Error("WLAN kräver en explicit radioMedium på rotnivå.");
        if(!existing.length){
          if(d.elements.some(e=>e.properties?.binding?.nedName==="radioMedium"))
            throw Error("NED-namnet radioMedium används redan.");
          d.elements.push({id:"medium-"+newUuid().replaceAll("-",""),kind:"network.module",
            properties:{binding:{engine:"inet",nedType:medium,nedName:"radioMedium",gateSizes:{},parameters:{}}}});
        }
        d.elements.push({id:"wlan-"+newUuid().replaceAll("-",""),kind:"network.interface",parentId:id,
          properties:{mediaKind:"network.wlan",adminState:"up",binding:{wlanIndex:0}}});
        for(const [path,value] of Object.entries({
          "mobility.typename":"StationaryMobility",
          "mobility.initFromDisplayString":true,
          "mobility.updateFromDisplayString":false,
        }))d.inetOverrides.settings.push({scope:"module",moduleId:id,path,value});
        d.inetOverrides.status="NOT_SEMANTICALLY_BOUND";
      }
      for(const [gate,count] of Object.entries(gateSizes))
        for(let i=0;i<count;i++){
          const preferred=id+"-"+gate+"-"+i;
          const portId=preferred.length<=128&&
            ![...d.elements,...d.relations,...d.facts].some(e=>e.id===preferred)?
            preferred:"port-"+newUuid().replaceAll("-","");
          d.elements.push({
            id:portId,kind:"network.interface",parentId:id,
            properties:{mediaKind:gate==="ethg"?"network.ethernet":"network.ppp",adminState:"up",
              binding:{gate,index:i}}
          });
        }
    });
  }
  async function addZone(){
    const id=window.prompt("ID för nätverksgrupp (inte fysisk kabel eller IP):");
    if(id===null)return;
    if(!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw Error("Ogiltigt ID.");
    await changeSource(d=>d.elements.push({id,kind:"network.group",properties:{}}));
  }
  function guardUnsupportedActions(){
    const supported=new Set([
      "new-project","import-project","export-project","export-xlsx","export-ods",
      "save-project","open-project","layout-preview","layout-apply","layout-cancel",
      "toggle-dropdowns","zoom-in","zoom-out","zoom-fit",
      "probe-toggle","probe-send","probe-replay","run-trace","run-route-lookup",
      "run-archive-refresh","training-refresh","training-load","training-run-reference",
      "training-assess","add-node","add-zone","empty-add","load-example",
      "dhcp-pcap-open","dhcp-pcap-close","dhcp-analyze",
      "native-root-open","native-root-save","native-root-close",
      "native-run-open","native-run-start","native-run-cancel","native-run-refresh","native-run-observations",
      "native-run-evidence","native-live-step","native-live-inspect",
      "native-live-resume","native-live-stop","local-api-auth-submit",
      "preview-close","external-close","preview-tables","preview-choose",
      "external-import","external-inspect-files","external-add-view",
      "external-plan-button","external-candidate-button","external-apply",
      "preview-documentation-build","preview-documentation-approve",
      "preview-continue-to-import","documentation-reset","documentation-toggle-edit",
      "documentation-probe-open","documentation-probe-send","documentation-probe-clear",
      "documentation-walk-play","documentation-walk-stop"
    ]);
    document.addEventListener("click",e=>{
      const button=e.target.closest?.("button,a");
      if(!button||!button.id||supported.has(button.id))return;
      if(button.closest?.("#inspector"))return;
      e.preventDefault();
      details("UI-kontrollen '"+button.textContent.trim()+"' finns från legacy. "
        +"Sim saknar ännu verifierad INET-bindning för detta arbetsflöde; "
        +"ingen förenklad Python-simulering körs.");
    },true);
  }
  return {closeMenu,showContext,addNode,addZone,guardUnsupportedActions};
}
