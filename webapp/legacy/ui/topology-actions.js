import {addressChoices} from "../sim-adapter.js";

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
    const kind=window.prompt("Typ: host eller switch?","host");
    if(kind===null)return;
    if(!["host","switch"].includes(kind))throw Error("Typen måste vara host eller switch.");
    const count=kind==="switch"?2:1;
    await changeSource(d=>{
      d.elements.push({
        id,kind:"network.device",
        properties:{binding:{engine:"inet",
          nedType:kind==="switch"?"inet.node.ethernet.EthernetSwitch":"inet.node.inet.StandardHost",
          nedName:"node"+id.replace(/[^A-Za-z0-9]/g,"").slice(0,30),
          gateSizes:{ethg:count},parameters:kind==="switch"?{numEthInterfaces:count}:{}}}
      });
      for(let i=0;i<count;i++)d.elements.push({
        id:id+"-ethg-"+i,kind:"network.interface",parentId:id,
        properties:{mediaKind:"network.ethernet",adminState:"up",
          binding:{gate:"ethg",index:i}}
      });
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
      "native-run-open","native-run-start","native-run-cancel","native-run-observations",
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
