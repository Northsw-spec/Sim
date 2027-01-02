import {attachVrrp} from "./vrrp.js";
import {attachLacp} from "./lacp.js";
import {attachLldp} from "./lldp.js";
/* Explicit event bindings for the YadiLab workbench. */
export function attachWorkbenchControls({
  $,state,api,canvas,workspaceSession,documentation,layoutController,
  topologyActions,runController,runTimeline,details,notice,initializeWorkspace,
  setInitializationPromise,keyStorageName,click
}){
  click("zoom-in",()=>{canvas.zoom(1.18);workspaceSession.dirty();});
  click("zoom-out",()=>{canvas.zoom(1/1.18);workspaceSession.dirty();});
  click("zoom-fit",()=>{canvas.fit();workspaceSession.dirty();});
  click("layout-preview",()=>layoutController.proposeELK());
  click("layout-apply",layoutController.applyELK);
  click("layout-cancel",()=>{
    layoutController.cancelPreview();workspaceSession.drawCurrent();
    notice("ELK-förhandsvisningen avbröts. Nätverket ändrades inte.");
  });
  click("empty-add",topologyActions.addNode);
  click("add-node",topologyActions.addNode);
  click("add-zone",topologyActions.addZone);
  click("load-example",()=>{
    const control=document.getElementById("training-refresh");
    if(control){control.click();control.scrollIntoView({block:"center"});}
    else details("Övningskatalogen läses här i samma YadiLab-arbetsyta. Ingen annan editor öppnas.");
  });
  click("dhcp-pcap-open",()=>$("dhcp-pcap-dialog").showModal());
  click("dhcp-pcap-close",()=>$("dhcp-pcap-dialog").close());
  click("dhcp-analyze",async()=>{
    const file=$("dhcp-pcap-file").files?.[0];
    if(!file)throw Error("Välj en verklig PCAP-fil innan analys.");
    if(file.size<24||file.size>10*1024*1024)
      throw Error("PCAP måste vara mellan 24 byte och 10 MiB.");
    const button=$("dhcp-analyze"),result=$("dhcp-pcap-result");
    button.disabled=true;result.textContent="Analyserar originalbytes...";
    try{
      const data=new Uint8Array(await file.arrayBuffer());
      let text="";
      for(let offset=0;offset<data.length;offset+=8192)
        text+=String.fromCharCode(...data.slice(offset,offset+8192));
      const report=await api("/api/tools/dhcp-pcap/analyze",{pcapBase64:btoa(text)});
      result.textContent=JSON.stringify(report,null,2);
    }catch(error){result.textContent="Analys avvisad: "+error.message;}
    finally{button.disabled=false;}
  });
  async function openControlProject(model,protocol){
    if(state.busy)throw Error("Vänta tills pågående operation är klar.");
    if(state.dirty&&!window.confirm("Ersätt den osparade arbetsytan med "+protocol+"-labbet?"))return false;
    const epoch=state.epoch;
    state.busy=true;
    try{
      const verified=await workspaceSession.validateSource(model,{positions:{},zoom:1});
      if(epoch!==state.epoch)throw Error("Arbetsytan har ändrats under valideringen.");
      if(!verified.engineCompilable)throw Error(verified.engineBlocker?.message||"Labbet kan inte kompileras.");
      workspaceSession.setSource(verified,protocol+" · native labb",{saved:false});
      details(protocol+"-labbet öppnades som ett separat Sim-projekt. Spara eller kör i motorn.");
      return true;
    }finally{state.busy=false;}
  }
  attachVrrp(state, $("probe-toggle"), api,openControlProject);
  attachLacp(state, $("probe-toggle"), api,openControlProject);
  attachLldp(state, $("probe-toggle"), api,openControlProject);
  click("probe-toggle",()=>{
    const panel=$("probe-panel");panel.hidden=!panel.hidden;
    $("probe-toggle").setAttribute("aria-expanded",String(!panel.hidden));
  });
  $("probe-source").addEventListener("change",()=>{
    const id=$("probe-source").value,port=state.view?.nodes
      .flatMap(n=>n.ports).find(p=>p.id===id);
    $("probe-from-ip").value=port?.ipv4?.split("/")[0]||"";
    $("probe-from-ip-status").textContent=port?.ipv4?
      "Dokumenterad IPv4: "+port.ipv4:"Ingen dokumenterad källadress.";
  });
  click("probe-send",runController.sendProbe);
  click("probe-replay",runTimeline.replayObservedTimeline);
  click("run-trace",documentation.runDocumentedTrace);
  click("run-route-lookup",documentation.runSourceRouteLookup);
  $("topology").addEventListener("contextmenu",topologyActions.showContext);
  document.addEventListener("pointerdown",e=>{
    if(!e.target.closest?.("#canvas-context-menu"))topologyActions.closeMenu();
  });
  document.addEventListener("keydown",e=>{if(e.key==="Escape")topologyActions.closeMenu();});
  window.addEventListener("blur",topologyActions.closeMenu);
  $("local-api-auth-form").addEventListener("submit",async e=>{
    e.preventDefault();
    const key=$("local-api-access-key").value.trim();
    if(!/^[A-Za-z0-9_-]{40,128}$/.test(key)){
      $("local-api-auth-feedback").textContent="Ange fullständig åtkomstnyckel.";return;
    }
    sessionStorage.setItem(keyStorageName,key);
    try{await api("/api/auth/check",{});$("local-api-auth-dialog").close();
      window.dispatchEvent(new Event("sim-authenticated"));
      $("local-api-access-key").value="";
      const pending=initializeWorkspace();
      setInitializationPromise(pending);
      await pending;}
    catch(error){$("local-api-auth-feedback").textContent=error.message;
      sessionStorage.removeItem(keyStorageName);}
  });
  // Pan and wheel-zoom are independent of NetworkDocument facts.
  $("topology").addEventListener("wheel",()=>{
    if(state.document&&!state.preview)workspaceSession.dirty();
  },{passive:true});
  $("topology").addEventListener("pointerup",e=>{
    if(e.button===1&&state.document)workspaceSession.dirty();
  });
  document.addEventListener("toggle",e=>{
    if(e.target.matches?.(".dropdown-card[data-dropdown-card]")&&
        state.document&&!state.restoringLayout)workspaceSession.dirty();
  },true);
  topologyActions.guardUnsupportedActions();
  window.addEventListener("beforeunload",e=>{
    if(!state.dirty)return;
    e.preventDefault();e.returnValue="";
  });
}
