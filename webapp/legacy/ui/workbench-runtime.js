/* Compose YadiLab workbench features behind a small browser entry point. */
import {TopologyCanvas} from "../canvas.js";
import {attachSimRunEvidence} from "../sim-run-evidence.js";
import {attachSimRunController} from "../sim-run-controller.js";
import {attachSimRunTimeline} from "../sim-run-timeline.js";
import {attachSimInspector,boundFactKindsFromCapabilities,boundFactSchemasFromCapabilities} from "../sim-inspector.js";
import {attachSimDocumentation} from "../sim-documentation.js";
import {attachSimFaultLab} from "../sim-fault-lab.js";
import {attachSimKernelReplay} from "../sim-kernel-replay.js";
import {attachSimTraining} from "../sim-training.js";
import {setupWorkspacePanels} from "./workspace-panels.js";
import {attachWorkspaceSession} from "./workspace-session.js";
import {attachLayoutController} from "./layout-controller.js";
import {attachWorkspaceActions} from "./workspace-actions.js";
import {attachTopologyActions} from "./topology-actions.js";
import {attachNativeWorkbench} from "../sim-native-workbench.js";
import {addressChoices} from "../sim-adapter.js";
import {attachWorkbenchControls} from "./workbench-controls.js";

export function createWorkbenchRuntime({
  $,state,api,details,notice,keyStorageName,getInitializationPromise,
  setInitializationPromise,initializeWorkspace
}){
const clone=v=>structuredClone(v);
let canvas;
let importer;
let projects;
let runEvidence;
let runController;
let runTimeline;
let inspector;
let documentation;
let faultLab;
let kernelReplay;
let trainingLab;
let workspaceSession;
let layoutController;
let topologyActions;
let nativeWorkbench;
function bind(){
  setupWorkspacePanels();
  workspaceSession=attachWorkspaceSession({
    $,state,api,clone,getCanvas:()=>canvas,
    getLayoutController:()=>layoutController,
    getFeatures:()=>({projects,importer,kernelReplay,faultLab,runTimeline,nativeWorkbench,trainingLab}),
    getDocumentation:()=>documentation,getInspector:()=>inspector,
    closeMenu:()=>topologyActions?.closeMenu(),details,notice
  });
  nativeWorkbench=attachNativeWorkbench({$,state,api,clone,
    changeSource:workspaceSession.changeSource,details});
  kernelReplay=attachSimKernelReplay({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    getView:()=>state.view,
    highlightPath:relationId=>{
      for(const path of canvas.svg.querySelectorAll("path.network-edge"))
        path.classList.toggle("highlight",path.dataset.linkId===relationId);
    },
    playMarker:(frames,callbacks)=>canvas.playJourney(frames,callbacks),
    stopMarker:()=>canvas.stopJourney(),
    highlight:relationId=>{
      if(!canvas||!state.view)return;
      workspaceSession.drawCurrent(relationId?[relationId]:[]);
    }
  });
  runTimeline=attachSimRunTimeline({$,state,api});
  runEvidence=attachSimRunEvidence({$,state,api,details,
    loadObservedTimeline:runTimeline.loadObservedTimeline,kernelReplay});
  runController=attachSimRunController({$,state,api,clone,details,runEvidence,runTimeline});
  runController.setupRunArchive();
  faultLab=attachSimFaultLab({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    downloadEvidence:runEvidence.downloadProbeEvidence,
    showCableEvidence:kernelReplay.load
  });
  trainingLab=attachSimTraining({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    confirmReplace:()=>!state.dirty||!state.view?.nodes.length||
      window.confirm("Ersätta osparade ändringar med katalogscenariot?"),
    openSource:async (doc,name,epoch,isCurrent)=>{
      const verified=await workspaceSession.validateSource(doc,{positions:{},zoom:1});
      if(epoch!==state.epoch||!isCurrent())
        throw Error("Arbetsytan eller katalogvalet ändrades under scenarioladdning.");
      if(verified.document?.schemaVersion!==3)
        throw Error("Scenariokällan kunde inte valideras som v3.");
      workspaceSession.setSource(verified,name,{saved:false},true);
    },
    downloadEvidence:runEvidence.downloadProbeEvidence
  });
  canvas=new TopologyCanvas($("topology"),{
    onSelect:workspaceSession.select,onPort:workspaceSession.selectPort,
    onMove:workspaceSession.move,onEndMove:workspaceSession.endMove,
    onScale:n=>$("scale-label").textContent=n+" %"
  });
  inspector=attachSimInspector({$,state,changeSource:workspaceSession.changeSource,
    select:workspaceSession.select,notice,details,addressChoices});
  documentation=attachSimDocumentation({$,state,drawCurrent:workspaceSession.drawCurrent,
    getCanvas:()=>canvas});
  documentation.mount();
  layoutController=attachLayoutController({$,state,getCanvas:()=>canvas,
    getDocumentation:()=>documentation,drawCurrent:workspaceSession.drawCurrent,
    dirty:workspaceSession.dirty,notice,details,
    renderInspector:workspaceSession.renderInspector,getName:()=>state.name});
  topologyActions=attachTopologyActions({$,state,
    changeSource:workspaceSession.changeSource,select:workspaceSession.select,notice,details});
  const click=(id,func)=>$(id)?.addEventListener("click",e=>{
    Promise.resolve().then(()=>func(e)).catch(err=>details("Åtgärd avvisad: "+err.message));
  });
  const workspaceActions=attachWorkspaceActions({$,state,api,
    emptyDocument:workspaceSession.emptyDocument,
    validateSource:workspaceSession.validateSource,setSource:workspaceSession.setSource,
    capturePresentation:layoutController.capturePresentation,notice,details,
    getCanvas:()=>canvas,waitForAutoLayout:layoutController.waitForAutoLayout,
    drawCurrent:workspaceSession.drawCurrent,
    getInitializationPromise,
    dirty:workspaceSession.dirty,click
  });
  importer=workspaceActions.importer;
  projects=workspaceActions.projects;
  attachWorkbenchControls({
    $,state,api,canvas,workspaceSession,documentation,layoutController,
    topologyActions,runController,runTimeline,details,notice,initializeWorkspace,
    setInitializationPromise,keyStorageName,click
  });

}

return {
  bind,
  getProjects:()=>projects,
  getWorkspaceSession:()=>workspaceSession,
  getCapabilities:capabilities=>{
    const boundFactKinds=boundFactKindsFromCapabilities(capabilities);
    return {
      factKinds:boundFactKinds,
      factSchemas:boundFactSchemasFromCapabilities(capabilities,boundFactKinds)
    };
  }
};
}
