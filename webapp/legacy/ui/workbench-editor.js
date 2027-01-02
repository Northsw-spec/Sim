/* Attach the canvas, inspector, layout and editing controls. */
import {TopologyCanvas} from "../canvas.js";
import {attachSimInspector} from "../sim-inspector.js";
import {attachSimDocumentation} from "../sim-documentation.js";
import {addressChoices} from "../sim-adapter.js";
import {attachLayoutController} from "./layout-controller.js";
import {attachWorkspaceActions} from "./workspace-actions.js";
import {attachTopologyActions} from "./topology-actions.js";
import {attachWorkbenchControls} from "./workbench-controls.js";

export function attachWorkbenchEditor({
  $,state,api,clone,parts,notice,details,getInitializationPromise,
  setInitializationPromise,initializeWorkspace,keyStorageName
}){
  const {workspaceSession,runController,runTimeline}=parts;
  const canvas=new TopologyCanvas($("topology"),{
    onSelect:workspaceSession.select,onPort:workspaceSession.selectPort,
    onMove:workspaceSession.move,onEndMove:workspaceSession.endMove,
    onScale:n=>$("scale-label").textContent=n+" %"
  });
  parts.canvas=canvas;
  const inspector=attachSimInspector({$,state,changeSource:workspaceSession.changeSource,
    select:workspaceSession.select,notice,details,addressChoices,
    historyState:workspaceSession.historyState,undo:workspaceSession.undo,redo:workspaceSession.redo});
  parts.inspector=inspector;
  const documentation=attachSimDocumentation({$,state,drawCurrent:workspaceSession.drawCurrent,
    getCanvas:()=>canvas});
  parts.documentation=documentation;
  documentation.mount();
  const layoutController=attachLayoutController({$,state,getCanvas:()=>canvas,
    getDocumentation:()=>documentation,drawCurrent:workspaceSession.drawCurrent,
    dirty:workspaceSession.dirty,notice,details,
    renderInspector:workspaceSession.renderInspector,getName:()=>state.name});
  parts.layoutController=layoutController;
  const topologyActions=attachTopologyActions({$,state,
    changeSource:workspaceSession.changeSource,select:workspaceSession.select,notice,details});
  parts.topologyActions=topologyActions;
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
  parts.importer=workspaceActions.importer;
  parts.projects=workspaceActions.projects;
  attachWorkbenchControls({
    $,state,api,canvas,workspaceSession,documentation,layoutController,
    topologyActions,runController,runTimeline,details,notice,initializeWorkspace,
    setInitializationPromise,keyStorageName,click
  });
}
