/* Compose the YadiLab workbench behind a small browser entry point. */
import {boundFactKindsFromCapabilities,boundFactSchemasFromCapabilities} from "../sim-inspector.js";
import {setupWorkspacePanels} from "./workspace-panels.js";
import {attachWorkspaceSession} from "./workspace-session.js";
import {attachWorkbenchExecution} from "./workbench-execution.js";
import {attachWorkbenchEditor} from "./workbench-editor.js";

export function createWorkbenchRuntime({
  $,state,api,details,notice,keyStorageName,getInitializationPromise,
  setInitializationPromise,initializeWorkspace
}){
  const clone=v=>structuredClone(v);
  const parts={};
  function bind(){
    setupWorkspacePanels();
    parts.workspaceSession=attachWorkspaceSession({
      $,state,api,clone,getCanvas:()=>parts.canvas,
      getLayoutController:()=>parts.layoutController,
      getFeatures:()=>({
        projects:parts.projects,importer:parts.importer,kernelReplay:parts.kernelReplay,
        faultLab:parts.faultLab,runTimeline:parts.runTimeline,
        nativeWorkbench:parts.nativeWorkbench,trainingLab:parts.trainingLab
      }),
      getDocumentation:()=>parts.documentation,getInspector:()=>parts.inspector,
      closeMenu:()=>parts.topologyActions?.closeMenu(),details,notice
    });
    attachWorkbenchExecution({
      $,state,api,clone,details,workspaceSession:parts.workspaceSession,
      getCanvas:()=>parts.canvas,parts
    });
    attachWorkbenchEditor({
      $,state,api,clone,parts,notice,details,getInitializationPromise,
      setInitializationPromise,initializeWorkspace,keyStorageName
    });
  }
  return {
    bind,
    getProjects:()=>parts.projects,
    getWorkspaceSession:()=>parts.workspaceSession,
    getCapabilities:capabilities=>{
      const boundFactKinds=boundFactKindsFromCapabilities(capabilities);
      return {
        factKinds:boundFactKinds,
        factSchemas:boundFactSchemasFromCapabilities(capabilities,boundFactKinds)
      };
    }
  };
}
