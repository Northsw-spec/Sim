/* Attach native execution, evidence and training to the workspace. */
import {attachNativeWorkbench} from "../sim-native-workbench.js";
import {attachSimKernelReplay} from "../sim-kernel-replay.js";
import {attachSimRunTimeline} from "../sim-run-timeline.js";
import {attachSimRunEvidence} from "../sim-run-evidence.js";
import {attachSimRunController} from "../sim-run-controller.js";
import {attachSimFaultLab} from "../sim-fault-lab.js";
import {attachSimTraining} from "../sim-training.js";

export function attachWorkbenchExecution({$,state,api,clone,details,workspaceSession,getCanvas,parts}){
  const nativeWorkbench=parts.nativeWorkbench=attachNativeWorkbench({$,state,api,clone,
    changeSource:workspaceSession.changeSource,details});
  const kernelReplay=parts.kernelReplay=attachSimKernelReplay({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    getView:()=>state.view,
    highlightPath:relationId=>{
      for(const path of getCanvas().svg.querySelectorAll("path.network-edge"))
        path.classList.toggle("highlight",path.dataset.linkId===relationId);
    },
    playMarker:(frames,callbacks)=>getCanvas().playJourney(frames,callbacks),
    stopMarker:()=>getCanvas().stopJourney(),
    highlight:relationId=>{
      if(!getCanvas()||!state.view)return;
      workspaceSession.drawCurrent(relationId?[relationId]:[]);
    }
  });
  const runTimeline=parts.runTimeline=attachSimRunTimeline({$,state,api});
  const runEvidence=parts.runEvidence=attachSimRunEvidence({$,state,api,details,
    loadObservedTimeline:runTimeline.loadObservedTimeline,kernelReplay});
  const runController=parts.runController=attachSimRunController({$,state,api,clone,details,runEvidence,runTimeline});
  runController.setupRunArchive();
  const faultLab=parts.faultLab=attachSimFaultLab({
    api,
    getDocument:()=>state.document,
    getEpoch:()=>state.epoch,
    getSourceSha:()=>state.sourceDocumentSha256,
    downloadEvidence:runEvidence.downloadProbeEvidence,
    showCableEvidence:kernelReplay.load
  });
  const trainingLab=parts.trainingLab=attachSimTraining({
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
}
