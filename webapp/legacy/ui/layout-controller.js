import {computeElkPreview} from "../features/layout/elk.js";
import {projectFromV3,positionsFromProjection,documentationGridLayout} from "../sim-adapter.js";

/* Owns disposable layout previews and the ordering of automatic imported layouts. */
export function attachLayoutController({
  $,state,getCanvas,getDocumentation,drawCurrent,dirty,notice,details,
  renderInspector,getName
}){
  const canvas=()=>getCanvas();
  const documentation=()=>getDocumentation?.();
  let pendingAutoLayout=null;

  function cancelPreview(){
    state.abort?.abort();state.abort=null;
    state.preview=null;$("layout-controls").hidden=true;
    $("layout-apply").disabled=true;
    $("layout-cancel").disabled=true;
  }
  function capturePresentation(){
    if(!state.document)return;
    state.layout.pan={...canvas().view};
    state.layout.panelStates=[...document.querySelectorAll(
      '.dropdown-card[data-dropdown-card="true"]')].map(e=>e.open);
  }
  function restorePresentation(){
    const cards=[...document.querySelectorAll('.dropdown-card[data-dropdown-card="true"]')];
    if(Array.isArray(state.layout.panelStates)&&
        state.layout.panelStates.length===cards.length){
      state.restoringLayout=true;
      cards.forEach((card,i)=>{card.open=state.layout.panelStates[i];});
      state.restoringLayout=false;
    }
    if(state.layout.pan){
      canvas().view={...state.layout.pan};
      canvas().zoomOutLimit=Math.max(9000,canvas().view.w*1.5);
      canvas().setView();
    }else canvas().fit();
  }
  async function proposeELK({automatic=false}={}){
    if(state.busy||!state.view?.nodes.length)return;
    if(documentation()?.isDocumentationMode()){
      const epoch=state.epoch,before=JSON.stringify(state.document);
      cancelPreview();
      try{
        const layout=documentationGridLayout(state.document);
        if(epoch!==state.epoch||before!==JSON.stringify(state.document))
          throw Error("Föråldrad dokumentationslayout avvisades.");
        const project=projectFromV3(state.document,layout,getName()).project;
        state.preview={project,paths:{},nodeCount:project.nodes.length,
          linkCount:project.links.length,documentationOnly:true};
        $("layout-controls").hidden=false;
        $("layout-cancel").disabled=false;
        $("layout-apply").disabled=false;
        $("layout-status").textContent="Zonindelad källöversikt: "+
          project.nodes.length+" noder och "+project.links.length+
          " dokumenterade samband. Endast vyplacering ändras.";
        if(automatic)applyELK();
        else{
          canvas().setData(state.view,state.selected,state.pending,[],
            {project,paths:{},preview:true});
          canvas().fit();
        }
      }catch(error){details("Översiktslayout avvisades: "+error.message);}
      return;
    }
    const epoch=state.epoch,before=JSON.stringify(state.document);
    const layout=state.view;
    cancelPreview();
    state.abort=new AbortController();
    const signal=state.abort.signal;
    $("layout-controls").hidden=false;
    $("layout-cancel").disabled=false;
    $("layout-status").textContent="ELK beräknar tvåstegslayout med fasta portar…";
    notice("ELK körs i lokal Web Worker, inte i nätverksmotorn.");
    try{
      const preview=await computeElkPreview(layout,{
        workerUrl:"/legacy/vendor/elk-worker.js",timeoutMs:60000,signal
      });
      if(epoch!==state.epoch||before!==JSON.stringify(state.document)||signal.aborted)
        throw Error("En äldre ELK-layout avvisades efter dokumentändring.");
      state.preview=preview;
      $("layout-status").textContent="ELK-förhandsvisning: "+preview.nodeCount+
        " noder, "+preview.linkCount+" ortogonala kablar. Kontrollera placeringen.";
      $("layout-apply").disabled=false;
      if(automatic){
        applyELK();
        notice("Automatisk ELK-layout tillämpad efter källvaliderad import.");
      }else{
        canvas().setData(layout,state.selected,state.pending,[],
          {project:preview.project,paths:preview.paths,preview:true});
        canvas().fit();
      }
    }catch(e){
      if(signal.aborted)return;
      $("layout-status").textContent="ELK avvisad: "+e.message;
      $("layout-apply").disabled=true;
      details("ELK-layout är inte verifierad: "+e.message);
    }finally{if(state.abort?.signal===signal)state.abort=null;}
  }
  function applyELK(){
    if(state.busy){notice("Vänta tills pågående ändring är klar.");return;}
    if(!state.preview)return;
    state.view=state.preview.project;
    const paths=state.preview.paths;
    const documentationPreview=state.preview.documentationOnly===true;
    state.layout={...state.layout,...positionsFromProjection(
      state.view,state.document,state.layout.zoom),
      routes:Object.fromEntries(state.view.links.filter(l=>
        paths[l.id]&&!l.documentationOnly).map(l=>[
        l.id,{sourcePortId:l.a.port,targetPortId:l.b.port,
          documentId:state.document.id,layoutVersion:"elkjs-0.13.0",
          path:paths[l.id]}
      ]))};
    state.preview=null;
    $("layout-controls").hidden=true;
    canvas().setData(state.view,state.selected,state.pending,[],
      {project:state.view,paths,preview:false});
    canvas().fit();dirty();renderInspector();
    if(documentationPreview)
      notice("Endast dokumentationslayouten omordnades, ingen motorfakta ändrades.");
  }
  function queueAutoLayout(){
    const pending=Promise.resolve(proposeELK({automatic:true}));
    pendingAutoLayout=pending;
    const clear=()=>{if(pendingAutoLayout===pending)pendingAutoLayout=null;};
    pending.then(clear,clear);
  }
  function waitForAutoLayout(){return pendingAutoLayout||Promise.resolve();}

  return {cancelPreview,capturePresentation,restorePresentation,
    proposeELK,applyELK,queueAutoLayout,waitForAutoLayout};
}
