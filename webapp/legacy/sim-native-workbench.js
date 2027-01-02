/* Native OMNeT++/INET product controls in the sole YadiLab v3 workbench.
 * All network facts come from the canonical source; none are simulated here.
 */
export function attachNativeWorkbench({$,state,api,clone,changeSource,details}) {
  const toolbar=document.querySelector(".canvas-toolbar .canvas-tools");
  const button=(id,label,parent=toolbar)=>{
    const b=document.createElement("button");b.type="button";b.id=id;
    b.className="btn btn-small btn-outline";b.textContent=label;parent.append(b);return b;
  };
  if(!toolbar)throw Error("YadiLab toolbar saknas.");
  const rootOpen=button("native-root-open","Native NED-rot");
  const runOpen=button("native-run-open","Kör verklig INET");
  const root=document.createElement("dialog");root.id="native-root-dialog";
  root.setAttribute("aria-label","Välj explicit native INET-nätverksrot");
  root.innerHTML=[
    "<h3>Native NED-nätverksrot · NetworkDocument v3</h3>",
    "<p>En native rot kräver en tom v3-graf. NED-källschema är inte bevis för paketleverans.</p>",
    "<label>INET-nätverkstyp<select id='native-root-type' class='control'></select></label>",
    "<label>Rotparametrar (JSON-objekt)<textarea id='native-root-parameters' class='control' rows='3'></textarea></label>",
    "<label>Modulparametrar (JSON-objekt)<textarea id='native-root-modules' class='control' rows='3'></textarea></label>",
    "<label>Versionsbundna root-applikationer (JSON-lista)<textarea id='native-root-applications' class='control' rows='3'></textarea></label>",
    "<button id='native-root-save' type='button'>Validera och spara i v3</button>",
    "<button id='native-root-close' type='button'>Stäng</button>",
    "<p id='native-root-status' role='status'></p>"
  ].join("");
  document.body.append(root);
  const panel=document.createElement("section");panel.id="native-run-panel";
  panel.className="panel-section";panel.hidden=true;
  panel.innerHTML=[
    "<h3>Verklig OMNeT++/INET · v3</h3>",
    "<p>ENGINE_TESTED är konstruktion, inte verifierad leverans. Beteende kräver verifierad råevidens och assertioner.</p>",
    "<label><input id='native-run-interactive' type='checkbox'> Starta med native paus/steg/inspektion</label>",
    "<label>Oberoende förväntningar · JSON schemaVersion 1 (valfritt)<textarea id='native-run-expectations' class='control' rows='4' spellcheck='false'></textarea></label>",
    "<p>Lämna tomt för ENGINE_TESTED. Förväntningar härleds aldrig från resultat; en källändring rensar dem.</p>",
    "<button id='native-run-start' type='button'>Starta native-körning</button>",
    "<button id='native-run-cancel' type='button' disabled>Avbryt native-körning</button>",
    "<button id='native-run-refresh' type='button' disabled>Uppdatera motorstatus</button>",
    "<p id='native-run-status' role='status'></p>",
    "<div id='native-live-controls' hidden></div>",
    "<pre id='native-run-detail'></pre>",
    "<button id='native-run-observations' type='button' disabled>Visa verifierade vektorer</button>",
    "<button id='native-run-evidence' type='button' disabled>Hämta originalråevidens</button>",
    "<pre id='native-run-observed'></pre>"
  ].join("");
  document.querySelector(".canvas-column").append(panel);
  const on=(id,fn)=>$(id).addEventListener("click",()=>Promise.resolve().then(fn)
    .catch(error=>details("Åtgärd avvisad: "+error.message)));
  const terminal=new Set(["ENGINE_TESTED","SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED",
    "CUSTOM_ASSERTIONS_FAILED","ENGINE_ERROR","INVALID_MODEL","TIMEOUT",
    "NOT_OBSERVABLE","RESOURCE_LIMIT","INTERRUPTED","CANCELLED",
    "SCENARIO_REJECTED","REPAIR_OUTCOME_FAILED","REPAIR_OUTCOME_PASSED"]);
  const observable=new Set(["ENGINE_TESTED","SCENARIO_VERIFIED","CUSTOM_ASSERTIONS_PASSED",
    "CUSTOM_ASSERTIONS_FAILED","SCENARIO_REJECTED","REPAIR_OUTCOME_FAILED","REPAIR_OUTCOME_PASSED"]);
  let active=null,submitting=false,timer=null;
  const current=t=>t===active&&state.epoch===t.epoch&&
    JSON.stringify(state.document)===t.fingerprint;
  async function rootEditor(){
    const epoch=state.epoch,original=JSON.stringify(state.document);
    const response=await api("/api/models?kind=network&contextStatus=SOURCE_SCHEMA_READY&limit=100");
    if(state.epoch!==epoch||JSON.stringify(state.document)!==original)return;
    const select=$("native-root-type");
    select.replaceChildren(new Option("Genererat nätverk från v3-graf",""));
    for(const entry of response.items||[])if(entry.classification?.contextCoverage?.some(
        x=>x.context==="simulation_root"&&x.status==="SOURCE_SCHEMA_READY"))
      select.append(new Option(entry.type,entry.type));
    const value=state.document.simulation.nativeRoot||{};
    select.value=value.nedType||"";
    const applications=value.applications||[];
    for(const [id,body] of [["native-root-parameters",value.parameters||{}],
      ["native-root-modules",value.moduleParameters||{}],
      ["native-root-applications",applications]])
      $(id).value=JSON.stringify(body,null,2);
    $("native-root-status").textContent="";root.showModal();
  }
  function parse(id,array=false){
    const value=JSON.parse($(id).value.trim());
    if(array?!Array.isArray(value):!value||Array.isArray(value)||typeof value!=="object")
      throw Error("Fel JSON-typ i "+id);
    return value;
  }
  on("native-root-open",rootEditor);
  on("native-root-close",()=>root.close());
  on("native-root-save",async()=>{
    try{
      const nedType=$("native-root-type").value;
      const parameters=parse("native-root-parameters"),moduleParameters=parse("native-root-modules"),
        applications=parse("native-root-applications",true);
      await changeSource(document=>{
        if(!nedType){delete document.simulation.nativeRoot;return;}
        if(document.elements.length||document.relations.length||document.facts.length)
          throw Error("Native rot kräver tom v3-graf. Befintliga fakta raderas inte.");
        if(document.inetOverrides.settings.length)
          throw Error("Native rot kan inte kombineras med fria INI-expertinställningar.");
        document.simulation.nativeRoot={nedType,modelContract:"inet-ast-4.7.0",
          parameters,moduleParameters,applications};
      });
      root.close();
    }catch(error){$("native-root-status").textContent=error.message;}
  });
  runOpen.addEventListener("click",()=>{panel.hidden=!panel.hidden;});
  function displayRun(record){
    const proof=globalThis.SimRunProof?.describe(record.status,record.manifest||null)||
      {level:"NOT_VERIFIED",text:"Ingen verifierad leverans."};
    $("native-run-status").textContent="INET: "+record.status+" · "+proof.level;
    $("native-run-detail").textContent=JSON.stringify({
      id:record.id,status:record.status,proofLevel:proof.level,
      proofExplanation:proof.text,verificationStatus:record.verificationStatus||null,
      runId:record.manifest?.runId||null,
      documentRevision:record.manifest?.documentRevision??null,
      assertionCount:record.manifest?.assertionCount??null,
      expectationsSha256:record.manifest?.expectationsSha256||null,
      error:record.error||null
    },null,2);
  }
  async function poll(token){
    if(!current(token)||token.polling)return;
    if(timer!==null)clearTimeout(timer);timer=null;
    token.polling=true; $("native-run-refresh").disabled=true;
    try{
      const record=await api("/api/runs/"+token.id);
      if(!current(token))return;
      if(record.id!==token.id||typeof record.status!=="string")
        throw Error("Körningssvar har fel identitet.");
      displayRun(record);
      if(token.controlToken&&!terminal.has(record.status)){
        const live=await api("/api/runs/"+token.id+"/live");
        if(!current(token))return;
        if(live.runId!==token.id||live.documentId!==state.document.id)
          throw Error("Native-ögonblicksbild saknar källbindning.");
        token.live=live;
        const buttons=$("native-live-controls");buttons.hidden=false;buttons.replaceChildren();
        const allowed=Array.isArray(live.commands)?live.commands:[];
        for(const command of ["step","inspect","resume","stop"]){
          const b=button("native-live-"+command,command,buttons);
          b.disabled=!allowed.includes(command)||live.pending;
          b.onclick=()=>liveCommand(token,command).catch(e=>details(e.message));
        }
        $("native-run-observed").textContent=JSON.stringify({
          state:live.state,sequence:live.observation?.sequence||0,
          networkInspection:live.networkInspection,nodes:live.nodes||[],
          observation:live.observation
        },null,2);
      }
      token.pollErrors=0;
      if(terminal.has(record.status)){
        token.running=false;
        $("native-run-cancel").disabled=true;
        $("native-run-observations").disabled=!observable.has(record.status);
        $("native-run-observations").textContent=token.controlLab?
          "Visa verifierade kontrollportar":"Visa verifierade vektorer";
        $("native-run-refresh").disabled=true;
        $("native-run-evidence").disabled=false;
        $("native-run-expectations").disabled=false;
        $("native-run-start").disabled=false;
      }else timer=setTimeout(()=>{timer=null;void poll(token);},800);
    }catch(error){
      if(current(token)){
        // A transport failure is not proof that the backend run stopped.
        // Keep its identity/cancellation controls and retry briefly, then
        // allow a user-triggered refresh without submitting a duplicate run.
        token.pollErrors=(token.pollErrors||0)+1;
        $("native-run-status").textContent="Motorstatus inte verifierad: "+error.message+
          " · Körnings-ID "+token.id;
        if(token.pollErrors<=3)timer=setTimeout(()=>{timer=null;void poll(token);},1000*token.pollErrors);
        $("native-run-refresh").disabled=false;
      }
    }finally{
      token.polling=false;
      if(current(token)&&token.running)$("native-run-refresh").disabled=false;
    }
  }
  async function liveCommand(token,command){
    if(!current(token)||!token.controlToken||!token.live||
       !token.live.commands?.includes(command)||token.live.pending)return;
    const sequence=token.live.observation?.sequence;
    if(!Number.isInteger(sequence))throw Error("Native observationssekvens saknas.");
    token.live={...token.live,pending:true,commands:[]};
    const receipt=await api("/api/runs/"+token.id+"/live",{
      command,sequence,controlToken:token.controlToken});
    if(current(token)&&receipt.runId!==token.id)throw Error("Fel kvittoidentitet.");
    if(current(token))await poll(token);
  }
  on("native-run-start",async()=>{
    if(active&&!current(active)){active=null;if(timer!==null)clearTimeout(timer);timer=null;}
    if(submitting||active?.running)return;
    if(state.document?.schemaVersion!==3)throw Error("Endast v3 kan köras.");
    if(!/^[a-f0-9]{64}$/.test(state.sourceDocumentSha256||""))
      throw Error("Verifierad källidentitet saknas.");
    submitting=true;$("native-run-start").disabled=true;
    const epoch=state.epoch,document=clone(state.document),fingerprint=JSON.stringify(document);
    const sourceSha=state.sourceDocumentSha256;
    const controlLab=document.elements.some(e=>e.properties?.binding?.nedType==="sim.observers.SimControlPort");
    const interactive=$("native-run-interactive").checked;
    const expectationsText=$("native-run-expectations").value.trim();
    let expectations=null;
    try{
      if(expectationsText){
        expectations=JSON.parse(expectationsText);
        if(!expectations||typeof expectations!=="object"||Array.isArray(expectations)||
           expectations.schemaVersion!==1||!Array.isArray(expectations.assertions)||
           (!expectations.assertions.length&&
            !(Array.isArray(expectations.logContains)&&expectations.logContains.length)))
          throw Error("Ange minst en explicit scalar- eller logassertion; lämna tomt för ENGINE_TESTED.");
      }
      $("native-run-expectations").disabled=true;
      const request={document,...(interactive?{interactive:true}:{})};
      if(expectations)request.expectations=expectations;
      const receipt=await api("/api/runs",request);
      if(state.epoch!==epoch||JSON.stringify(state.document)!==fingerprint)return;
      if(!/^[a-f0-9]{32}$/.test(receipt.id||"")||receipt.status!=="QUEUED")
        throw Error("Ogiltigt kökvitto från native-motorn.");
      active={id:receipt.id,epoch,fingerprint,sourceSha,controlLab,running:true,expectationsText,
        controlToken:receipt.controlToken||null,live:null};
      $("native-run-status").textContent="Köad INET-körning; beteende inväntar verifierad råevidens.";
      $("native-run-cancel").disabled=false;
      $("native-run-observations").disabled=true;
      $("native-run-refresh").disabled=true;
      $("native-run-evidence").disabled=true;
      $("native-run-observed").textContent="";
      await poll(active);
    }catch(error){
      $("native-run-expectations").disabled=false;
      if(state.epoch===epoch)$("native-run-status").textContent="Motorstart avvisad: "+error.message;
    }
    finally{
      submitting=false;
      if(!active?.running){
        $("native-run-expectations").disabled=false;
        $("native-run-start").disabled=false;
      }
    }
  });
  $("native-run-expectations").addEventListener("input",()=>{
    if(active&&!active.running&&active.expectationsText!==$("native-run-expectations").value.trim()){
      active=null;
      if(timer!==null)clearTimeout(timer);
      timer=null;
      $("native-run-observations").disabled=true;
      $("native-run-evidence").disabled=true;
      $("native-run-detail").textContent="";
      $("native-run-observed").textContent="";
      $("native-run-status").textContent="Verifieraren ändrades; tidigare evidens hör till föregående assertions.";
    }
  });
  on("native-run-refresh",()=>{const token=active;if(token&&current(token)&&token.running)return poll(token);});
  on("native-run-cancel",async()=>{
    const token=active;if(!token||!current(token)||!token.running)return;
    await api("/api/runs/"+token.id+"/cancel",{});
    if(current(token))$("native-run-status").textContent="Avbrott begärt; kräver bekräftelse från motorn.";
  });
  on("native-run-observations",async()=>{
    const token=active;if(!token||!current(token)||token.running)return;
    const result=await api("/api/runs/"+token.id+(token.controlLab?"/control-ports":"/observations"));
    if(!current(token))return;
    if(result.runId!==token.id||result.sourceDocumentSha256!==token.sourceSha||
       !/^[a-f0-9]{64}$/.test(result.manifestSha256||""))
      throw Error("Observation saknar verifierad källbindning.");
    $("native-run-observed").textContent=JSON.stringify(result,null,2);
  });
  on("native-run-evidence",async()=>{
    const token=active;if(!token||!current(token)||token.running)return;
    const archive=await api.download("/api/runs/"+token.id+"/evidence");
    if(!current(token))throw Error("Dokumentet ändrades medan originalråevidensen hämtades.");
    if(!archive.size)throw Error("Native-evidensarkivet är tomt.");
    const href=URL.createObjectURL(archive);
    const download=document.createElement("a");
    download.href=href;
    download.download="sim-native-evidence-"+token.id+".tar.gz";
    document.body.append(download);
    download.click();
    download.remove();
    setTimeout(()=>URL.revokeObjectURL(href),1200);
  });
  return {reset(){
    // A changed source invalidates every pending response and source-bound
    // raw observation. Existing backend runs continue independently.
    if(timer!==null)clearTimeout(timer);
    timer=null;active=null;submitting=false;
    $("native-run-start").disabled=false;
    $("native-run-cancel").disabled=true;
    $("native-run-expectations").disabled=false;
    $("native-run-expectations").value="";
    $("native-run-observations").disabled=true;
    $("native-run-observations").textContent="Visa verifierade vektorer";
    $("native-run-refresh").disabled=true;
    $("native-run-evidence").disabled=true;
    $("native-run-detail").textContent="";
    $("native-run-observed").textContent="";
    $("native-live-controls").replaceChildren();
    $("native-live-controls").hidden=true;
    $("native-run-status").textContent="Källdokumentet ändrades. Tidigare native-resultat hör till den gamla revisionen.";
  }};
}
