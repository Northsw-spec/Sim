/* Catalogue-bound training UI. Sim's native OMNeT++/INET runner is the ONLY
   simulation/grading authority. Passing outcome != causal fault diagnosis. */
const DONE=new Set(["SCENARIO_VERIFIED","SCENARIO_REJECTED","REPAIR_OUTCOME_PASSED",
  "REPAIR_OUTCOME_FAILED","CUSTOM_ASSERTIONS_PASSED","CUSTOM_ASSERTIONS_FAILED",
  "ENGINE_TESTED","ENGINE_ERROR","INVALID_MODEL","TIMEOUT","NOT_OBSERVABLE",
  "CANCELLED","RESOURCE_LIMIT","INTERRUPTED"]);
function make(tag,text,cls){
  const n=document.createElement(tag);if(text!==undefined)n.textContent=text;
  if(cls)n.className=cls;return n;
}
function graphFingerprint(doc){
  return doc?.schemaVersion===3?JSON.stringify([doc.elements,doc.relations,
    doc.facts,doc.simulation,doc.inetOverrides]):null;
}
export function scenarioStatusLabel(status){
  if(status==="ENGINE_REVALIDATION_REQUIRED")
    return "Ingen körning sparad i katalogen";
  return "Okänd katalogstatus";
}
export function hasV3RepairPolicy(item){
  return item?.repairPolicy?.schemaVersion===2&&
    typeof item.repairExpectations==="string"&&item.repairExpectations.length>0;
}
export function canAssessRepair(item,active,isEdited,busy){
  return !busy&&!!item&&!!active&&active.id===item.id&&isEdited&&
    hasV3RepairPolicy(item);
}
export function attachSimTraining({api,getDocument,getEpoch,openSource,confirmReplace,downloadEvidence}){
  let items=[],active=null,baseline=null,sequence=0,loadingScenarioId=null,busy=false;
  const section=make("section",undefined,"panel-section");
  section.id="training-workbench";
  const title=make("h4","Träningsscenarier · verklig INET-bedömning");
  const help=make("p","Katalogstatusen är metadata, inte ett aktuellt motorresultat. "+
    "Native CI-bevis lagras separat från katalogposten. Kör en oförändrad "+
    "INET-referens för ett färskt motorutfall. Ett godkänt utfall styrker inte "+
    "automatiskt korrekt diagnos.","muted tiny");
  const refresh=make("button","Läs scenariokatalog","btn btn-outline");
  refresh.id="training-refresh";refresh.type="button";
  const label=make("label","Välj katalogscenario");
  const select=make("select",undefined,"control");select.id="training-scenario";
  label.append(select);
  const info=make("div","Ingen katalog laddad.","trace-result");
  info.id="training-description";
  const actions=make("div",undefined,"session-actions");
  const load=make("button","Öppna som v3-nätverk","btn btn-soft");
  load.id="training-load";load.type="button";load.disabled=true;
  const reference=make("button","Kör oförändrad INET-referens","btn btn-outline");
  reference.id="training-run-reference";reference.type="button";reference.disabled=true;
  const assess=make("button","Pröva ändrat utfall i INET","btn btn-outline");
  assess.id="training-assess";assess.type="button";assess.disabled=true;
  actions.append(load,reference,assess);
  const status=make("p","Inga katalogbundna körningar startade.","trace-result");
  status.id="training-run-status";status.setAttribute("role","status");
  const evidence=make("div");evidence.id="training-run-evidence";
  section.append(title,help,refresh,label,info,actions,status,evidence);
  document.getElementById("probe-panel").append(section);
  const chosen=()=>items.find(s=>s.id===select.value)||null;
  const edited=()=>{
    if(!active)return false;
    const doc=getDocument(),fingerprint=graphFingerprint(doc);
    return doc?.id===active.sourceId&&fingerprint!==null&&fingerprint!==baseline;
  };
  function show(){
    const item=chosen();load.disabled=!item||busy;reference.disabled=!item||busy;
    const changed=edited();
    assess.disabled=!canAssessRepair(item,active,changed,busy);
    info.replaceChildren();
    if(!item){info.textContent="Välj ett katalogscenario.";return;}
    info.append(make("p",item.title+" · "+item.category+" · nivå "+
      item.difficulty+" · "+scenarioStatusLabel(item.status)),
      make("p","Incident: "+item.incident),
      make("p","Uppdrag: "+item.task));
    if(item.repairPolicy&&!hasV3RepairPolicy(item))info.append(make("p",
      "Reparationspolicyn saknar en stödd versionsbunden v3-struktur. "+
      "Scenariot kan öppnas och referensköras, men inte repareras i UI:t.",
      "muted tiny"));
    else if(hasV3RepairPolicy(item))info.append(make("p",
      "Katalogbunden v3-reparation: ändringarna kontrolleras mot policyns "+
      "uttryckliga struktur och separat mot INET-assertionerna.","muted tiny"));
    if(active?.id===item.id)info.append(make("p",changed?
      "Ett innehållsligt v3-dokument är ändrat och kan prövas mot katalogens "+
      "strukturella reparationspolicy.":
      "Ingen innehållslig källändring: enbart zoom/revision/layout "+
      "räknas inte som reparation.","muted tiny"));
  }
  function invalidate(){
    sequence++;busy=false;evidence.replaceChildren();
    status.textContent="Tidigare körningsstatus hör till en annan arbetsyterevision.";
  }
  function onWorkspaceChange(doc,continuation=false){
    // Opening the exact catalogue document intentionally changes the epoch.
    // Preserve this load token, while still invalidating unrelated edits.
    if(!continuation&&loadingScenarioId===doc?.id){
      active=null;baseline=null;evidence.replaceChildren();show();return;
    }
    invalidate();
    if(!continuation||!active||doc?.id!==active.sourceId){
      active=null;baseline=null;
    }
    show();
  }
  select.addEventListener("change",()=>{
    if(active&&active.id!==select.value){active=null;baseline=null;}
    // An in-flight result may belong to a different catalogue choice.
    invalidate();show();
  });
  refresh.addEventListener("click",async()=>{
    if(busy)return;
    const token=++sequence;refresh.disabled=true;
    info.textContent="Läser Sims scenariokatalog…";
    try{
      const data=await api("/api/scenarios");
      if(token!==sequence)return;
      if(!Array.isArray(data.items)||data.items.length>100||
        data.items.some(x=>!x||!/^[a-zA-Z0-9_-]{1,128}$/.test(x.id)||
          typeof x.title!=="string"||typeof x.incident!=="string"||
          typeof x.task!=="string"||typeof x.status!=="string"))
        throw Error("Katalogen uppfyller inte Sims kontrakt.");
      items=data.items;
      const previous=select.value;select.replaceChildren();
      for(const item of items){
        const option=make("option",item.title);option.value=item.id;
        select.append(option);
      }
      if(items.some(x=>x.id===previous))select.value=previous;
      status.textContent=String(data.statusNote||"Katalogen har inte körts.");
      show();
    }catch(error){info.textContent="Katalogfel: "+error.message;
    }finally{refresh.disabled=false;}
  });
  load.addEventListener("click",async()=>{
    if(busy)return;
    const item=chosen();if(!item||!confirmReplace())return;
    const epoch=getEpoch(),token=++sequence;
    busy=true;show();
    try{
      const result=await api("/api/scenarios/"+item.id+"/document");
      if(epoch!==getEpoch()||token!==sequence)return;
      const doc=result.document;
      if(doc?.schemaVersion!==3)
        throw Error("Detta äldre katalogscenario stöds inte utan en verifierad v3-källa.");
      loadingScenarioId=doc.id;
      await openSource(doc,item.title,epoch,()=>token===sequence);
      if(token!==sequence)return;
      active={id:item.id,sourceId:getDocument().id};
      baseline=graphFingerprint(getDocument());
      invalidate();
      status.textContent="Scenario inläst som verifierad v3-graf. "+
        "INGET INET-resultat har körts.";
    }catch(error){
      if(token===sequence)status.textContent="Kataloginläsning avvisad: "+error.message;
    }finally{
      loadingScenarioId=null;
      if(token===sequence)busy=false;
      show();
    }
  });
  async function execute(mode){
    if(busy)return;
    const item=chosen(),doc=getDocument();
    if(!item)return;
    if(mode==="REPAIR"&&(!doc||!canAssessRepair(item,active,edited(),busy))){
      status.textContent="Avvisad: ett ändrat v3-källdokument med stödd "+
        "katalogpolicy krävs för reparationskontroll.";return;
    }
    const epoch=getEpoch(),token=++sequence;
    busy=true;show();
    const payload=mode==="REFERENCE"?{scenarioId:item.id}:
      {scenarioId:item.id,document:structuredClone(doc)};
    reference.disabled=true;assess.disabled=true;
    evidence.replaceChildren();
    status.textContent="Startar "+mode+" hos Sims verkliga INET-runner…";
    try{
      const accepted=await api("/api/runs",payload);
      if(token!==sequence||epoch!==getEpoch())return;
      if(accepted.scenarioId!==item.id||accepted.evaluationMode!==mode||
         !/^[a-f0-9]{32}$/.test(accepted.id))
        throw Error("Katalog- eller körningsidentiteten matchar inte.");
      status.textContent="INET-körning: "+accepted.id+
        " · INGET motorresultat ännu verifierat.";
      for(let i=0;i<100;i++){
        await new Promise(resolve=>setTimeout(resolve,750));
        if(token!==sequence||epoch!==getEpoch())return;
        const result=await api("/api/runs/"+accepted.id);
        if(!DONE.has(result.status)){
          status.textContent="INET-körning "+accepted.id+" · "+result.status+
            " · ingen slutsats.";continue;
        }
        status.textContent="INET-körning "+accepted.id+" · "+result.status+
          ". Katalogens motorassertions bedömer utfall, "+
          "inte en automatiskt styrkt diagnos."+
          (result.error?" Runner: "+String(result.error).slice(0,300):"");
        const button=make("button","Hämta katalogkörningens råevidens",
          "btn btn-outline");
        button.type="button";
        button.addEventListener("click",()=>downloadEvidence(accepted.id)
          .catch(e=>{status.textContent="Evidenshämtning nekad: "+e.message;}));
        evidence.append(button);
        return;
      }
      status.textContent="Körningen är fortfarande aktiv. Se körningsarkivet.";
    }catch(error){
      if(token===sequence&&epoch===getEpoch())
        status.textContent="INET-bedömningen avvisades: "+error.message;
    }finally{
      if(token===sequence)busy=false;
      show();
    }
  }
  reference.addEventListener("click",()=>execute("REFERENCE"));
  assess.addEventListener("click",()=>execute("REPAIR"));
  return {onWorkspaceChange,refresh:show};
}
