/* Owns reusable mapping profiles and source-evidence receipts/bundles. */
const PROFILE_KIND="sim.v3.mapping-profile";
const BUNDLE_KIND="sim.v3.source-bundle";
const MAX_PROFILE_BYTES=128*1024;
function jsonDownload(name,value){
  const blob=new Blob([JSON.stringify(value,null,2)+"\n"],{type:"application/json"});
  const url=URL.createObjectURL(blob);
  const a=document.createElement("a");
  a.href=url;a.download=name;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1200);
}
function profileRules(profile,sourceRequired,sourceOptional){
  if(!profile||typeof profile!=="object"||Array.isArray(profile)||
      Object.keys(profile).sort().join(",")!=="kind,mappings,schemaVersion"||
      profile.kind!==PROFILE_KIND||profile.schemaVersion!==1||
      !Array.isArray(profile.mappings)||!profile.mappings.length||
      profile.mappings.length>50)throw Error("Ogiltigt eller ofullständigt Sim v3-profilformat.");
  return profile.mappings.map((mapping,i)=>{
    if(!mapping||typeof mapping!=="object"||Array.isArray(mapping)||
        Object.keys(mapping).sort().join(",")!=="columns,headers,target"||
        !Object.hasOwn(sourceRequired,mapping.target)||
        !Array.isArray(mapping.headers)||!mapping.headers.length||
        mapping.headers.length>512||
        mapping.headers.some(h=>typeof h!=="string"||h.length>200)||
        !mapping.columns||typeof mapping.columns!=="object"||
        Array.isArray(mapping.columns))throw Error("Ogiltig MappingView "+(i+1));
    const validFields=[...sourceRequired[mapping.target],
      ...sourceOptional[mapping.target]];
    const entries=Object.entries(mapping.columns);
    if(entries.length>validFields.length||entries.length===0||
        entries.some(([field,index])=>!validFields.includes(field)||
          !Number.isInteger(index)||index<0||index>=mapping.headers.length)||
        sourceRequired[mapping.target].some(field=>!Object.hasOwn(mapping.columns,field))||
        new Set(entries.map(([,index])=>index)).size!==entries.length)
      throw Error("Profilen innehåller ogiltiga eller saknade fält i MappingView "+(i+1));
    return {
      target:mapping.target,headers:[...mapping.headers],
      columns:Object.fromEntries(entries)
    };
  });
}
function selectedReceipt(document,$){
  const imports=document?.provenance?.imports;
  const index=Number($("external-history-select")?.value);
  if(!Array.isArray(imports)||!imports.length)return null;
  if($("external-history-select") && (!Number.isInteger(index)||
      index<0||index>=imports.length))throw Error("Välj ett historiskt importkvitto.");
  return imports[$("external-history-select")?index:imports.length-1];
}
function matchingSources(reports,receipt){
  const sources=receipt?.sourceFiles;
  if(!Array.isArray(sources)||sources.length!==reports.length||
      !sources.length)throw Error("Antalet originalfiler stämmer inte med importkvittot.");
  for(let i=0;i<reports.length;i++){
    const expected=sources[i],actual=reports[i];
    if(!expected||expected.fileName!==actual.fileName||
       expected.sha256!==actual.sha256||
       expected.sizeBytes!==actual.sizeBytes)
      throw Error("Källfil "+(i+1)+" stämmer inte med kvittots filnamn, SHA-256 och storlek.");
  }
  return true;
}


export function attachImportSourceEvidence({
  $,api,getDocument,getEpoch,notify,info,uploadsFrom,createView,mappingFor,
  option,txt,resetCandidate,resetMapping,sourceRequired,sourceOptional
}){
  const error=e=>notify("Källgranskning avvisad: "+(e?.message||String(e)));
  const bind=(id,fn)=>$(id)?.addEventListener("click",()=>Promise.resolve()
    .then(fn).catch(error));

  bind("external-profile-export",()=>{
    if(!info.choices.length)throw Error("Inspektera originalfiler först.");
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!boxes.length)throw Error("Skapa minst en MappingView.");
    const mappings=boxes.map(box=>{
      const mapping=mappingFor(box,info.choices);
      const source=info.choices.find(x=>x.fileName===mapping.fileName&&
        x.tableIndex===mapping.tableIndex);
      if(!source)throw Error("MappingView saknar en aktuell originaltabell.");
      return {target:mapping.target,headers:[...source.headers],
        columns:mapping.columns};
    });
    const profile={schemaVersion:1,kind:PROFILE_KIND,mappings};
    profileRules(profile,sourceRequired,sourceOptional);
    jsonDownload("sim-v3-mapping-profile.json",profile);
    $("external-profile-status").textContent=
      "Profil exporterad: endast fält- och rubrikregler, inga originalrader eller filer.";
  });
  $("external-profile-file").addEventListener("change",async event=>{
    info.pendingProfile=null;
    $("external-profile-confirm").disabled=true;
    $("external-profile-bindings").replaceChildren();
    const file=event.target.files?.[0];
    if(!file)return;
    try{
      if(file.size>MAX_PROFILE_BYTES)throw Error("Profilen överstiger 128 KiB.");
      const rules=profileRules(JSON.parse(await file.text()),sourceRequired,sourceOptional);
      if(!info.choices.length)throw Error("Inspektera nya originalfiler före profilbindning.");
      info.pendingProfile=rules;info.profileEpoch=getEpoch();
      for(const [i,rule] of rules.entries()){
        const label=txt("label","MappingView "+(i+1)+" → "+rule.target+
          ". Välj originaltabell manuellt:");
        const sel=document.createElement("select");sel.className="control";
        sel.dataset.profileBinding=String(i);
        option(sel,"","— Välj inspekterad tabell —");
        info.choices.forEach((source,index)=>option(sel,String(index),source.label));
        label.append(sel);$("external-profile-bindings").append(label);
        sel.addEventListener("change",()=>{
          $("external-profile-confirm").disabled=info.profileEpoch!==getEpoch()||
            [...$("external-profile-bindings").querySelectorAll("select")]
              .some(s=>s.value==="");
        });
      }
      $("external-profile-status").textContent=
        "Profil läst. Originaldata har INTE importerats; bind varje vy uttryckligen.";
    }catch(error){$("external-profile-status").textContent="Profil avvisad: "+error.message;
      info.pendingProfile=null;}
    finally{event.target.value="";}
  });
  bind("external-profile-confirm",()=>{
    if(!info.pendingProfile||info.profileEpoch!==getEpoch())
      throw Error("Profilen eller arbetsytan är inaktuell.");
    const picks=[...$("external-profile-bindings").querySelectorAll(
      "select[data-profile-binding]")];
    if(picks.length!==info.pendingProfile.length||picks.some(x=>x.value===""))
      throw Error("Samtliga mappningsvyer kräver explicit tabellbindning.");
    // Validate ALL selections before replacing a single existing MappingView.
    const binds=info.pendingProfile.map((rule,i)=>{
      const index=Number(picks[i].value),source=info.choices[index];
      if(!source||source.headers.length!==rule.headers.length||
          rule.headers.some((h,j)=>h!==source.headers[j]))
        throw Error("Tabell "+(i+1)+" har ändrade rubriker/kolumnordning. "+
          "Gör en ny manuell mappning i stället för att gissa.");
      return {rule,index};
    });
    $("external-views").replaceChildren();
    for(const {rule,index} of binds){
      const box=createView($("external-views"),info.choices,resetMapping);
      const [source,target]=box.querySelectorAll("select");
      source.value=String(index);target.value=rule.target;
      target.dispatchEvent(new Event("change"));
      for(const [field,column] of Object.entries(rule.columns)){
        const control=box.querySelector('select[data-map="'+field+'"]');
        if(!control)throw Error("Profilen har ett okänt mappningsfält.");
        control.value=String(column);
      }
    }
    resetCandidate();
    info.pendingProfile=null;
    $("external-profile-confirm").disabled=true;
    $("external-profile-status").textContent=
      "Explicit tabellbindning bekräftad. Kontrollera fälten och bygg ny granskningsplan.";
  });
  bind("external-bundle-export",()=>{
    const receipt=info.candidate?.receipt||info.lastReceipt;
    const files=info.candidate?info.files:info.lastReceiptFiles;
    const reports=info.candidate?info.reports:info.lastReceiptReports;
    if(!receipt||!files?.length||!reports?.length)
      throw Error("Inget komplett original- och importkvitto tillgängligt.");
    matchingSources(reports,receipt);
    jsonDownload("sim-v3-source-bundle.json",{
      schemaVersion:1,kind:BUNDLE_KIND,
      receipt:structuredClone(receipt),
      originals:files.map((file,i)=>({
        fileName:file.fileName,contentBase64:file.contentBase64,
        sizeBytes:reports[i].sizeBytes,sha256:reports[i].sha256
      }))
    });
    notify("Separat källpaket exporterat med originalbytes och SHA-256. "+
      "Projektfilen innehåller inte originalarbetsböcker.");
  });
  function refreshHistory(){
    const history=$("external-history");
    history.replaceChildren();
    const imports=getDocument()?.provenance?.imports;
    if(!Array.isArray(imports)||!imports.length){
      $("external-status").textContent="Inget historiskt importkvitto.";
      $("import-evidence-status").textContent="Inget historiskt importkvitto.";
      $("external-verification").textContent="";
      return;
    }
    const sel=document.createElement("select");
    sel.id="external-history-select";sel.className="control";
    imports.forEach((receipt,i)=>option(sel,String(i),
      "Import "+(i+1)+" · "+(receipt.appliedAt||"utan tidsstämpel")));
    sel.value=String(imports.length-1);
    history.append(txt("label","Välj importkvitto"),sel);
    function show(){
      const receipt=imports[Number(sel.value)];
      const sources=receipt?.sourceFiles||[];
      const message="Historisk proveniens: "+sources.length+
        " originalfil(er), "+(receipt?.objects?.length||0)+
        " spårbara källrader. Återanslut filerna för SHA-256-kontroll.";
      $("external-status").textContent=message;
      $("import-evidence-status").textContent=message;
      const list=txt("pre",sources.map(s=>s.fileName+" · SHA-256 "+
        s.sha256+" · "+s.sizeBytes+" bytes").join("\n"));
      history.querySelector("pre")?.remove();history.append(list);
      $("external-verification").textContent="";
    }
    sel.addEventListener("change",show);show();
  }
  async function verifyReattached(uploads,receipt){
    const checked=await api("/api/import/inspect",{files:uploads});
    matchingSources(checked.files||[],receipt);
    return checked.files.length;
  }
  $("external-reattach-files").addEventListener("change",async event=>{
    try{
      const receipt=selectedReceipt(getDocument(),$);
      if(!receipt)throw Error("Inget historiskt importkvitto öppnat.");
      const uploads=await uploadsFrom([...event.target.files]);
      const number=await verifyReattached(uploads,receipt);
      $("external-verification").textContent="VERIFIERAT: "+number+
        " originalfiler matchar importkvittots namn, ordning, storlek och SHA-256.";
    }catch(error){$("external-verification").textContent=
      "EJ VERIFIERAT: "+error.message;}
    finally{event.target.value="";}
  });
  $("external-bundle-file").addEventListener("change",async event=>{
    try{
      const receipt=selectedReceipt(getDocument(),$);
      if(!receipt)throw Error("Inget historiskt importkvitto öppnat.");
      const file=event.target.files?.[0];
      if(!file||file.size>15*1024*1024)
        throw Error("Källpaketet saknas eller överstiger 15 MiB.");
      const bundle=JSON.parse(await file.text());
      if(!bundle||bundle.kind!==BUNDLE_KIND||bundle.schemaVersion!==1||
          !Array.isArray(bundle.originals)||bundle.originals.length>20||
          !bundle.originals.length)
        throw Error("Ogiltigt Sim v3-källpaket.");
      const uploads=bundle.originals.map(item=>{
        if(!item||typeof item.fileName!=="string"||
            typeof item.contentBase64!=="string"||
            !/^[A-Za-z0-9+/]*={0,2}$/.test(item.contentBase64))
          throw Error("Källpaketet har en ogiltig originalfil.");
        return {fileName:item.fileName,contentBase64:item.contentBase64};
      });
      const n=await verifyReattached(uploads,receipt);
      matchingSources(bundle.originals,receipt);
      $("external-verification").textContent="VERIFIERAT KÄLLPAKET: "+
        n+" originalfiler matchar tidigare inspektion och historiskt SHA-256-kvitto.";
    }catch(error){$("external-verification").textContent=
      "EJ VERIFIERAT: "+error.message;}
    finally{event.target.value="";}
  });
  return {refreshHistory};
}
