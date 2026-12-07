/* YadiLab legacy import/preview UI bound to Sim v3's authenticated
   source-aware CSV/XLSX/ODS inspector and explicit mapping transactions.
   No legacy file parser, no inferred topology, no importer-side simulation. */
const $ = id => document.getElementById(id);
const SOURCE_REQUIRED = {
  elements:["id","kind","properties"],
  relations:["id","kind","sourceId","targetId","properties"],
  facts:["id","kind","kindVersion","data","references"]
};
const SOURCE_OPTIONAL = {
  elements:["parentId","sourceIdentity"],
  relations:["sourceIdentity"],
  facts:["ownerId","sourceIdentity"]
};
function txt(tag,value,cls){
  const element=document.createElement(tag);
  element.textContent=String(value??"");
  if(cls)element.className=cls;
  return element;
}
function option(parent,value,text){
  const o=document.createElement("option");o.value=value;o.textContent=text;parent.append(o);
}
function row(parent,fields,tag="tr"){
  const tr=document.createElement(tag);
  for(const field of fields)tr.append(txt(tag==="tr"?"td":"th",field));
  parent.append(tr);
}
function inspectCards(parent,reports){
  parent.replaceChildren();
  for(const report of reports){
    const summary=txt("h4",report.fileName);
    parent.append(summary,txt("p",
      "Originalfil SHA-256: "+report.sha256+" · "+report.sizeBytes+" bytes",
      "muted tiny"));
    for(const table of report.tables){
      const section=document.createElement("section");section.className="panel-section";
      section.append(txt("h5",table.name+" – "+table.rows.length+
        " datarader. Källblad: "+table.sheet));
      if(!table.headers.length){
        section.append(txt("p","Ingen tabellrubrik.","muted tiny"));
        parent.append(section);continue;
      }
      const grid=document.createElement("table");grid.className="sim-source-preview";
      const head=document.createElement("thead");
      row(head,table.headers.map((value,i)=>value||"(utan rubrik) ["+(i+1)+"]"),"tr");
      const body=document.createElement("tbody");
      for(const item of table.rows.slice(0,12)){
        row(body,item.values.map(v=>String(v??"").slice(0,180)));
      }
      grid.append(head,body);section.append(grid);
      if(table.rows.length>12){
        section.append(txt("p","Visar 12 av "+table.rows.length+
          " rader. Granskningsplanen kan använda hela källtabellen.","muted tiny"));
      }
      parent.append(section);
    }
  }
}
function fileToBase64(file){
  return new Promise((resolve,reject)=>{
    const reader=new FileReader();
    reader.onerror=()=>reject(Error("Misslyckades läsa "+file.name));
    reader.onload=()=>{
      const result=String(reader.result||"");
      const comma=result.indexOf(",");
      if(comma<0)return reject(Error("Felaktig källfilkodning"));
      resolve({fileName:file.name,contentBase64:result.slice(comma+1)});
    };
    reader.readAsDataURL(file);
  });
}
async function uploadsFrom(files){
  if(!files.length||files.length>20)throw Error("Välj 1–20 källfiler.");
  if(files.some(file=>!/\.(csv|xlsx|ods)$/i.test(file.name)))
    throw Error("Inspektionen stöder endast CSV, XLSX och ODS.");
  const length=files.reduce((sum,file)=>sum+file.size,0);
  if(length>10*1024*1024)throw Error(
    "Denna webbläsarimport begränsas till 10 MiB originalfiler.");
  const uploads=await Promise.all(files.map(fileToBase64));
  if(new Set(uploads.map(x=>x.fileName)).size!==uploads.length)
    throw Error("Källfiler måste ha unika filnamn.");
  return uploads;
}
function mappedSources(reports){
  const result=[];
  for(const report of reports){
    report.tables.forEach((table,i)=>{
      if(table.headers.length)result.push({
        fileName:report.fileName,tableIndex:i,
        label:report.fileName+" · "+table.name,
        headers:table.headers
      });
    });
  }
  return result;
}
function createView(parent,choices,onChange){
  const box=document.createElement("fieldset");
  box.className="sim-mapping-view";
  const legend=txt("legend","Explicit MappingView – Sim v3");
  const source= document.createElement("select"),target=document.createElement("select");
  source.className="control";target.className="control";
  for(const [i,choice] of choices.entries())option(source,String(i),choice.label);
  for(const id of Object.keys(SOURCE_REQUIRED))option(target,id,id);
  const fields=document.createElement("div");fields.className="v3-fields";
  function build(){
    fields.replaceChildren();
    const item=choices[Number(source.value)];
    const required=SOURCE_REQUIRED[target.value];
    for(const name of [...required,...SOURCE_OPTIONAL[target.value]]){
      const select=document.createElement("select");
      select.className="control";select.dataset.map=name;
      option(select,"","— Ej mappad —");
      item.headers.forEach((header,index)=>{
        option(select,String(index),(header||"(utan rubrik)")+" [kolumn "+(index+1)+"]");
      });
      const likely=item.headers.findIndex(x=>x.toLowerCase()===name.toLowerCase());
      if(likely>=0)select.value=String(likely);
      const label=txt("label",name+(required.includes(name)?" (obligatoriskt)":" (valfritt)"));
      label.append(select);fields.append(label);
      select.addEventListener("change",onChange);
    }
    onChange();
  }
  source.addEventListener("change",build);
  target.addEventListener("change",build);
  const remove=txt("button","Ta bort MappingView");
  remove.type="button";remove.className="btn btn-ghost";
  remove.addEventListener("click",()=>{box.remove();onChange();});
  box.append(legend,txt("p","Originaltabell","muted tiny"),source,
    txt("p","Sim v3-målobjekt","muted tiny"),target,fields,remove);
  parent.append(box);
  build();
  return box;
}
function mappingFor(box,choices){
  const selects=[...box.querySelectorAll("select")];
  const source=choices[Number(selects[0].value)], target=selects[1].value;
  const columns={};
  for(const sel of box.querySelectorAll("select[data-map]")){
    if(sel.value!=="")columns[sel.dataset.map]=Number(sel.value);
  }
  for(const field of SOURCE_REQUIRED[target]){
    if(!(field in columns))throw Error(
      source.label+" saknar obligatorisk kolumn: "+field);
  }
  if(new Set(Object.values(columns)).size!==Object.values(columns).length)
    throw Error("En källkolumn får inte användas till två olika v3-fält.");
  return {fileName:source.fileName,tableIndex:source.tableIndex,target,columns};
}
export function attachSimImport({api,getDocument,getEpoch,applyCandidate,notify}){
  const info={
    files:[],reports:[],choices:[],candidate:null,
    candidateEpoch:null,previewed:false
  };
  const error=e=>notify("Källgranskning avvisad: "+(e?.message||String(e)));
  const bind=(id,fn)=>$(id)?.addEventListener("click",()=>Promise.resolve()
    .then(fn).catch(error));
  async function inspect(files,previewOnly=false){
    info.candidate=null;info.previewed=false;
    const uploads=await uploadsFrom(files);
    const response=await api("/api/import/inspect",{files:uploads});
    const reports=response.files||[];
    if(!reports.length)throw Error("Ingen validerad tabell kunde inspekteras.");
    if(previewOnly){
      inspectCards($("preview-result"),reports);
      notify("Källfil granskad. Inga nätverksfakta har skapats.");
    }else{
      info.files=uploads;info.reports=reports;info.choices=mappedSources(reports);
      inspectCards($("external-sources"),reports);
      $("external-source-focus").textContent=reports.map(x=>x.fileName+
        " · SHA-256 "+x.sha256).join("\n");
      $("external-add-view").disabled=!info.choices.length;
      $("external-views").replaceChildren();
      $("external-plan-button").disabled=true;
      $("external-candidate-button").disabled=true;
      $("external-apply").disabled=true;
      $("external-plan-result").replaceChildren();
      $("external-candidate-result").replaceChildren();
      notify("Inspekterade källfiler; välj explicita MappingViews.");
    }
  }
  $("preview-file").addEventListener("change",e=>{
    inspect([...e.target.files],true).catch(error);
  });
  const resetCandidate=()=>{
    info.candidate=null;
    $("external-candidate-button").disabled=true;
    $("external-apply").disabled=true;
    $("external-plan-result").replaceChildren();
    $("external-candidate-result").replaceChildren();
    $("external-plan-button").disabled=!$("external-views")
      .querySelector(".sim-mapping-view");
  };
  $("external-files").addEventListener("change",e=>{
    const files=[...e.target.files];
    $("external-inspect-files").disabled=!files.length;
    $("external-file-choices").textContent=files.map(x=>x.name+" · "+x.size+" B").join("\n");
    resetCandidate();
  });
  bind("external-inspect-files",()=>inspect([...$("external-files").files]));
  bind("external-add-view",()=>{
    if(!info.choices.length)throw Error("Inspektera originalfiler först.");
    createView($("external-views"),info.choices,resetCandidate);
    $("external-plan-button").disabled=false;
  });
  bind("external-plan-button",async()=>{
    const choices=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!choices.length)throw Error("Skapa minst en MappingView.");
    const mappings=choices.map(x=>mappingFor(x,info.choices));
    const epoch=getEpoch();
    const document=getDocument();
    const result=await api("/api/import/apply",{
      document,files:info.files,mappings
    });
    if(epoch!==getEpoch())throw Error("Arbetsytan ändrades under granskningen.");
    info.candidate=result;
    info.candidateEpoch=epoch;
    const pane=$("external-plan-result");
    pane.replaceChildren();
    pane.append(txt("h4","Kandidat granskningsbar – INTE tillämpad"),
      txt("pre",JSON.stringify({
        added:result.added,
        originalFiles:result.receipt?.sourceFiles,
        sourceCells:result.receipt?.objects?.slice(0,15),
        engineCompilable:result.engineCompilable,
        engineBlocker:result.engineBlocker,
      },null,2)));
    $("external-candidate-button").disabled=false;
    $("external-apply").disabled=true;
    notify("Granskningsplan beräknad, ingen ändring av källnätverket.");
  });
  bind("external-candidate-button",()=>{
    if(!info.candidate)throw Error("Skapa granskningsplan först.");
    const pane=$("external-candidate-result");pane.replaceChildren();
    pane.append(txt("h4","V3-kandidat med oförändrade originalceller"),
      txt("p","Kandidaten innehåller "+info.candidate.document.elements.length+
        " resurser, "+info.candidate.document.relations.length+" relationer och "+
        info.candidate.document.facts.length+" fakta. "+
        "En explicit godkännandehandling krävs innan den tillämpas."));
    $("external-apply").disabled=!$("external-warning").checked;
  });
  $("external-warning").addEventListener("change",()=>{
    $("external-apply").disabled=!(info.candidate&&
      info.candidateEpoch===getEpoch()&&$("external-warning").checked);
  });
  bind("external-apply",async()=>{
    if(!info.candidate||info.candidateEpoch!==getEpoch()||
        !$("external-warning").checked)throw Error(
        "Kandidaten är inaktuell eller saknar explicit godkännande.");
    const candidate=info.candidate;
    await applyCandidate(candidate.document);
    $("external-dialog").close();
    info.candidate=null;
    notify("Granskad tabellimport tillämpad som kanonisk Sim v3-kandidat. "+
      "Källceller och SHA-256 ingår i importkvittot.");
  });
  return {inspect};
}
