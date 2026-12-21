/* Owns the NetworkDocument v3 MappingView schema and explicit column binding UI. */
export const SOURCE_REQUIRED={
  elements:["id","kind","properties"],
  relations:["id","kind","sourceId","targetId","properties"],
  facts:["id","kind","kindVersion","data","references"]
};
export const SOURCE_OPTIONAL={
  elements:["parentId"],
  relations:[],
  facts:["ownerId"]
};
function txt(tag,value,cls){
  const element=document.createElement(tag);
  element.textContent=String(value??"");
  if(cls)element.className=cls;
  return element;
}
function option(parent,value,text){
  const element=document.createElement("option");
  element.value=value;element.textContent=text;parent.append(element);
}
export function mappedSources(reports){
  const result=[];
  for(const report of reports){
    report.tables.forEach((table,index)=>{
      if(table.headers.length)result.push({
        fileName:report.fileName,tableIndex:index,
        label:report.fileName+" · "+table.name,
        headers:table.headers
      });
    });
  }
  return result;
}
export function createMappingView(parent,choices,onChange){
  const box=document.createElement("fieldset");
  box.className="sim-mapping-view";
  const legend=txt("legend","Explicit MappingView – Sim v3");
  const source=document.createElement("select"),target=document.createElement("select");
  source.className="control";target.className="control";
  for(const [index,choice] of choices.entries())option(source,String(index),choice.label);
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
      const likely=item.headers.findIndex(header=>header.toLowerCase()===name.toLowerCase());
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
export function mappingFor(box,choices){
  const selects=[...box.querySelectorAll("select")];
  const source=choices[Number(selects[0].value)],target=selects[1].value;
  const columns={};
  for(const select of box.querySelectorAll("select[data-map]")){
    if(select.value!=="")columns[select.dataset.map]=Number(select.value);
  }
  for(const field of SOURCE_REQUIRED[target]){
    if(!(field in columns))throw Error(source.label+" saknar obligatorisk kolumn: "+field);
  }
  if(new Set(Object.values(columns)).size!==Object.values(columns).length)
    throw Error("En källkolumn får inte användas till två olika v3-fält.");
  return {fileName:source.fileName,tableIndex:source.tableIndex,target,columns};
}
