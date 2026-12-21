/* Owns recognition and explicit exclusion decisions for documentation imports. */
const DOCUMENTATION_SHEETS=["Nodes","Interfaces","Links","Zones","Layout","Metadata"];
const DOCUMENTATION_SOURCE_HEADERS={
  Nodes:["nodeId","displayName","type","zoneId","Department","Floor / Area","Function"],
  Interfaces:["nodeId","interfaceId","name","IPv4","prefix"],
  Links:["linkId","nodeA","nodeB","kind","Medium","Training Note"],
  Zones:["zoneId","displayName","kind","Illustrative Subnet"],
  Layout:["nodeId","rank"],
  Metadata:["scenarioId","title","notice"]
};

function text(tag,value,cls){
  const element=document.createElement(tag);
  element.textContent=String(value??"");
  if(cls)element.className=cls;
  return element;
}

export function documentationProfileCandidates(reports){
  if(reports.length!==1||!reports[0].fileName?.toLowerCase().endsWith(".xlsx"))return [];
  const tables=reports[0].tables||[];
  // Keep the frontend and backend's named source-profile choices identical.
  return ["","SRC "].filter(prefix=>DOCUMENTATION_SHEETS.every(name=>
    tables.filter(table=>table.name===prefix+name).length===1));
}

export function documentationProfile(reports){
  const profiles=documentationProfileCandidates(reports);
  if(profiles.length!==1)return null;
  const prefix=profiles[0];
  return {prefix,sourceNames:new Set(DOCUMENTATION_SHEETS.map(name=>prefix+name))};
}

export function renderDocumentationDecisions(container,reports,profile,onChange){
  container.replaceChildren();
  const report=reports[0];
  const requested=[];
  function add(labelText,details){
    const label=document.createElement("label");
    label.className="sim-source-exclusion";
    const input=document.createElement("input");input.type="checkbox";
    input.setAttribute("data-documentation-exclusion",details.kind);
    input.setAttribute("data-table-index",String(details.tableIndex));
    if(details.columnIndex!==undefined)
      input.setAttribute("data-column-index",String(details.columnIndex));
    label.append(input,text("span",labelText));container.append(label);requested.push(input);
    input.addEventListener("change",()=>onChange?.(current()));
  }
  (report.tables||[]).forEach((table,tableIndex)=>{
    if(profile.sourceNames.has(table.name)){
      const base=table.name.startsWith("SRC ")?table.name.slice(4):table.name;
      const known=new Set(DOCUMENTATION_SOURCE_HEADERS[base]||[]);
      table.headers.forEach((header,columnIndex)=>{
        if(!known.has(header))add(
          "Exkludera omappad kolumn ”"+(header||"(utan rubrik)")+"” i blad ”"+
            table.name+"”",
          {kind:"column",tableIndex,columnIndex});
      });
    }else if(table.headers.length||(table.rows||[]).length){
      add("Exkludera källblad ”"+table.name+"” ("+table.rows.length+" datarader)",
        {kind:"table",tableIndex});
    }
  });
  if(requested.length){
    container.prepend(
      text("p","Kandidaten byggs först när varje extra blad och omappad kolumn har uttryckligen exkluderats. Originalfilen behålls i källkvittot.","source-note"),
      text("strong","Granska information som inte ingår i dokumentationsprofilen"));
  }
  function current(){
    const tableDecisions=[],columnDecisions=[];
    for(const input of requested){
      if(!input.checked)continue;
      const tableIndex=Number(input.dataset.tableIndex);
      if(input.dataset.documentationExclusion==="table")
        tableDecisions.push({fileName:report.fileName,tableIndex,action:"exclude"});
      else columnDecisions.push({fileName:report.fileName,tableIndex,
        columnIndex:Number(input.dataset.columnIndex),action:"exclude"});
    }
    return {ready:requested.every(input=>input.checked),tableDecisions,columnDecisions};
  }
  return {current,ready:()=>current().ready};
}

export function documentationDecisionSummary(receipt){
  const tables=(receipt?.excludedTables||[]).map(item=>item.table);
  const columns=(receipt?.excludedColumns||[]).map(item=>item.table+" · "+item.header);
  if(!tables.length&&!columns.length)return "Inga källblad eller kolumner exkluderades.";
  const parts=[];
  if(tables.length)parts.push("Exkluderade blad: "+tables.join(", "));
  if(columns.length)parts.push("Exkluderade kolumner: "+columns.join(", "));
  return parts.join(". ");
}
