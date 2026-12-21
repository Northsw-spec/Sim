/* Owns table/column coverage and source-row exclusion decisions. */
export function attachImportCoverage({$,info,txt,option,resetCandidate}){
  const coveragePanel=document.createElement("section");
  coveragePanel.id="external-coverage-decisions";
  coveragePanel.className="sim-documentation-import";
  coveragePanel.append(txt("h4","Granska alla tabeller och kolumner"),
    txt("p","Varje informationsbärande källa måste vara mappad eller uttryckligen exkluderad. "+
      "Kolumnbeslut gäller endast data; originalfilerna förblir oförändrade.","source-note"));
  const coverageStatus=txt("p","Inspektera originalfiler först.","source-note");
  coverageStatus.id="external-coverage-status";
  coverageStatus.setAttribute("role","status");
  coverageStatus.setAttribute("aria-live","polite");
  const coverageList=document.createElement("div");
  coverageList.id="external-coverage-list";
  coverageList.setAttribute("aria-live","polite");
  coveragePanel.append(coverageStatus,coverageList);
  $("external-views").after(coveragePanel);
  const coverageKey=(fileName,tableIndex)=>JSON.stringify([fileName,tableIndex]);
  const hasSourceValue=value=>value!==null&&value!==undefined&&value!=="";
  function tableHasInformation(table){
    return Boolean(table?.headers?.length||table?.rows?.length);
  }
  function columnHasInformation(table,index){
    const header=table?.headers?.[index];
    return hasSourceValue(header)||Boolean(table?.rows?.some(row=>
      hasSourceValue(row?.values?.[index])||
      Object.prototype.hasOwnProperty.call(row?.formulas||{},String(index))));
  }
  function mappedCoverage(){
    const mapped=new Map();
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    boxes.forEach((box,viewIndex)=>{
      const selects=box.querySelectorAll("select");
      const source=info.choices[Number(selects[0]?.value)];
      if(!source||!selects[1])return;
      const key=coverageKey(source.fileName,source.tableIndex);
      let entry=mapped.get(key);
      if(!entry){entry={views:[],columns:new Set()};mapped.set(key,entry);}
      entry.views.push(viewIndex+1);
      for(const field of box.querySelectorAll("select[data-map]"))
        if(field.value!=="")entry.columns.add(Number(field.value));
    });
    return mapped;
  }
  function coverageIssues(){
    const issues=[];
    if(!info.reports.length)return ["Inspektera originalfiler först."];
    const mapped=mappedCoverage();
    if(!mapped.size)issues.push("Skapa minst en MappingView.");
    for(const report of info.reports){
      for(const [tableIndex,table] of (report.tables||[]).entries()){
        const binding=mapped.get(coverageKey(report.fileName,tableIndex));
        const excludedTable=info.tableDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        const hasExcludedColumns=info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        if(!binding){
          if(tableHasInformation(table)&&!excludedTable)
            issues.push(report.fileName+" · "+table.name+" måste mappas eller exkluderas.");
          if(excludedTable&&hasExcludedColumns)
            issues.push(report.fileName+" · "+table.name+
              " kan inte exkluderas både som tabell och som kolumner.");
          continue;
        }
        if(excludedTable)
          issues.push(report.fileName+" · "+table.name+
            " är mappad och kan inte samtidigt exkluderas.");
        for(let columnIndex=0;columnIndex<(table.headers||[]).length;columnIndex++){
          const mappedColumn=binding.columns.has(columnIndex);
          const excluded=info.columnDecisions.some(d=>
            d.fileName===report.fileName&&d.tableIndex===tableIndex&&
            d.columnIndex===columnIndex);
          if(mappedColumn&&excluded)
            issues.push(report.fileName+" · "+table.name+
              " kolumn "+(columnIndex+1)+" är mappad och exkluderad.");
          else if(!mappedColumn&&columnHasInformation(table,columnIndex)&&!excluded)
            issues.push(report.fileName+" · "+table.name+
              " kolumn "+(columnIndex+1)+" måste mappas eller exkluderas.");
        }
      }
    }
    return issues;
  }
  function coverageReady(){
    return mappedCoverage().size>0&&coverageIssues().length===0;
  }
  function renderCoverageDecisions(){
    coveragePanel.hidden=!info.reports.length;
    coverageList.replaceChildren();
    const mapped=mappedCoverage();
    const columnReviewInputs=info.reports.reduce((total,report)=>
      total+(report.tables||[]).reduce((sum,table,tableIndex)=>{
        const key=coverageKey(report.fileName,tableIndex);
        const binding=mapped.get(key);
        const hasPriorDecision=info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        return sum+((binding||hasPriorDecision)?(table.headers||[]).length:0);
      },0),0);
    if(columnReviewInputs>5000){
      coverageList.append(txt("p","För många mappade kolumner för en säker interaktiv granskning. "+
        "Ta bort MappingViews eller välj färre källfiler innan du fortsätter.","source-note"));
      coverageStatus.textContent="Importplanen är låst: högst 5 000 kolumnbeslut kan granskas i UI:t.";
      $("external-plan-button").disabled=true;
      return;
    }
    for(const report of info.reports){
      for(const [tableIndex,table] of (report.tables||[]).entries()){
        const binding=mapped.get(coverageKey(report.fileName,tableIndex));
        const card=document.createElement("fieldset");
        card.className="panel-section";
        card.append(txt("legend",report.fileName+" · "+table.name));
        card.append(txt("p",(table.rows?.length||0)+" datarader · "+
          (table.headers?.length||0)+" kolumner"+
          (binding?" · MappingView "+binding.views.join(", "):" · ingen MappingView"),
          "muted tiny"));
        const tableLabel=txt("label","Exkludera hela tabellen (EXCLUDED_BY_USER)");
        const tableBox=document.createElement("input");
        tableBox.type="checkbox";tableBox.dataset.excludeTable="true";
        tableBox.dataset.fileName=report.fileName;
        tableBox.dataset.tableIndex=String(tableIndex);
        tableBox.checked=info.tableDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        tableLabel.prepend(tableBox);
        tableBox.addEventListener("change",()=>{
          info.tableDecisions=info.tableDecisions.filter(d=>
            !(d.fileName===report.fileName&&d.tableIndex===tableIndex));
          if(tableBox.checked)info.tableDecisions.push({
            fileName:report.fileName,tableIndex,action:"exclude"});
          resetCandidate();renderCoverageDecisions();
        });
        card.append(tableLabel);
        const showColumnDecisions=Boolean(binding)||info.columnDecisions.some(d=>
          d.fileName===report.fileName&&d.tableIndex===tableIndex);
        if(showColumnDecisions)for(let columnIndex=0;
            columnIndex<(table.headers||[]).length;columnIndex++){
          const header=table.headers[columnIndex];
          const mappedColumn=binding?.columns.has(columnIndex)||false;
          const checkboxLabel=txt("label",
            "Exkludera kolumn "+(columnIndex+1)+" · "+
            (header||"(utan rubrik)")+" (EXCLUDED_BY_USER)");
          const checkbox=document.createElement("input");
          checkbox.type="checkbox";checkbox.dataset.excludeColumn="true";
          checkbox.dataset.fileName=report.fileName;
          checkbox.dataset.tableIndex=String(tableIndex);
          checkbox.dataset.columnIndex=String(columnIndex);
          checkbox.checked=info.columnDecisions.some(d=>
            d.fileName===report.fileName&&d.tableIndex===tableIndex&&
            d.columnIndex===columnIndex);
          checkboxLabel.prepend(checkbox);
          checkbox.addEventListener("change",()=>{
            info.columnDecisions=info.columnDecisions.filter(d=>
              !(d.fileName===report.fileName&&d.tableIndex===tableIndex&&
                d.columnIndex===columnIndex));
            if(checkbox.checked)info.columnDecisions.push({
              fileName:report.fileName,tableIndex,columnIndex,action:"exclude"});
            resetCandidate();renderCoverageDecisions();
          });
          const columnStatus=mappedColumn?"mappad":
            columnHasInformation(table,columnIndex)?"granskning krävs":"ingen information";
          const columnBlock=document.createElement("div");
          columnBlock.className="check-line";
          columnBlock.append(checkboxLabel,txt("span"," · "+columnStatus,"muted tiny"));
          card.append(columnBlock);
        }
        coverageList.append(card);
      }
    }
    const issues=coverageIssues();
    coverageStatus.textContent=issues.length?
      "Importplanen är låst: "+issues.slice(0,4).join(" ")+
        (issues.length>4?" Fler beslut krävs.":""):
      "Alla informationsbärande tabeller och kolumner är uttryckligen mappade eller exkluderade.";
    $("external-plan-button").disabled=!coverageReady();
  }
  function renderRowEditor(){
    const editor=$("external-decision-editor"),listing=$("external-decision-list");
    editor.replaceChildren();listing.replaceChildren();
    const boxes=[...$("external-views").querySelectorAll(".sim-mapping-view")];
    if(!boxes.length){
      editor.append(txt("p","Skapa en MappingView för att välja källrader.","muted tiny"));
      return;
    }
    const label=txt("label","MappingView för radbeslut");
    const selection=document.createElement("select");selection.className="control";
    boxes.forEach((box,i)=>option(selection,String(i),"MappingView "+(i+1)));
    label.append(selection);
    const rowLabel=txt("label","Originalets radnummer (från källtabellen)");
    const rowNumber=document.createElement("input");rowNumber.className="control";
    rowNumber.type="number";rowNumber.min="1";rowNumber.max="1000000";
    rowNumber.step="1";rowNumber.placeholder="Exempel: 3";
    rowLabel.append(rowNumber);
    const exclude=txt("button","Exkludera angiven originalrad");
    exclude.type="button";exclude.className="btn btn-soft";
    exclude.addEventListener("click",()=>{
      try{
        const i=Number(selection.value),number=Number(rowNumber.value);
        const box=boxes[i],sourceIndex=Number(box?.querySelector("select")?.value);
        const source=info.choices[sourceIndex];
        const report=info.reports.find(r=>r.fileName===source?.fileName);
        const table=report?.tables?.[source?.tableIndex];
        if(!rowNumber.value.trim()||!Number.isInteger(number)||
            !table?.rows.some(r=>r.rowNumber===number))
          throw Error("Välj ett faktiskt originalradnummer från den inspekterade tabellen.");
        if(info.rowDecisions.some(d=>d.mappingIndex===i&&d.rowNumber===number))
          throw Error("Originalraden har redan exkluderats i denna MappingView.");
        info.rowDecisions.push({mappingIndex:i,rowNumber:number,action:"exclude"});
        resetCandidate();renderRowEditor();
      }catch(error){$("external-profile-status").textContent=
        "Radbeslut avvisat: "+error.message;}
    });
    editor.append(label,rowLabel,exclude,
      txt("p","Endast explicit exkludering stöds här. Inga källcellsvärden skrivs om.",
        "muted tiny"));
    for(const entry of info.rowDecisions){
      const item=document.createElement("div");item.className="panel-section";
      item.append(txt("span","MappingView "+(entry.mappingIndex+1)+
        " · originalrad "+entry.rowNumber+" · EXCLUDED_BY_USER"));
      const undo=txt("button","Ångra exkludering");undo.type="button";
      undo.className="btn btn-ghost";
      undo.addEventListener("click",()=>{
        info.rowDecisions=info.rowDecisions.filter(x=>x!==entry);
        resetCandidate();renderRowEditor();
      });
      item.append(undo);listing.append(item);
    }
  }
  const resetMapping=()=>{
    info.rowDecisions=[];
    resetCandidate();
    renderRowEditor();
    renderCoverageDecisions();
  };
  return {coverageReady,renderCoverageDecisions,renderRowEditor,resetMapping};
}
