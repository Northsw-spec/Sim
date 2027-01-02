/* Protocol-focused inspector editors. */
import {planSourceRemoval,applySourceRemoval} from "./sim-inspector-contracts.js";
export function createFactEditors(context){
  const {state,changeSource,newUuid,paragraph,action,
    isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS}=context;
  let indexedDocument=null,indexedSchemas=null,factsByOwner=new Map(),typesByOwner=new Map();
  function indexSource(){
    if(indexedDocument!==state.document){
      indexedDocument=state.document;factsByOwner=new Map();
      for(const fact of indexedDocument.facts){
        const owner=fact.ownerId??null;
        if(!factsByOwner.has(owner))factsByOwner.set(owner,[]);
        factsByOwner.get(owner).push(fact);
      }
    }
    if(indexedSchemas!==state.factSchemas){
      indexedSchemas=state.factSchemas;typesByOwner=new Map();
      for(const entry of Object.entries(indexedSchemas)){
        const ownerKinds=entry[1].ownerKinds;
        for(const kind of ownerKinds.length?ownerKinds:[null]){
          if(!typesByOwner.has(kind))typesByOwner.set(kind,[]);
          typesByOwner.get(kind).push(entry);
        }
      }
    }
  }
  function registeredFactEditor(container,owner){
    if(!state.factSchemas||!state.boundFactKinds)return;
    indexSource();
    const kinds=typesByOwner.get(owner?.kind??null)||[];
    const eligible=new Set(kinds.map(([identity])=>identity));
    const current=(factsByOwner.get(owner?.id??null)||[]).filter(f=>
      eligible.has(f.kind+"@"+f.kindVersion));
    if(!kinds.length&&!current.length)return;

    const panel=document.createElement("details");
    panel.className="panel-section";
    const summary=document.createElement("summary");
    // Preserve the established project-level entry point and expose a
    // compact summary even when the editor has not mounted yet.
    summary.textContent=(owner?"Registrerade protokollfakta":"Övriga registrerade protokollfakta")+
      " ("+kinds.length+")";
    if(current.length){
      const identities=[...new Set(current.map(f=>f.kind+"@"+f.kindVersion))];
      summary.append(document.createTextNode(" · "+current.length+" fakta: "+
        identities.slice(0,3).join(", ")+(identities.length>3?" …":"")));
    }
    panel.append(summary);container.append(panel);
    // Closed inspectors have no form DOM or large lists of reference targets.
    panel.addEventListener("toggle",()=>{
      if(panel.open&&panel.children.length===1)mount();
    });
    function mount(){
    const dedicated=new Set([
      "network.ipv4.address@1","network.ipv4.static-route@1",
      "network.layer2.vlan.policy@1",
      ...Object.entries(PROTOCOL_EDITOR_FACTS)
        .filter(([name])=>isProtocolEditorAvailable(name,state.boundFactKinds))
        .flatMap(([,kinds])=>kinds),
    ]);
    paragraph(panel,"Alla aktiva faktaversioner är tillgängliga här, även när en specialpanel saknas. Servern validerar ändringen innan den ersätter källan.");
    function schemaDescription(target,schema){
      const required=Array.isArray(schema.required)?schema.required:[];
      target.replaceChildren();
      paragraph(target,"Krävda datafält: "+(required.join(", ")||"inga"));
      const roles=Object.entries(schema.roles||{}).map(([role,rule])=>
        role+" (min "+(rule.minimum??0)+", max "+(rule.maximum??"obegränsat")+
        "; "+(rule.targetKinds||[]).join(" eller ")+")");
      paragraph(target,"Referensroller: "+(roles.join(" · ")||"inga"));
      paragraph(target,"Fältschema: "+JSON.stringify(schema.fields),"muted tiny");
    }
    const currentList=document.createElement("div");panel.append(currentList);
    const pageSize=20;let page=0;let pageDrafts=[];
    const pager=document.createElement("div");
    function renderCurrent(){
      currentList.replaceChildren();pageDrafts=[];
      for(const fact of current.slice(page*pageSize,(page+1)*pageSize)){
      const schema=state.factSchemas[fact.kind+"@"+fact.kindVersion];
      const editor=document.createElement("fieldset");
      const title=document.createElement("legend");
      title.textContent=fact.kind+"@"+fact.kindVersion+" · "+fact.id;
      const schemaInfo=document.createElement("div");
      editor.append(title,schemaInfo);schemaDescription(schemaInfo,schema);
      const dataLabel=document.createElement("label");
      dataLabel.textContent="Data som JSON";
      const data=document.createElement("textarea");
      data.className="control";data.rows=5;data.value=JSON.stringify(fact.data,null,2);
      dataLabel.append(data);
      const refsLabel=document.createElement("label");
      refsLabel.textContent="Referenser som JSON";
      const references=document.createElement("textarea");
      references.className="control";references.rows=3;
      references.value=JSON.stringify(fact.references||[],null,2);
      refsLabel.append(references);editor.append(dataLabel,refsLabel);
      const initialData=data.value,initialReferences=references.value;
      const fields=structuredFields(editor,schema,data);
      pageDrafts.push(()=>data.value!==initialData||references.value!==initialReferences||fields.pending());
      referencePicker(editor,schema,references,owner,fact.id);
      action(editor,"Spara "+fact.kind,()=>{
        const nextData=fields.readData();
        const nextReferences=parseJson(references.value,"Referenser","array");
        return changeSource(d=>{
          const target=d.facts.find(f=>f.id===fact.id);
          target.data=nextData;target.references=nextReferences;
        });
      });
      action(editor,"Ta bort "+fact.kind,()=>{
        const plan=planSourceRemoval(state.document,[],[],[fact.id]);
        if(!window.confirm("Ta bort "+plan.factCount+" faktum inklusive eventuella underordnade?"))return;
        return changeSource(d=>applySourceRemoval(d,planSourceRemoval(d,[],[],[fact.id])));
      });
      currentList.append(editor);
      }
      pager.replaceChildren();
      if(current.length>pageSize){
        paragraph(pager,"Faktum "+(page*pageSize+1)+"–"+Math.min(current.length,(page+1)*pageSize)+" av "+current.length);
        const prev=action(pager,"Föregående faktum",()=>navigate(-1));
        prev.disabled=page===0;
        const next=action(pager,"Nästa faktum",()=>navigate(1));
        next.disabled=(page+1)*pageSize>=current.length;
      }
    }
    function navigate(step){
      if(pageDrafts.some(hasDraft=>hasDraft())&&
          !window.confirm("Kasta osparade faktaredigeringar på den här sidan?"))return;
      page+=step;renderCurrent();
    }
    panel.append(pager);renderCurrent();
    if(kinds.length){
      const heading=document.createElement("h4");
      heading.textContent=owner?"Lägg till registrerat protokollfaktum":"Lägg till nätverksfaktum";
      panel.append(heading);
      const kindSelect=document.createElement("select");kindSelect.className="control";
      kindSelect.setAttribute("aria-label","Aktivt protokollfaktum");
      const kindLabel=document.createElement("label");
      kindLabel.append("Protokollfaktatyp",kindSelect);
      for(const [identity] of kinds){
        const option=document.createElement("option");
        option.value=identity;option.textContent=identity+(dedicated.has(identity)?" (även specialpanel)":"");kindSelect.append(option);
      }
      const dataLabel=document.createElement("label");dataLabel.textContent="Data som JSON";
      const data=document.createElement("textarea");data.className="control";data.rows=6;
      dataLabel.append(data);
      const refsLabel=document.createElement("label");
      refsLabel.textContent="Referenser som JSON (exempel [{\"role\":\"roll-från-schemat\",\"targetId\":\"målets-ID\"}])";
      const references=document.createElement("textarea");
      references.className="control";references.rows=3;references.value="[]";
      refsLabel.append(references);
      const description=document.createElement("div");
      const helpers=document.createElement("div");
      let previousKind="",initialData="",initialReferences="",fields=null;
      function describeSelected(){
        if(previousKind&&(data.value!==initialData||references.value!==initialReferences||fields?.pending())&&
          !window.confirm("Kasta de osparade värdena och byt faktatyp?")){kindSelect.value=previousKind;return;}
        const schema=state.factSchemas[kindSelect.value];
        schemaDescription(description,schema);
        const template={};
        for(const key of (Array.isArray(schema.required)?schema.required:[])){
          const field=schema.fields[key];if(!field)continue;
          template[key]=schemaExampleValue(field);
        }
        data.value=JSON.stringify(template,null,2);
        references.value="[]";previousKind=kindSelect.value;initialData=data.value;initialReferences=references.value;
        helpers.replaceChildren();
        fields=structuredFields(helpers,schema,data);
        referencePicker(helpers,schema,references,owner,null);
      }
      kindSelect.addEventListener("change",describeSelected);
      panel.append(kindLabel,description,dataLabel,refsLabel,helpers);
      describeSelected();
      action(panel,"Lägg till aktivt faktum",()=>{
        const schema=state.factSchemas[kindSelect.value];
        const split=kindSelect.value.lastIndexOf("@");
        const fact={id:"ui-fact-"+newUuid().replaceAll("-","").slice(0,20),
          kind:kindSelect.value.slice(0,split),kindVersion:Number(kindSelect.value.slice(split+1)),
          data:fields.readData(),
          references:parseJson(references.value,"Referenser","array")};
        if(owner)fact.ownerId=owner.id;
        if(!schema.ownerKinds.length&&owner)
          throw Error("Detta faktum måste skapas utan en ägare.");
        return changeSource(d=>d.facts.push(fact));
      });
    }
    }
  }
    function parseJson(text,label,expected){
      let value;
      try{value=JSON.parse(text);}
      catch{throw Error(label+" måste vara giltig JSON.");}
      if(expected==="object"&&(!value||Array.isArray(value)||typeof value!=="object"))
        throw Error(label+" måste vara ett JSON-objekt.");
      if(expected==="array"&&!Array.isArray(value))
        throw Error(label+" måste vara en JSON-lista.");
      return value;
    }
  // Raw JSON and schema fields share one authoritative payload. Pending
  // form changes are incorporated by Save, not silently discarded. Conflicting
  // simultaneous raw/form edits require an explicit choice.

  function structuredFields(parent,schema,data){
    const panel=document.createElement("details");
    const title=document.createElement("summary");title.textContent="Redigera schemafält";
    panel.append(title);parent.append(panel);
    const fields=document.createElement("div");panel.append(fields);
    let initial="",readers=[],pending=false;
    function load(){
      const value=parseJson(data.value,"Data","object");
      initial=data.value;fields.replaceChildren();readers=[];pending=false;
      for(const [key,rule] of Object.entries(schema.fields)){
        const required=schema.required.includes(key);
        const present=Object.hasOwn(value,key);
        const row=document.createElement("fieldset");
        const legend=document.createElement("legend");legend.textContent=key+(required?" (krävs)":"");
        row.append(legend);
        const enabled=document.createElement("input");enabled.type="checkbox";
        enabled.checked=required||present;enabled.disabled=required;
        const label=document.createElement("label");label.append(enabled," Inkludera fält");row.append(label);
        let control,read;
        const seed=present?value[key]:schemaExampleValue(rule);
        if(Array.isArray(rule.enum)){
          control=document.createElement("select");
          rule.enum.forEach((v,i)=>control.add(new Option(String(v),String(i))));
          let i=rule.enum.findIndex(v=>JSON.stringify(v)===JSON.stringify(seed));
          // Preserve source spelling (notably canonical-equivalent IP addresses).
          const choices=[...rule.enum];
          if(i<0){i=choices.length;choices.push(seed);control.add(new Option(String(seed),String(i)));}
          control.value=String(i);read=()=>choices[Number(control.value)];
        }else if(rule.type==="boolean"){
          control=document.createElement("select");
          control.add(new Option("false","false"));control.add(new Option("true","true"));
          control.value=String(seed);read=()=>control.value==="true";
        }else if(rule.type==="array"||rule.type==="object"){
          control=document.createElement("textarea");control.rows=3;
          control.value=JSON.stringify(seed,null,2);read=()=>parseJson(control.value,key,rule.type);
        }else{
          control=document.createElement("input");control.type=rule.type==="integer"?"number":"text";
          control.value=String(seed);
          if(rule.type==="integer"){
            control.min=rule.minimum??0;control.max=rule.maximum??2147483647;control.step=1;
            read=()=>{if(!Number.isSafeInteger(control.valueAsNumber)||!control.reportValidity())
              throw Error("Ogiltigt heltal: "+key);return control.valueAsNumber;};
          }else{
            if(rule.type==="string"){control.minLength=rule.minLength??1;control.maxLength=rule.maxLength??8192;}
            read=()=>control.value;
          }
        }
        control.className="control";control.setAttribute("aria-label",key);
        control.disabled=!enabled.checked;
        enabled.addEventListener("change",()=>{control.disabled=!enabled.checked;pending=true;});
        control.addEventListener("input",()=>{pending=true;});
        control.addEventListener("change",()=>{pending=true;});
        row.append(control);fields.append(row);
        readers.push([key,enabled,read]);
      }
    }
    panel.addEventListener("toggle",()=>{
      if(panel.open&&!readers.length&&fields.children.length===0){
        try{load();}catch(e){paragraph(fields,e.message);}
      }
    });
    function readData(){
      if(!pending)return parseJson(data.value,"Data","object");
      if(data.value!==initial)
        throw Error("Både JSON och schemafält ändrades. Läs in fälten på nytt eller återställ JSON först.");
      const next=parseJson(data.value,"Data","object");
      for(const [key,enabled,read] of readers){
        if(enabled.checked)Object.defineProperty(next,key,{value:read(),enumerable:true,writable:true,configurable:true});
        else delete next[key];
      }
      return next;
    }
    action(panel,"Läs fält från JSON",()=>{
      if(pending&&!window.confirm("Kasta osparade schemafält och läs JSON på nytt?"))return;
      load();
    });
    action(panel,"Överför schemafält till JSON",()=>{
      data.value=JSON.stringify(readData(),null,2);initial=data.value;pending=false;
    });
    return {readData,pending:()=>pending};

  }

  function referencePicker(parent,schema,references,owner,factId){
    const roles=Object.entries(schema.roles||{});
    if(!roles.length)return;
    const panel=document.createElement("details");
    const title=document.createElement("summary");title.textContent="Välj referensmål";
    panel.append(title);parent.append(panel);
    panel.addEventListener("toggle",()=>{
      if(!panel.open||panel.children.length!==1)return;
      const role=document.createElement("select");role.className="control";role.setAttribute("aria-label","Referensroll");
      for(const [name] of roles)role.add(new Option(name,name));
      const search=document.createElement("input");search.type="search";search.className="control";
      search.placeholder="Sök ID eller visningsnamn";
      const target=document.createElement("select");target.className="control";target.setAttribute("aria-label","Referensmål");
      const status=paragraph(panel,"");
      function results(){
        const rule=schema.roles[role.value],query=search.value.toLowerCase();
        const matches=[...state.document.elements,...state.document.facts].filter(r=>
          r.id!==factId&&rule.targetKinds.includes(r.kind)&&
          (!rule.sameOwner||(r.parentId??r.ownerId??null)===(owner?.id??null))&&
          (r.id+" "+(r.properties?.label||"")).toLowerCase().includes(query));
        const old=target.value;target.replaceChildren(new Option("Välj mål…",""));
        for(const r of matches.slice(0,100))target.add(new Option(r.id+(r.properties?.label?" · "+r.properties.label:""),r.id));
        if([...target.options].some(o=>o.value===old))target.value=old;
        status.textContent=matches.length+" möjliga mål"+(matches.length>100?" · förfina sökningen för att visa fler":"");
      }
      role.addEventListener("change",results);search.addEventListener("input",results);
      panel.append(role,search,target);
      action(panel,"Lägg till referens i JSON",()=>{
        if(!target.value)throw Error("Välj ett referensmål.");
        const list=parseJson(references.value,"Referenser","array");
        if(list.some(r=>r?.role===role.value&&r?.targetId===target.value))throw Error("Referensen finns redan.");
        if(list.filter(r=>r?.role===role.value).length>=(schema.roles[role.value].maximum??100000))
          throw Error("Referensrollen har nått sin maxgräns.");
        list.push({role:role.value,targetId:target.value});
        references.value=JSON.stringify(list,null,2);
      });
      action(panel,"Ta bort vald referens från JSON",()=>{
        if(!target.value)throw Error("Välj ett referensmål.");
        const list=parseJson(references.value,"Referenser","array");
        references.value=JSON.stringify(list.filter(r=>r?.role!==role.value||r?.targetId!==target.value),null,2);
      });
      results();
    });
  }

  function factTransaction(parent){
    const panel=document.createElement("details");
    panel.className="panel-section";
    const title=document.createElement("summary");title.textContent="Ändra flera protokollfakta och INET-inställningar atomiskt";
    panel.append(title);parent.append(panel);
    panel.addEventListener("toggle",()=>{
      if(!panel.open||panel.children.length!==1)return;
      paragraph(panel,"Redigera den kanoniska faktalistan. Samhörande instanser, gränssnitt och referenser kan ändras samtidigt. Alla ändringar valideras tillsammans; ingen del sparas vid avslag.");
      const area=document.createElement("textarea");area.className="control";area.rows=14;
      area.setAttribute("aria-label","Kanonisk faktalista som JSON");
      area.value=JSON.stringify(state.document.facts,null,2);panel.append(area);
      const overrideLabel=document.createElement("label");
      overrideLabel.textContent="Explicita INET-inställningar (inklusive status)";
      const overrides=document.createElement("textarea");overrides.className="control";overrides.rows=7;
      overrides.value=JSON.stringify(state.document.inetOverrides,null,2);
      overrideLabel.append(overrides);panel.append(overrideLabel);
      const epoch=state.epoch;
      action(panel,"Validera och tillämpa faktatransaktion",()=>{
        if(epoch!==state.epoch)throw Error("Arbetsytan har ändrats. Öppna transaktionen på nytt.");
        const facts=parseJson(area.value,"Faktalista","array");
        const settings=parseJson(overrides.value,"INET-inställningar","object");
        if(!window.confirm("Validera och ersätt faktalistan ("+state.document.facts.length+
            " → "+facts.length+" faktum) samt explicita INET-inställningar?"))return;
        return changeSource(d=>{d.facts=facts;d.inetOverrides=settings;});
      });
    });
  }

  function schemaExampleValue(field,depth=0){
    if(Array.isArray(field.enum))return field.enum[0];
    if(field.type==="integer")return field.minimum??1;
    if(field.type==="boolean")return false;
    if(field.type==="duration")return "1s";
    if(field.type==="ipv4")return "192.0.2.1";
    if(field.type==="cidr4")return "192.0.2.0/24";
    if(field.type==="ipv6")return "2001:db8::1";
    if(field.type==="cidr6")return "2001:db8::/64";
    if(field.type==="string")return "x".repeat(field.minLength||1);
    if(field.type==="array")return Array.from({length:field.minItems||0},()=>
      field.items?schemaExampleValue(field.items,depth+1):null);
    if(field.type==="object"){
      const result={};
      if(depth<8)
        for(let i=0;i<(field.minProperties||0);i++)
          result["example"+(i+1)]=field.values?
            schemaExampleValue(field.values,depth+1):null;
      return result;
    }
    return null;
  }

  function inspectorEditor(container,label,value,submit){
    const field=document.createElement("label");field.textContent=label;
    const input=document.createElement("input");input.className="control";
    input.type="text";input.maxLength=200;input.value=String(value??"");
    field.append(input);container.append(field);
    action(container,"Spara "+label,()=>submit(input.value.trim()));
  }

  return {registeredFactEditor,factTransaction,inspectorEditor};
}
