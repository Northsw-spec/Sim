/* Protocol-focused inspector editors. */
export function createFactEditors(context){
  const {state,changeSource,newUuid,paragraph,action,
    isProtocolEditorAvailable,PROTOCOL_EDITOR_FACTS}=context;
  function registeredFactEditor(container,owner){
    if(!state.factSchemas||!state.boundFactKinds)return;
    const ownerKind=owner?.kind;
    const dedicated=new Set([
      "network.ipv4.address@1","network.ipv4.static-route@1",
      "network.layer2.vlan.policy@1",
      ...Object.entries(PROTOCOL_EDITOR_FACTS)
        .filter(([name])=>isProtocolEditorAvailable(name,state.boundFactKinds))
        .flatMap(([,kinds])=>kinds),
    ]);
    const kinds=Object.entries(state.factSchemas).filter(([identity,schema])=>
      !dedicated.has(identity)&&(owner?
        schema.ownerKinds.includes(ownerKind):schema.ownerKinds.length===0));
    const eligible=new Set(kinds.map(([identity])=>identity));
    const current=state.document.facts.filter(f=>
      eligible.has(f.kind+"@"+f.kindVersion)&&
      (owner?f.ownerId===owner.id:f.ownerId===undefined));
    if(!kinds.length&&!current.length)return;

    const panel=document.createElement("details");
    panel.className="panel-section";
    const summary=document.createElement("summary");
    summary.textContent="Övriga registrerade protokollfakta ("+kinds.length+")";
    panel.append(summary);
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
    for(const fact of current){
      const schema=state.factSchemas[fact.kind+"@"+fact.kindVersion];
      const editor=document.createElement("fieldset");
      const title=document.createElement("legend");
      title.textContent=fact.kind+"@"+fact.kindVersion;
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
      action(editor,"Spara "+fact.kind,()=>{
        const nextData=parseJson(data.value,"Data","object");
        const nextReferences=parseJson(references.value,"Referenser","array");
        return changeSource(d=>{
          const target=d.facts.find(f=>f.id===fact.id);
          target.data=nextData;target.references=nextReferences;
        });
      });
      action(editor,"Ta bort "+fact.kind,()=>changeSource(d=>{
        d.facts=d.facts.filter(f=>f.id!==fact.id);
      }));
      panel.append(editor);
    }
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
        option.value=identity;option.textContent=identity;kindSelect.append(option);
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
      function describeSelected(){
        const schema=state.factSchemas[kindSelect.value];
        schemaDescription(description,schema);
        const template={};
        for(const key of (Array.isArray(schema.required)?schema.required:[])){
          const field=schema.fields[key];if(!field)continue;
          template[key]=schemaExampleValue(field);
        }
        data.value=JSON.stringify(template,null,2);
      }
      kindSelect.addEventListener("change",describeSelected);
      panel.append(kindLabel,description,dataLabel,refsLabel);
      describeSelected();
      action(panel,"Lägg till aktivt faktum",()=>{
        const schema=state.factSchemas[kindSelect.value];
        const split=kindSelect.value.lastIndexOf("@");
        const fact={id:"ui-fact-"+newUuid().replaceAll("-","").slice(0,20),
          kind:kindSelect.value.slice(0,split),kindVersion:Number(kindSelect.value.slice(split+1)),
          data:parseJson(data.value,"Data","object"),
          references:parseJson(references.value,"Referenser","array")};
        if(owner)fact.ownerId=owner.id;
        if(!schema.ownerKinds.length&&owner)
          throw Error("Detta faktum måste skapas utan en ägare.");
        return changeSource(d=>d.facts.push(fact));
      });
    }
    container.append(panel);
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

  return {registeredFactEditor,inspectorEditor};
}
